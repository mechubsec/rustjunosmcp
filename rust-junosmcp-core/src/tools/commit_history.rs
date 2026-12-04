//! `get_junos_commit_history` — read-only list of a device's recent commits.

use crate::commit_attribution::{CommitLogEntry, parse_entries};
use crate::device_manager::{DeviceManager, unescape_xml_text};
use crate::error::JmcpError;
use crate::tools::CommitHistoryArgs;
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;

/// Most commits one call returns.
const MAX_LIMIT: u32 = 50;

/// Run `show system commit` and return up to `limit` parsed entries.
///
/// `sequence` is the rollback number (0 is the running config). Junos prints
/// no commit id in this log, so `sequence` plus `timestamp` is the revision a
/// consumer can cite.
pub async fn handle(args: CommitHistoryArgs, dm: Arc<DeviceManager>) -> Result<Value, JmcpError> {
    if !(1..=MAX_LIMIT).contains(&args.limit) {
        return Err(JmcpError::Validation(format!(
            "limit must be between 1 and {MAX_LIMIT}, got {}",
            args.limit
        )));
    }
    let timeout = Duration::from_secs(args.timeout);
    let log = tokio::time::timeout(timeout, dm.run_cli(&args.device, "show system commit"))
        .await
        .map_err(|_| JmcpError::Timeout(timeout))??;
    // run_cli keeps the `<output>` envelope, so comment text arrives XML-escaped.
    let entries = parse_entries(&unescape_xml_text(&log), args.limit as usize);
    Ok(
        json!({ "device": args.device, "commits": entries.iter().map(entry_json).collect::<Vec<_>>() }),
    )
}

fn entry_json(entry: &CommitLogEntry) -> Value {
    json!({
        "sequence": entry.sequence,
        "timestamp": entry.timestamp,
        "user": entry.user,
        "client": entry.client,
        "comment": entry.comment,
        "pending_confirm": entry.pending_confirm,
    })
}
