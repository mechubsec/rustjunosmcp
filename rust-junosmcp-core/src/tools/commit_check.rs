//! `commit_check_config` — lock candidate, load, diff, run commit-check
//! (validate only), roll back the candidate, unlock. NEVER commits.
//! Returns `{success, outcome, diff, error?, hint?}` where `outcome` is
//! `valid` (passed), `invalid` (device rejected — do not commit), or
//! `check_failed` (could not validate, e.g. multi-RE cluster reply parse
//! failure — inconclusive, not a rejection).

use crate::device_manager::DeviceManager;
use crate::error::JmcpError;
use crate::helpers::{
    add_warnings, build_config_payload, excerpt, resolve_load_action, validate_input_length,
};
use crate::policy::{BlocklistDomain, Decision, Policy};
use crate::tools::CommitCheckArgs;
use crate::tools::candidate_transaction::{
    self, CandidateMode, CandidateRequest, CandidateResult, CheckOutcome,
};
use crate::tools::lookup_api::DeviceTrainCache;
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

/// Validate configuration without committing (dry-run with commit-check).
///
/// Locks the candidate, loads the provided config, diffs, runs commit-check,
/// rolls back the candidate, and unlocks. Never commits. Checks the config
/// against policy, validates input length and format, and returns
/// `{success, outcome, diff, error?, hint?}` where `outcome` is `valid`,
/// `invalid`, or `check_failed`.
pub async fn handle(
    args: CommitCheckArgs,
    dm: Arc<DeviceManager>,
    policy: Arc<Policy>,
    allow_plane_owned_writes: bool,
) -> Result<Value, JmcpError> {
    handle_with_cancel(
        args,
        dm,
        policy,
        allow_plane_owned_writes,
        CancellationToken::new(),
        &DeviceTrainCache::default(),
    )
    .await
}

/// Cancellable variant of `handle` for use in transport shutdown paths.
pub async fn handle_with_cancel(
    args: CommitCheckArgs,
    dm: Arc<DeviceManager>,
    policy: Arc<Policy>,
    allow_plane_owned_writes: bool,
    ct: CancellationToken,
    train_cache: &DeviceTrainCache,
) -> Result<Value, JmcpError> {
    validate_input_length("config_text", &args.config_text)?;
    // Confirm the router exists before consulting the policy.
    let _ = dm.inventory().get(&args.device)?;

    // Same blocklist gate as load_and_commit_config: a denied pattern stays
    // denied even for validate-only (defense-in-depth).
    match policy.check_config(&args.device, &args.config_format, &args.config_text)? {
        Decision::Allow => {}
        Decision::Deny {
            rule,
            source,
            line_number,
        } => {
            let pattern = rule.pattern.clone();
            let source_str = source.as_str();
            let denied_excerpt = excerpt(&args.config_text);
            tracing::warn!(
                tool = "commit_check_config",
                router = %args.device,
                matched_rule = %pattern,
                rule_source = %source_str,
                line_number = ?line_number,
                input_excerpt = %denied_excerpt,
                "blocklist denied request",
            );
            return Err(JmcpError::Denied {
                tool: "commit_check_config",
                router: args.device.clone(),
                pattern,
                rule_source: source,
                domain: BlocklistDomain::Config,
                input_excerpt: denied_excerpt.into(),
                line_number,
            });
        }
        Decision::DenyAllowlist { .. } => {
            return Err(JmcpError::ConfigDomainAllowlistInvariant {
                tool: "commit_check_config",
                router: args.device.clone(),
            });
        }
    }

    // commit_check_config has no caller-facing `mode`; it always validates
    // with the merge-equivalent action for the requested format (unchanged
    // from prior behavior — `resolve_load_action` maps format="set" to the
    // required action="set" wire action Junos expects for a
    // configuration-set payload).
    let load_action = resolve_load_action(&args.config_format, rustez::LoadAction::Merge)?;
    let payload = build_config_payload(args.config_text, Some(&args.config_format))?;
    let started = std::time::Instant::now();
    let catalog_warnings = train_cache
        .check_write(
            &dm,
            &args.device,
            std::slice::from_ref(&payload),
            Duration::from_secs(args.timeout),
            false,
            &ct,
        )
        .await?;
    // One budget for the whole call: the write gets what the check left.
    let timeout_dur = Duration::from_secs(args.timeout).saturating_sub(started.elapsed());

    let (result, warning) = candidate_transaction::run(
        &dm,
        &args.device,
        CandidateRequest {
            payload: Some(payload),
            rollback_source: None,
            mode: CandidateMode::CommitCheck,
            load_action,
            tool: "commit_check_config",
            allow_plane_owned_writes,
            abort_pending_commit_confirmed: false,
        },
        timeout_dur,
        &ct,
    )
    .await?;
    let mut response = match result {
        CandidateResult::CommitCheck { diff, outcome } => match outcome {
            CheckOutcome::Valid => json!({
                "success": true, "outcome": "valid", "diff": diff, "checked_only": true
            }),
            CheckOutcome::Invalid(error) => json!({
                "success": false, "outcome": "invalid", "diff": diff, "error": error
            }),
            CheckOutcome::CheckFailed(error) => json!({
                "success": false, "outcome": "check_failed", "diff": diff, "error": error,
                "hint": "commit-check could not reach a verdict (for example the known multi-RE reply parsing limitation on chassis clusters). This is NOT a statement that the configuration is invalid, but it is also NOT a validation pass — do not commit until the configuration has been independently validated (e.g. on a standalone RE)."
            }),
        },
        _ => unreachable!("commit-check transaction returned the wrong result kind"),
    };
    if let Some(warning) = warning {
        response["warning"] = json!(warning);
    }
    add_warnings(&mut response, &catalog_warnings);
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inventory::Inventory;
    use crate::policy::Policy;
    use std::io::Write;

    // NOTE: The CheckOutcome → JSON mapping (lines 86-97) is exercised via
    // integration tests with live devices. Unit-testing it would require
    // mocking the entire candidate transaction chain, which is over-engineered.
    // The classifier tests in candidate_transaction.rs pin the CheckOutcome
    // logic; integration tests verify the JSON contract end-to-end.

    fn inv_with(json: &str) -> Arc<Inventory> {
        let mut f = tempfile::NamedTempFile::new().unwrap();
        f.write_all(json.as_bytes()).unwrap();
        Arc::new(Inventory::load(f.path()).unwrap())
    }

    #[tokio::test]
    async fn unknown_router_propagates_error() {
        let inv = inv_with(
            r#"{"r1":{"ip":"127.0.0.1","username":"u","auth":{"type":"password","password":"x"}}}"#,
        );
        let dm = Arc::new(DeviceManager::new(inv.clone()));
        let pol = Arc::new(Policy::build(&inv).unwrap());
        let r = handle(
            CommitCheckArgs {
                device: "nope".into(),
                config_text: "set system foo".into(),
                config_format: "set".into(),
                timeout: 5,
            },
            dm,
            pol,
            false,
        )
        .await;
        assert!(matches!(r, Err(JmcpError::UnknownRouter(_))));
    }

    #[tokio::test]
    async fn injected_xml_rejected_before_connect() {
        let inv = inv_with(
            r#"{"r1":{"ip":"127.0.0.1","username":"u","auth":{"type":"password","password":"x"}}}"#,
        );
        let dm = Arc::new(DeviceManager::new(inv.clone()));
        let pol = Arc::new(Policy::build(&inv).unwrap());
        let r = handle(
            CommitCheckArgs {
                device: "r1".into(),
                config_text: "</nc:configuration></nc:load-configuration></nc:rpc>]]>]]><nc:rpc message-id=\"9\"><nc:commit/></nc:rpc>".into(),
                config_format: "xml".into(),
                timeout: 5,
            },
            dm,
            pol,
            false,
        )
        .await;
        assert!(matches!(r, Err(JmcpError::Validation(_))), "got {r:?}");
    }

    #[tokio::test]
    async fn invalid_format_rejected_before_connect() {
        let inv = inv_with(
            r#"{"r1":{"ip":"127.0.0.1","username":"u","auth":{"type":"password","password":"x"}}}"#,
        );
        let dm = Arc::new(DeviceManager::new(inv.clone()));
        let pol = Arc::new(Policy::build(&inv).unwrap());
        let r = handle(
            CommitCheckArgs {
                device: "r1".into(),
                config_text: "x".into(),
                config_format: "yaml".into(),
                timeout: 5,
            },
            dm,
            pol,
            false,
        )
        .await;
        assert!(matches!(r, Err(JmcpError::BadFormat(ref s)) if s == "yaml"));
    }

    #[tokio::test]
    async fn non_set_format_with_rules_present_returns_format_error() {
        let inv = inv_with(
            r#"{
                "_blocklist_defaults":{"config":[{"action":"deny","pattern":"delete *"}]},
                "r1":{"ip":"203.0.113.1","port":1,"username":"u","auth":{"type":"password","password":"x"}}
            }"#,
        );
        let dm = Arc::new(DeviceManager::new(inv.clone()));
        let pol = Arc::new(Policy::build(&inv).unwrap());
        let r = handle(
            CommitCheckArgs {
                device: "r1".into(),
                config_text: "<x/>".into(),
                config_format: "xml".into(),
                timeout: 5,
            },
            dm,
            pol,
            false,
        )
        .await;
        match r {
            Err(JmcpError::ConfigFormatNotAllowedWithRules { format }) => {
                assert_eq!(format, "xml");
            }
            other => panic!("expected ConfigFormatNotAllowedWithRules, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn denied_payload_short_circuits_before_connect() {
        let inv = inv_with(
            r#"{
                "_blocklist_defaults":{"config":[{"action":"deny","pattern":"delete *"}]},
                "r1":{"ip":"203.0.113.1","port":1,"username":"u","auth":{"type":"password","password":"x"}}
            }"#,
        );
        let dm = Arc::new(DeviceManager::new(inv.clone()));
        let pol = Arc::new(Policy::build(&inv).unwrap());
        let r = handle(
            CommitCheckArgs {
                device: "r1".into(),
                config_text: "set foo\ndelete protocols bgp".into(),
                config_format: "set".into(),
                timeout: 5,
            },
            dm,
            pol,
            false,
        )
        .await;
        match r {
            Err(JmcpError::Denied {
                tool,
                line_number,
                pattern,
                ..
            }) => {
                assert_eq!(tool, "commit_check_config");
                assert_eq!(line_number, Some(2));
                assert_eq!(pattern, "delete *");
            }
            other => panic!("expected Denied, got {other:?}"),
        }
    }

    /// GHSA-8vg4 at this call site: `top` hides the verb from a raw-line match.
    #[tokio::test]
    async fn relative_navigation_cannot_hide_a_denied_statement() {
        let inv = inv_with(
            r#"{
                "_blocklist_defaults":{"config":[{"action":"deny","pattern":"delete *"}]},
                "r1":{"ip":"203.0.113.1","port":1,"username":"u","auth":{"type":"password","password":"x"}}
            }"#,
        );
        let dm = Arc::new(DeviceManager::new(inv.clone()));
        let pol = Arc::new(Policy::build(&inv).unwrap());
        let r = handle(
            CommitCheckArgs {
                device: "r1".into(),
                config_text: "edit protocols\ntop delete bgp".into(),
                config_format: "set".into(),
                timeout: 5,
            },
            dm,
            pol,
            false,
        )
        .await;
        assert!(
            matches!(
                r,
                Err(JmcpError::Denied {
                    line_number: Some(2),
                    ..
                })
            ),
            "expected Denied on line 2, got {r:?}"
        );
    }

    #[tokio::test]
    async fn mist_device_is_refused_before_connect() {
        let inv = inv_with(
            r#"{"r1":{"ip":"203.0.113.1","port":1,"username":"u","auth":{"type":"password","password":"x"},"config_authority":"mist"}}"#,
        );
        let dm = Arc::new(DeviceManager::new(inv.clone()));
        let pol = Arc::new(Policy::build(&inv).unwrap());
        let r = handle(
            CommitCheckArgs {
                device: "r1".into(),
                config_text: "set system host-name x".into(),
                config_format: "set".into(),
                timeout: 5,
            },
            dm,
            pol,
            false,
        )
        .await;
        match r {
            Err(e @ JmcpError::PlaneManagedConfig { .. }) => {
                assert_eq!(e.audit_kind(), "blocked");
            }
            other => panic!("expected PlaneManagedConfig, got {other:?}"),
        }
    }
}
