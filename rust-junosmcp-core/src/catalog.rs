//! The embedded Junos API catalog: the `junos-catalog` crate, re-exported so
//! `rust_junosmcp_core::catalog` keeps its paths, plus the two pieces that
//! need this crate's types (tokio and `JmcpError`/`rustez` conversions).

pub use junos_catalog::*;

use crate::error::JmcpError;

impl From<CatalogError> for JmcpError {
    fn from(error: CatalogError) -> Self {
        match error {
            CatalogError::Validation(message) => JmcpError::Validation(message),
            CatalogError::Json(error) => JmcpError::Json(error),
        }
    }
}

/// Runs `f`, which may parse a catalog file on first use (about a second),
/// without stalling a tokio worker: through `block_in_place` on a
/// multi-thread runtime, inline elsewhere (current-thread tests).
pub fn off_runtime<R>(f: impl FnOnce() -> R) -> R {
    match tokio::runtime::Handle::try_current() {
        Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(f)
        }
        _ => f(),
    }
}

/// [`junos_catalog::check_config_paths`] for a `rustez` payload.
pub fn check_config_paths(
    catalog: &Catalog,
    res: &Resolution,
    payload: &rustez::ConfigPayload,
) -> Result<Vec<String>, JmcpError> {
    let payload = match payload {
        rustez::ConfigPayload::Set(text) => ConfigPayload::Set(text.clone()),
        rustez::ConfigPayload::Text(text) => ConfigPayload::Text(text.clone()),
        rustez::ConfigPayload::Xml(text) => ConfigPayload::Xml(text.clone()),
    };
    Ok(junos_catalog::check_config_paths(catalog, res, &payload)?)
}
