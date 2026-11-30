//! Per-RPC support on a cSRX, probed from a real device.
//!
//! cSRX answers from junos-es but refuses much of it. `catalog/platforms/`
//! holds the output of `scripts/catalog/probe_platform.py` (`just
//! probe-csrx`): for every `show` RPC of a train, whether the bare RPC ran
//! and whether its catalog CLI translated to that RPC. Generated, never
//! hand-edited.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

use super::Train;

/// The probe files, one per probed cSRX train.
const CSRX_PROBES: &[&str] = &[include_str!("../../catalog/platforms/csrx-26.2.json")];

/// One RPC or CLI result: a bare status, or a status with the device's message.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum Outcome {
    Status(String),
    Detailed(String, Option<String>),
}

impl Outcome {
    fn split(&self) -> (&str, Option<&str>) {
        match self {
            Self::Status(status) => (status, None),
            Self::Detailed(status, detail) => (status, detail.as_deref()),
        }
    }
}

#[derive(Debug, Deserialize)]
struct Probe {
    train: Train,
    version: String,
    rpc: BTreeMap<String, Outcome>,
    cli: BTreeMap<String, Outcome>,
}

/// How a cSRX handled one RPC when probed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CsrxSupport {
    /// The cSRX release probed (`26.2R1.7`); the nearest probed train to the device's.
    pub probed: String,
    /// The bare RPC (what `execute_junos_rpc` sends): `supported` (data
    /// came back), `empty` (no error and no data: unsupported, or nothing to
    /// show), `needs_args` (exists, needs an argument), `refused`, `timeout`,
    /// `error`, or `not_probed` (not a `show` RPC).
    pub rpc: String,
    /// The CLI form (`execute_junos_command`): `supported`, `refused`,
    /// `maps_to` (the cSRX parses it as another RPC, see `cli_detail`),
    /// `timeout`, `error` or `not_probed`.
    pub cli: String,
    /// The device's error for the RPC, when it gave one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rpc_detail: Option<String>,
    /// The device's error for the CLI, or the RPC a `maps_to` CLI became.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cli_detail: Option<String>,
}

impl CsrxSupport {
    /// True when the cSRX refused the bare RPC.
    pub fn rpc_refused(&self) -> bool {
        self.rpc == "refused"
    }
}

fn parse(texts: &[&str]) -> Vec<Probe> {
    texts
        .iter()
        .map(|text| serde_json::from_str(text).expect("embedded cSRX probe parses"))
        .collect()
}

fn probes() -> &'static [Probe] {
    static PROBES: OnceLock<Vec<Probe>> = OnceLock::new();
    PROBES.get_or_init(|| parse(CSRX_PROBES))
}

/// The probe for `train`: the highest at or below it, else the lowest.
fn nearest(probes: &[Probe], train: Train) -> Option<&Probe> {
    probes
        .iter()
        .filter(|probe| probe.train <= train)
        .max_by_key(|probe| probe.train)
        .or_else(|| probes.iter().min_by_key(|probe| probe.train))
}

fn support_in(probes: &[Probe], train: Train, rpc: &str) -> Option<CsrxSupport> {
    let probe = nearest(probes, train)?;
    fn split(outcome: Option<&Outcome>) -> (&str, Option<&str>) {
        outcome.map_or(("not_probed", None), Outcome::split)
    }
    let (rpc_status, rpc_detail) = split(probe.rpc.get(rpc));
    let (cli_status, cli_detail) = split(probe.cli.get(rpc));
    Some(CsrxSupport {
        probed: probe.version.clone(),
        rpc: rpc_status.to_owned(),
        cli: cli_status.to_owned(),
        rpc_detail: rpc_detail.map(str::to_owned),
        cli_detail: cli_detail.map(str::to_owned),
    })
}

/// How a cSRX on `train` handles `rpc`, or `None` when no cSRX was probed.
pub fn csrx_support(train: Train, rpc: &str) -> Option<CsrxSupport> {
    support_in(probes(), train, rpc)
}

/// The cSRX release whose probe answers for `train`, if any.
pub fn csrx_probed(train: Train) -> Option<&'static str> {
    nearest(probes(), train).map(|probe| probe.version.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROBE: &str = r#"{"family": "junos-es", "train": "26.2", "version": "26.2R1.7",
        "model": "csrx",
        "rpc": {"get-route-information": "supported",
                "get-system-uptime-information": ["refused", "command is not valid on the csrx"]},
        "cli": {"get-route-information": ["refused", "syntax error"],
                "get-system-uptime-information": "supported"}}"#;

    fn train(major: u16, minor: u16) -> Train {
        Train { major, minor }
    }

    #[test]
    fn support_reads_rpc_and_cli_separately() {
        let probes = parse(&[PROBE]);
        let uptime = support_in(&probes, train(26, 2), "get-system-uptime-information").unwrap();
        assert!(uptime.rpc_refused());
        assert_eq!(
            uptime.rpc_detail.as_deref(),
            Some("command is not valid on the csrx")
        );
        assert_eq!(uptime.cli, "supported");
        let route = support_in(&probes, train(26, 2), "get-route-information").unwrap();
        assert!(!route.rpc_refused());
        assert_eq!(
            (route.cli.as_str(), route.cli_detail.as_deref()),
            ("refused", Some("syntax error"))
        );
    }

    #[test]
    fn unprobed_rpc_and_other_trains_use_the_nearest_probe() {
        let probes = parse(&[PROBE]);
        let request = support_in(&probes, train(24, 4), "request-system-reboot").unwrap();
        assert_eq!(
            (request.rpc.as_str(), request.cli.as_str()),
            ("not_probed", "not_probed")
        );
        assert_eq!(request.probed, "26.2R1.7");
        assert!(support_in(&[], train(26, 2), "get-route-information").is_none());
    }

    #[test]
    fn only_csrx_lookup_hits_carry_support() {
        use super::super::{Catalog, Family, Inexact};
        let catalog = Catalog::embedded();
        let hit = |inexact| {
            let res = catalog.resolve_rpc(Family::JunosEs, train(26, 2), inexact);
            catalog
                .lookup_rpc(&res, "get-system-uptime-information", 1)
                .remove(0)
        };
        assert!(hit(Some(Inexact::Csrx)).csrx.unwrap().rpc_refused());
        assert!(hit(None).csrx.is_none());
        assert!(hit(Some(Inexact::SrxEvo)).csrx.is_none());
    }

    #[test]
    fn embedded_probes_parse() {
        assert!(!probes().is_empty());
    }
}
