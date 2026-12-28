//! `srx_list_policies` — security policies by zone pair, including global
//! policies and (optionally) hit counts.
//!
//! # RPC
//!
//! `get-firewall-policies`, args `from-zone` / `to-zone` (both optional —
//! omit both to enumerate every context pair the device returns) and
//! optional `policy-name` for an exact-match lookup. Fits
//! `rustez::rpc::RpcExecutor::call()`'s flat key/value args, unlike tools 2–4.
//!
//! **Live-confirmed against `vsrx-ci` (2026-09-27, Junos 26.2R1.7) via
//! `| display xml rpc`**: the spec's original hypothesis (`from-zone-name` /
//! `to-zone-name`) was wrong — the real element names have no `-name` suffix.
//! Corrected here and in the `srx-policy-read-spec` document (MEC-53 §12).
//! `show security policies global` maps to a **separate** RPC,
//! `get-global-firewall-policies` — not exercised by this tool, which relies
//! instead on the base call already surfacing global entries (see below).
//!
//! Names on each policy (addresses, applications) are returned **unresolved**
//! on purpose — resolution is `srx_resolve_address` / `srx_resolve_application`'s
//! job, so this tool stays a single deterministic RPC round trip (plus the
//! optional hit-count one) instead of silently fanning out into N more device
//! calls per policy.
//!
//! # Global policies (MEC-53 §10 Q1)
//!
//! **Live-confirmed** on a vSRX (Junos 26.2R1.7): the `get-firewall-policies`
//! reply, with no zone args, includes the global policies. Their
//! `<context-information>` holds `<global-context/>` instead of zones, so
//! `from_zone`/`to_zone` are `"any"`, and each rule lists its own zones in
//! `<multiple-source-zones>`/`<multiple-destination-zones>`. Only the value
//! `any` was seen there; `source_zones`/`destination_zones` report any other
//! zones from the published schema.
//!
//! # Conditions
//!
//! **Live-confirmed** on the same vSRX: `<policy-dynamic-applications>`, an
//! empty `<policy-url-categories>` next to it, and a bare
//! `<application-services/>` on a rule with services attached. A filled URL
//! category, `<policy-scheduler>`, `<policy-firewall-authentication>` and
//! `<policy-description>` come from the published schema and were not seen on a
//! device.
//!
//! # Hit counts (MEC-53 §10 Q2)
//!
//! **Live-confirmed**: `show security policies hit-count` maps to
//! `<get-security-policies-hit-count>`, **not** the spec's hypothesised
//! `get-firewall-policies-hit-count`. Corrected here and in the spec (MEC-53
//! §12). It is opt-in (`include_hit_counts`, default `false`) and, since it
//! is enrichment rather than the tool's core deterministic answer, a failed
//! or unparsable hit-count reply degrades to `hit_count: None` instead of
//! failing the whole call — the policy list itself must never be masked by a
//! failure in the secondary RPC. The gap is never silent: whenever a policy
//! ends up without a requested count, `hit_count_warning` says so and names
//! any reply elements that could not be read.
//!
//! Two reply shapes are accepted: `<policy-hit-count-entry>` with
//! `policy-hit-count-*` fields, **live-confirmed** on an SRX1600 (Junos
//! 25.4R1), and `<policy-hit-count>` inside a `<security-context>`, never seen
//! on a device. For a global rule, both zones of the entry are `junos-global`,
//! **live-confirmed** on a vSRX (Junos 26.2R1.7).
//!
//! # Reply shape
//!
//! **Live-confirmed** on an SRX1600 (Junos 25.4R1), shortened below: the root is
//! `<security-policies>`, and each rule has its **own** `<policies>` element, so
//! a zone pair with three rules has three. Older samples use
//! `<security-policies-information>` and one `<policies>` for all rules; both
//! are read.
//!
//! The device also sends fields this tool does not report (VRFs, identity
//! feeds, tags, …). They are accepted only at the value that restricts nothing
//! (`DEFAULT_ONLY_CHILDREN`); any other value, and any unknown field, fails the
//! call, so a rule never looks broader than it is. A reply with no readable
//! policy is an error too, unless it plainly says there are none.
//!
//! # Services and logging
//!
//! The action carries bare flags: `<log/>` and `<application-services/>` say
//! that sessions are logged and that services are attached, without details.
//! `<log/>` is **live-confirmed** on the SRX1600 for rules that log at session
//! start and for rules that log at session close; `<application-services/>`
//! matches the CLI text of a vSRX on Junos 26.2R1. The details, when present,
//! are in `<policy-log>` and `<policy-application-services>` next to the action;
//! those names come from Juniper's published 25.4 schema and have not been seen
//! filled in on a device. That schema gives most services a status text, and the
//! CLI shows `disabled` for one that is off, so `disabled` is not listed.
//!
//! # Conditions
//!
//! A rule can also depend on dynamic applications, URL categories, a scheduler
//! or a login. Each has its own field, so such a rule does not look like an
//! ordinary one. The action flags a scheduler (`<scheduled/>`) or a login
//! (`<firewall-authentication/>`); the names are in elements next to it. All
//! these names come from Juniper's published 25.4 schema and have **not** been
//! seen on a device yet. Whatever cannot be read shows as `unspecified`, and
//! action flags no field covers are named in `other_action_flags`.
//!
//! ```xml
//! <security-policies>
//!   <security-context>
//!     <context-information>
//!       <source-zone-name>trust</source-zone-name>
//!       <destination-zone-name>untrust</destination-zone-name>
//!     </context-information>
//!     <policies>
//!       <policy-information>
//!         <policy-name>policy1</policy-name>
//!         <policy-state>enabled</policy-state>
//!         <policy-identifier>4</policy-identifier>
//!         <policy-sequence-number>1</policy-sequence-number>
//!         <source-addresses>
//!           <source-address><address-name>any</address-name></source-address>
//!         </source-addresses>
//!         <destination-addresses>
//!           <destination-address><address-name>any</address-name></destination-address>
//!         </destination-addresses>
//!         <applications>
//!           <application><application-name>any</application-name></application>
//!         </applications>
//!         <policy-action>
//!           <action-type>permit</action-type>
//!           <log/>
//!         </policy-action>
//!       </policy-information>
//!     </policies>
//!   </security-context>
//! </security-policies>
//! ```

use crate::{SrxError, SrxToolResponse};
use rust_junosmcp_core::device_manager::PooledDevice;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};

/// Default page size (Junos branch SRX policy tables are bounded — low
/// thousands — so `limit`/`offset` is a page guard, not a hard cap).
pub const DEFAULT_POLICY_LIMIT: u32 = 500;

// ── Public types ──────────────────────────────────────────────────────────────

/// Arguments for `srx_list_policies`.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(transform = rust_junosmcp_core::schema_alias::router_name_alias)]
pub struct PolicyListArgs {
    /// Device name (aliased as router_name).
    #[serde(alias = "router_name")]
    pub router: String,
    /// Restrict to this source zone. Omit with `to_zone` to enumerate all context pairs.
    #[serde(default)]
    pub from_zone: Option<String>,
    /// Restrict to this destination zone. Omit with `from_zone` to enumerate all context pairs.
    #[serde(default)]
    pub to_zone: Option<String>,
    /// Restrict to an exact policy name.
    #[serde(default)]
    pub policy_name: Option<String>,
    /// Also fetch and join per-policy hit counts (a second RPC round trip).
    /// Default false. See module docs for the (live-confirmed) RPC tag.
    #[serde(default)]
    pub include_hit_counts: bool,
    /// Maximum number of policies to return.
    #[serde(default = "default_limit")]
    pub limit: u32,
    /// Number of policies to skip before collecting `limit`.
    #[serde(default)]
    pub offset: u32,
    /// Include raw XML from device in response. Default false.
    #[serde(default)]
    pub include_raw: bool,
}

fn default_limit() -> u32 {
    DEFAULT_POLICY_LIMIT
}

/// Policy action, including services attached to a permit (IDP/UTM/etc.).
#[derive(Debug, Serialize, JsonSchema, PartialEq, Eq, Clone)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum PolicyAction {
    /// Traffic is permitted.
    Permit,
    /// Traffic is silently dropped.
    Deny,
    /// Traffic is dropped with a rejection (e.g. TCP RST / ICMP unreachable).
    Reject,
    /// Traffic is permitted with one or more services attached (IDP, UTM, …).
    PermitWithServices {
        /// Same list as the rule's `services`, e.g. `["idp", "utm"]`.
        services: Vec<String>,
    },
}

/// Administrative state of a policy. Read from the required `<policy-state>`
/// element — a `deactivate`d (disabled) policy never matches traffic, so
/// reporting it without this field makes a dead rule look live (Percy H2,
/// MEC-83).
#[derive(Debug, Serialize, JsonSchema, PartialEq, Eq, Clone, Copy)]
#[serde(rename_all = "snake_case")]
pub enum PolicyState {
    /// Policy is active and evaluated for matching traffic.
    Enabled,
    /// Policy is configured but deactivated; never matches traffic.
    Disabled,
}

/// Session logging configuration for a policy.
#[derive(Debug, Serialize, JsonSchema, PartialEq, Eq, Clone, Copy, Default)]
#[serde(rename_all = "snake_case")]
pub enum PolicyLog {
    /// No session logging.
    #[default]
    None,
    /// Log at session initiation only.
    SessionInit,
    /// Log at session close only.
    SessionClose,
    /// Log at both session initiation and close.
    Both,
    /// Sessions are logged, but the reply does not say when.
    Enabled,
}

/// One security policy entry.
#[derive(Debug, Serialize, JsonSchema, PartialEq, Eq, Clone)]
pub struct SecurityPolicy {
    /// Source zone. `"any"` for a global policy.
    pub from_zone: String,
    /// Destination zone. `"any"` for a global policy.
    pub to_zone: String,
    /// Policy name.
    pub name: String,
    /// Source zones a global policy names. Left out when it applies to any.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub source_zones: Vec<String>,
    /// Destination zones a global policy names. Left out when it applies to any.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub destination_zones: Vec<String>,
    /// Administrative state. `Disabled` policies never match traffic.
    pub state: PolicyState,
    /// Evaluation order within its zone-pair context.
    pub sequence: u32,
    /// Unresolved source address/address-set names.
    pub source_addresses: Vec<String>,
    /// Unresolved destination address/address-set names.
    pub destination_addresses: Vec<String>,
    /// Unresolved application/application-set names.
    pub applications: Vec<String>,
    /// Action taken for matching traffic.
    pub action: PolicyAction,
    /// Services attached to the rule, whatever its action (IDP, UTM, …), by the
    /// device's own names. `"unspecified"` when it does not name them.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub services: Vec<String>,
    /// Dynamic applications (AppID) and groups the rule matches on.
    /// `"unspecified"` stands for an entry that could not be read.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub dynamic_applications: Vec<String>,
    /// URL categories the rule matches on. `"unspecified"` stands for an entry
    /// that could not be read.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub url_categories: Vec<String>,
    /// Scheduler that limits when the rule applies. `"unspecified"` when the
    /// device does not name it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scheduler: Option<String>,
    /// Login the rule asks for, by the device's own type name.
    /// `"unspecified"` when the device does not name it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub firewall_authentication: Option<String>,
    /// Action flags of the rule that no other field covers, by the device's own
    /// names. They may change what the rule does.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub other_action_flags: Vec<String>,
    /// Session logging configuration.
    pub log: PolicyLog,
    /// Hit count, when `include_hit_counts` was requested and the join
    /// succeeded for this policy. `None` otherwise — never a stand-in zero;
    /// `hit_count_warning` then explains the gap.
    pub hit_count: Option<u64>,
}

/// Result of listing security policies.
#[derive(Debug, Serialize, JsonSchema, PartialEq, Eq)]
pub struct PolicyListData {
    /// Policies matching the request, after `offset`/`limit`.
    pub policies: Vec<SecurityPolicy>,
    /// True if more policies existed beyond `limit`.
    pub truncated: bool,
    /// Total policies found before `offset`/`limit` was applied.
    pub total_count: u32,
    /// Set when `include_hit_counts` was requested but some policies (counted
    /// before `offset`/`limit`) have no hit count. Those counts are unknown,
    /// not zero.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hit_count_warning: Option<String>,
}

/// Key a hit count is joined on: `(from_zone, to_zone, policy_name)`.
type PolicyKey = (String, String, String);

/// Outcome of a requested hit-count fetch.
#[derive(Debug, Default)]
pub struct HitCounts {
    counts: HashMap<PolicyKey, u64>,
    /// Why counts may be missing, when the reply could not be fully read.
    problem: Option<String>,
}

impl HitCounts {
    fn failed(problem: &str) -> Self {
        Self {
            counts: HashMap::new(),
            problem: Some(problem.to_string()),
        }
    }
}

// ── `run()` — async entry point ───────────────────────────────────────────────

/// Run `get-firewall-policies` (and optionally the hit-count RPC) against a
/// pooled device.
pub async fn run(
    device: &mut PooledDevice,
    args: PolicyListArgs,
) -> Result<SrxToolResponse<PolicyListData>, SrxError> {
    if args.router.trim().is_empty() {
        return Err(SrxError::InvalidInput("router must not be empty".into()));
    }
    let mut exec = device
        .rpc()
        .map_err(|e| SrxError::Transport(rust_junosmcp_core::JmcpError::from(e)))?;

    let mut call_args: Vec<(&str, &str)> = Vec::new();
    if let Some(z) = args.from_zone.as_deref() {
        call_args.push(("from-zone", z));
    }
    if let Some(z) = args.to_zone.as_deref() {
        call_args.push(("to-zone", z));
    }
    if let Some(n) = args.policy_name.as_deref() {
        call_args.push(("policy-name", n));
    }
    let reply = exec
        .call("get-firewall-policies", &call_args)
        .await
        .map_err(|e| SrxError::Transport(rust_junosmcp_core::JmcpError::from(e)))?;

    let hit_counts = if args.include_hit_counts {
        match exec
            .call("get-security-policies-hit-count", &call_args)
            .await
        {
            Ok(xml) => match parse_hit_counts(&xml) {
                Ok(hit_counts) => Some(hit_counts),
                Err(e) => {
                    tracing::warn!(
                        router = %args.router,
                        error = %e,
                        "get-security-policies-hit-count reply did not match expected schema; \
                         returning policies without hit counts"
                    );
                    Some(HitCounts::failed(
                        "the hit-count reply was not readable XML",
                    ))
                }
            },
            Err(e) => {
                tracing::warn!(
                    router = %args.router,
                    error = %e,
                    "get-security-policies-hit-count RPC failed; returning policies without hit counts"
                );
                Some(HitCounts::failed("the hit-count RPC failed"))
            }
        }
    } else {
        None
    };

    let mut parsed = parse(&reply, hit_counts.as_ref(), args.offset, args.limit)?;
    if args.include_raw {
        parsed = parsed.with_raw(reply);
    }
    Ok(parsed)
}

// ── Parser ────────────────────────────────────────────────────────────────────

/// Parse a `get-firewall-policies` reply body into a typed, paginated
/// `SrxToolResponse`. Pure, unit-testable entry point.
pub fn parse(
    reply_xml: &str,
    hit_counts: Option<&HitCounts>,
    offset: u32,
    limit: u32,
) -> Result<SrxToolResponse<PolicyListData>, SrxError> {
    let re_nodes = crate::xml::multi_re_split(reply_xml)?;
    if re_nodes.is_empty() {
        return Err(unread_reply(["multi-routing-engine-results".to_string()]));
    }

    // Chassis cluster: policy config is synced, but defensively de-duplicate
    // identical policies by (from_zone, to_zone, name) across nodes rather
    // than assuming a single-element result.
    let mut seen: std::collections::HashSet<(String, String, String)> =
        std::collections::HashSet::new();
    let mut all_policies: Vec<SecurityPolicy> = Vec::new();

    for re_node in &re_nodes {
        let doc = roxmltree::Document::parse(&re_node.inner_xml)
            .map_err(|e| SrxError::Parse(format!("roxmltree: {e}")))?;
        if let Some((tag, message)) = crate::xml::rpc_error_parts(&doc) {
            if tag == "not-configured" {
                tracing::debug!(node = %re_node.re_name, "skipping node: not configured");
                continue;
            }
            // A per-node rpc-error that is not genuine absence (e.g.
            // permission denied) must not be silently read as "no policies
            // configured" — that under-reports what the firewall actually
            // permits (Percy M5, MEC-83).
            return Err(SrxError::Rpc {
                tag,
                severity: "error".into(),
                message,
            });
        }

        let mut node_has_policies = false;
        for ctx in doc
            .descendants()
            .filter(|n| n.is_element() && n.tag_name().name() == "security-context")
        {
            let ctx_info = ctx
                .children()
                .find(|n| n.is_element() && n.tag_name().name() == "context-information");
            let from_zone = ctx_info
                .as_ref()
                .and_then(|c| child_text(c, "source-zone-name"))
                .unwrap_or_else(|| "any".to_string());
            let to_zone = ctx_info
                .as_ref()
                .and_then(|c| child_text(c, "destination-zone-name"))
                .unwrap_or_else(|| "any".to_string());

            // One `<policies>` may hold every rule of the zone pair, or each
            // rule may have its own.
            for pi in ctx
                .descendants()
                .filter(|n| n.is_element() && n.tag_name().name() == "policy-information")
            {
                node_has_policies = true;
                let policy = parse_policy_information(&pi, &from_zone, &to_zone)?;
                let key = (
                    policy.from_zone.clone(),
                    policy.to_zone.clone(),
                    policy.name.clone(),
                );
                if seen.insert(key) {
                    all_policies.push(policy);
                }
            }
        }
        if !node_has_policies && !says_no_policies(&doc) {
            return Err(unread_reply(element_names(doc.root().descendants())));
        }
    }

    let mut hit_count_warning = None;
    if let Some(hc) = hit_counts {
        for p in &mut all_policies {
            let key = (p.from_zone.clone(), p.to_zone.clone(), p.name.clone());
            p.hit_count = hc.counts.get(&key).copied();
        }
        let missing = all_policies
            .iter()
            .filter(|p| p.hit_count.is_none())
            .count();
        if missing > 0 {
            let problem = hc
                .problem
                .as_deref()
                .unwrap_or("the hit-count reply has no entry for them");
            hit_count_warning = Some(format!(
                "hit count unknown for {missing} of {} policies: {problem}",
                all_policies.len()
            ));
        }
    }

    let total_count = all_policies.len() as u32;
    let start = offset.min(total_count) as usize;
    let end = start.saturating_add(limit as usize).min(all_policies.len());
    let truncated = (end as u32) < total_count;
    let policies = all_policies[start..end].to_vec();

    Ok(SrxToolResponse::active(PolicyListData {
        policies,
        truncated,
        total_count,
        hit_count_warning,
    }))
}

/// Most reply element names quoted in one message.
const MAX_UNREAD_NAMES: usize = 20;

fn capped_names(names: BTreeSet<String>) -> String {
    let dropped = names.len().saturating_sub(MAX_UNREAD_NAMES);
    let listed: Vec<_> = names.into_iter().take(MAX_UNREAD_NAMES).collect();
    let more = if dropped > 0 {
        format!(" and {dropped} more")
    } else {
        String::new()
    };
    format!("{}{more}", listed.join(", "))
}

/// Structure of a policy reply that holds no policies.
const EMPTY_REPLY_STRUCTURE: &[&str] = &[
    "rpc-reply",
    "security-policies",
    "security-policies-information",
    "security-context",
    "context-information",
    "policies",
];

/// Values a policy reply may carry next to its policies.
const EMPTY_REPLY_VALUES: &[&str] = &[
    "logical-system-name",
    "default-policy",
    "default-policy-log-profile-id",
    "pre-id-default-policy",
    "default-http-mux-policy",
    "source-zone-name",
    "destination-zone-name",
];

/// Whether a reply without `<policy-information>` really says there are no
/// policies: it has the policy container, and nothing else we cannot read.
fn says_no_policies(doc: &roxmltree::Document<'_>) -> bool {
    let has_container = doc.descendants().any(|n| {
        matches!(
            n.tag_name().name(),
            "security-policies" | "security-policies-information"
        )
    });
    has_container
        && doc.descendants().all(|n| {
            let name = n.tag_name().name();
            if n.is_element() {
                return EMPTY_REPLY_STRUCTURE.contains(&name) || EMPTY_REPLY_VALUES.contains(&name);
            }
            let is_value = n
                .parent()
                .is_some_and(|p| EMPTY_REPLY_VALUES.contains(&p.tag_name().name()));
            !n.is_text() || is_value || n.text().is_none_or(|t| t.trim().is_empty())
        })
}

/// Error for a policy reply that held no readable policy. Names elements only,
/// never their text.
fn unread_reply(elements: impl IntoIterator<Item = String>) -> SrxError {
    SrxError::Parse(format!(
        "no policies could be read from the get-firewall-policies reply, and it does not say \
         there are none; reply elements: {}",
        capped_names(elements.into_iter().collect())
    ))
}

/// Parse the hit-count reply. Accepts both
/// shapes from the module docs, wherever the entries sit in the reply.
/// Per-node errors, and element names that kept a count from being read, land
/// in [`HitCounts::problem`].
fn parse_hit_counts(reply_xml: &str) -> Result<HitCounts, SrxError> {
    let re_nodes = crate::xml::multi_re_split(reply_xml)?;
    let mut counts = HashMap::new();
    let mut problems: Vec<String> = Vec::new();
    let mut unread_names: BTreeSet<String> = BTreeSet::new();
    for re_node in &re_nodes {
        let doc = roxmltree::Document::parse(&re_node.inner_xml)
            .map_err(|e| SrxError::Parse(format!("roxmltree: {e}")))?;
        if let Some((tag, _)) = crate::xml::rpc_error_parts(&doc) {
            // Hit counts are enrichment (see module docs): any per-node
            // error, including a real one, degrades that node's counts
            // rather than failing the whole join — the caller already
            // treats a hit-count RPC/parse failure as "no hit counts", never
            // as "no policies".
            if tag != "not-configured" {
                tracing::debug!(node = %re_node.re_name, error_tag = %tag, "hit-count node error");
                let node = match re_node.re_name.as_str() {
                    "" => "the device",
                    name => name,
                };
                problems.push(format!("{node} refused the hit-count request ({tag})"));
            }
            continue;
        }
        let entries: Vec<_> = doc
            .descendants()
            .filter(|n| match n.tag_name().name() {
                "policy-hit-count-entry" => true,
                "policy-hit-count" => security_context(n).is_some(),
                _ => false,
            })
            .collect();
        if entries.is_empty() {
            unread_names.extend(element_names(doc.root().descendants()));
        }
        for entry in entries {
            match parse_hit_count_entry(&entry) {
                Some((key, count)) => {
                    counts.insert(key, count);
                }
                None => unread_names.extend(element_names(entry.descendants())),
            }
        }
    }

    if !unread_names.is_empty() {
        problems.push(format!(
            "could not read a count from these reply elements: {}",
            capped_names(unread_names)
        ));
    }
    let problem = (!problems.is_empty()).then(|| problems.join("; "));
    Ok(HitCounts { counts, problem })
}

/// Read one hit-count entry in either shape. `None` when its policy name,
/// count or zones cannot be read — zones are never guessed.
fn parse_hit_count_entry(entry: &roxmltree::Node<'_, '_>) -> Option<(PolicyKey, u64)> {
    // Zones come from the entry's own context, not from the whole document:
    // identically-named policies in other zone pairs must keep their own
    // counts (Percy M8).
    let context = security_context(entry);
    let zone = |entry_tag: &str, context_tag: &str| {
        child_text(entry, entry_tag).or_else(|| {
            let zone_name = context?
                .children()
                .find(|n| n.tag_name().name() == "context-information")
                .and_then(|info| child_text(&info, context_tag));
            Some(zone_name.unwrap_or_else(|| "any".to_string()))
        })
    };
    let from_zone = zone("policy-hit-count-from-zone", "source-zone-name")?;
    let to_zone = zone("policy-hit-count-to-zone", "destination-zone-name")?;
    let name = child_text(entry, "policy-hit-count-policy-name")
        .or_else(|| child_text(entry, "policy-name"))?;
    let count = child_text(entry, "policy-hit-count-count")
        .or_else(|| child_text(entry, "hit-count"))?
        .parse()
        .ok()?;
    // The policy list has "any" as the zones of a global rule.
    let listed = |zone: String| match zone.as_str() {
        "junos-global" => "any".to_string(),
        _ => zone,
    };
    Some(((listed(from_zone), listed(to_zone), name), count))
}

fn security_context<'a, 'input>(
    node: &roxmltree::Node<'a, 'input>,
) -> Option<roxmltree::Node<'a, 'input>> {
    node.ancestors()
        .find(|n| n.tag_name().name() == "security-context")
}

fn element_names<'a, 'input: 'a>(
    nodes: impl Iterator<Item = roxmltree::Node<'a, 'input>>,
) -> impl Iterator<Item = String> {
    nodes
        .filter(|n| n.is_element())
        .map(|n| n.tag_name().name().to_string())
}

// ── Helpers ───────────────────────────────────────────────────────────────────

fn child_text(node: &roxmltree::Node<'_, '_>, tag_name: &str) -> Option<String> {
    node.children()
        .find(|n| n.is_element() && n.tag_name().name() == tag_name)
        .and_then(|n| n.text())
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
}

fn parse_name_list(
    container: &roxmltree::Node<'_, '_>,
    item_tag: &str,
    name_tag: &str,
) -> Vec<String> {
    container
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == item_tag)
        .filter_map(|item| child_text(&item, name_tag))
        .collect()
}

/// Children of `<policy-information>` this parser understands. Anything else
/// — including a source/destination-negate flag, which Junos schema
/// documentation does not name consistently and this crate has not
/// live-verified — must fail closed rather than be silently dropped, so a
/// negated match cannot be misread as a positive one (Percy H2, MEC-83).
const KNOWN_POLICY_INFORMATION_CHILDREN: &[&str] = &[
    "policy-name",
    "policy-description",
    "policy-state",
    "policy-identifier",
    "policy-sequence-number",
    "source-addresses",
    "destination-addresses",
    "applications",
    "policy-action",
    "policy-application-services",
    "policy-log",
    "policy-dynamic-applications",
    "policy-url-categories",
    "policy-scheduler",
    "policy-firewall-authentication",
    "multiple-source-zones",
    "multiple-destination-zones",
];

/// Children of `<policy-action>` that another field reports, or that do not
/// change which traffic the rule matches or what happens to it. All others are
/// named in `other_action_flags`.
const KNOWN_ACTION_CHILDREN: &[&str] = &[
    "action-type",
    "application-services",
    "count",
    "firewall-authentication",
    "log",
    "policy-log",
    "policy-tcp-options",
    "scheduled",
];

/// Children of `<policy-information>` that are accepted only at the value that
/// restricts nothing: `(field, elements inside it, text)`. This tool does not
/// report them, so any other value is refused like an unknown child.
const DEFAULT_ONLY_CHILDREN: &[(&str, &[&str], &str)] = &[
    ("scope-policy-identifier", &[], "0"),
    ("log-profile-id", &[], "0"),
    ("source-vrfs", &["source-vrf", "source-vrf-name"], "any"),
    (
        "destination-vrfs",
        &["destination-vrf", "destination-vrf-name"],
        "any",
    ),
    ("source-identities", &[], ""),
    ("destination-identity-context", &[], ""),
    (
        "source-identities-feeds",
        &["source-identity-feed", "feed-name"],
        "any",
    ),
    (
        "destination-identities-feeds",
        &["destination-identity-feed", "feed-name"],
        "any",
    ),
    ("source-tags", &["source-tag", "gbp-src-tag"], "0"),
    ("destination-tags", &["destination-tag", "gbp-dst-tag"], "0"),
];

/// Whether `field` holds exactly the given elements and text.
fn holds_exactly(field: &roxmltree::Node<'_, '_>, elements: &[&str], text: &str) -> bool {
    let inside = field.descendants().skip(1);
    let found_text: String = inside
        .clone()
        .filter(|n| n.is_text())
        .filter_map(|n| n.text())
        .collect();
    element_names(inside).eq(elements.iter().copied()) && found_text.trim() == text
}

/// Reported when the device says a rule has something but does not name it.
const UNSPECIFIED: &str = "unspecified";

fn child<'a, 'input>(
    node: &roxmltree::Node<'a, 'input>,
    tag_name: &str,
) -> Option<roxmltree::Node<'a, 'input>> {
    node.children().find(|n| n.tag_name().name() == tag_name)
}

/// Zones a global rule lists for itself; empty when it applies to any zone. A
/// rule of a zone pair lists none. Anything else is refused, because the rule
/// would look broader than it is.
fn listed_zones(
    pi: &roxmltree::Node<'_, '_>,
    list_tag: &str,
    zone_tag: &str,
    name_tag: &str,
    is_global: bool,
) -> Result<Vec<String>, SrxError> {
    let Some(list) = child(pi, list_tag) else {
        return Ok(Vec::new());
    };
    let zones = parse_name_list(&list, zone_tag, name_tag);
    let expected_elements = zones.iter().flat_map(|_| [zone_tag, name_tag]);
    let has_loose_text = list
        .children()
        .any(|n| n.is_text() && !n.text().unwrap_or_default().trim().is_empty());
    if has_loose_text
        || !element_names(list.descendants().skip(1)).eq(expected_elements)
        || (!is_global && !zones.is_empty())
    {
        return Err(SrxError::Parse(format!(
            "<policy-information> child <{list_tag}> is not readable: refusing to report this \
             policy without it, because it would look broader than it is"
        )));
    }
    if zones == ["any"] {
        return Ok(Vec::new());
    }
    Ok(zones)
}

/// Services attached to a rule. An unknown service is listed like any other;
/// only one the device marks `disabled` is left out.
fn attached_services(
    pi: &roxmltree::Node<'_, '_>,
    action_node: &roxmltree::Node<'_, '_>,
) -> Vec<String> {
    let flag = child(action_node, "application-services");
    let status = child(pi, "policy-application-services");
    let mut services = BTreeSet::new();
    let mut unnamed = false;
    for entry in flag.iter().chain(&status).flat_map(|n| n.children()) {
        let text = entry.text().unwrap_or_default().trim();
        if entry.is_element() {
            if !text.eq_ignore_ascii_case("disabled") {
                services.insert(entry.tag_name().name().to_string());
            }
        } else if entry.is_text() && !text.is_empty() {
            unnamed = true;
        }
    }
    if unnamed || (flag.is_some() && services.is_empty()) {
        services.insert(UNSPECIFIED.to_string());
    }
    services.into_iter().collect()
}

/// Names in a list of match conditions such as `<policy-dynamic-applications>`.
/// Anything there that cannot be read adds `"unspecified"`, so the rule never
/// looks unconditional.
fn condition_names(
    pi: &roxmltree::Node<'_, '_>,
    list_tag: &str,
    name_tags: &[&str],
) -> Vec<String> {
    let Some(list) = child(pi, list_tag) else {
        return Vec::new();
    };
    let mut names = BTreeSet::new();
    // An empty list is how a device says there is no such condition.
    let mut unread = list
        .children()
        .any(|n| n.is_text() && !n.text().unwrap_or_default().trim().is_empty());
    for entry in list.children().filter(|n| n.is_element()) {
        let mut named = false;
        for field in entry.children().filter(|n| n.is_element()) {
            let tag = field.tag_name().name();
            let text = field.text().unwrap_or_default().trim();
            if name_tags.contains(&tag) && !text.is_empty() {
                names.insert(text.to_string());
                named = true;
            } else if !tag.ends_with("-id") {
                unread = true;
            }
        }
        unread |= !named;
    }
    if unread {
        names.insert(UNSPECIFIED.to_string());
    }
    names.into_iter().collect()
}

/// A condition the action only flags (`flag_tag`), with its name in
/// `details_tag` next to the action. Either one is enough to report it.
fn flagged_condition(
    pi: &roxmltree::Node<'_, '_>,
    action_node: &roxmltree::Node<'_, '_>,
    flag_tag: &str,
    details_tag: &str,
    name_tag: &str,
) -> Option<String> {
    let details = child(pi, details_tag);
    if details.is_none() && child(action_node, flag_tag).is_none() {
        return None;
    }
    let name = details.and_then(|d| child_text(&d, name_tag));
    Some(name.unwrap_or_else(|| UNSPECIFIED.to_string()))
}

/// Session logging of a rule. `<policy-log>` says when; a bare `<log/>` in the
/// action only says that sessions are logged.
fn session_logging(
    pi: &roxmltree::Node<'_, '_>,
    action_node: &roxmltree::Node<'_, '_>,
) -> PolicyLog {
    let policy_log = child(pi, "policy-log").or_else(|| child(action_node, "policy-log"));
    let events: Vec<_> = policy_log
        .iter()
        .flat_map(|n| n.children())
        .filter(|n| n.is_element())
        .map(|n| n.tag_name().name())
        .collect();
    let has = |names: [&str; 2]| events.iter().any(|event| names.contains(event));
    match (
        has(["log-session-creation", "session-init"]),
        has(["log-session-close", "session-close"]),
    ) {
        (true, true) => PolicyLog::Both,
        (true, false) => PolicyLog::SessionInit,
        (false, true) => PolicyLog::SessionClose,
        (false, false) if !events.is_empty() || child(action_node, "log").is_some() => {
            PolicyLog::Enabled
        }
        (false, false) => PolicyLog::None,
    }
}

fn parse_policy_information(
    pi: &roxmltree::Node<'_, '_>,
    from_zone: &str,
    to_zone: &str,
) -> Result<SecurityPolicy, SrxError> {
    for child in pi.children().filter(|n| n.is_element()) {
        let tag = child.tag_name().name();
        if let Some((_, elements, text)) = DEFAULT_ONLY_CHILDREN.iter().find(|(f, ..)| *f == tag) {
            if holds_exactly(&child, elements, text) {
                continue;
            }
            return Err(SrxError::Parse(format!(
                "<policy-information> child <{tag}> is not at its default value: refusing to \
                 report this policy without it, because it would look broader than it is"
            )));
        }
        if !KNOWN_POLICY_INFORMATION_CHILDREN.contains(&tag) {
            return Err(SrxError::Parse(format!(
                "unrecognised <policy-information> child <{tag}>: refusing to report this \
                 policy rather than silently drop a match criterion the parser doesn't \
                 understand (e.g. a negated address/application match)"
            )));
        }
    }

    let is_global = from_zone == "any" && to_zone == "any";
    let name = child_text(pi, "policy-name")
        .ok_or_else(|| SrxError::schema_mismatch("get-firewall-policies", "policy-name"))?;
    let state = match child_text(pi, "policy-state").as_deref() {
        Some("enabled") => PolicyState::Enabled,
        Some("disabled") => PolicyState::Disabled,
        Some(other) => {
            return Err(SrxError::Parse(format!(
                "unrecognised policy-state value: {other}"
            )));
        }
        None => {
            return Err(SrxError::schema_mismatch(
                "get-firewall-policies",
                "policy-state",
            ));
        }
    };
    let sequence: u32 = child_text(pi, "policy-sequence-number")
        .and_then(|t| t.parse().ok())
        .unwrap_or(0);

    let source_addresses = pi
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "source-addresses")
        .map(|c| parse_name_list(&c, "source-address", "address-name"))
        .unwrap_or_default();
    let destination_addresses = pi
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "destination-addresses")
        .map(|c| parse_name_list(&c, "destination-address", "address-name"))
        .unwrap_or_default();
    let applications = pi
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "applications")
        .map(|c| parse_name_list(&c, "application", "application-name"))
        .unwrap_or_default();

    let action_node = pi
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "policy-action")
        .ok_or_else(|| SrxError::schema_mismatch("get-firewall-policies", "policy-action"))?;
    let action_type = child_text(&action_node, "action-type")
        .ok_or_else(|| SrxError::schema_mismatch("get-firewall-policies", "action-type"))?;

    let services = attached_services(pi, &action_node);
    let action = match action_type.as_str() {
        "permit" if !services.is_empty() => PolicyAction::PermitWithServices {
            services: services.clone(),
        },
        "permit" => PolicyAction::Permit,
        "deny" => PolicyAction::Deny,
        "reject" => PolicyAction::Reject,
        other => {
            return Err(SrxError::Parse(format!(
                "unrecognised policy action-type: {other}"
            )));
        }
    };

    Ok(SecurityPolicy {
        from_zone: from_zone.to_string(),
        to_zone: to_zone.to_string(),
        name,
        source_zones: listed_zones(
            pi,
            "multiple-source-zones",
            "source-zone",
            "source-zone-name",
            is_global,
        )?,
        destination_zones: listed_zones(
            pi,
            "multiple-destination-zones",
            "destination-zone",
            "destination-zone-name",
            is_global,
        )?,
        state,
        sequence,
        source_addresses,
        destination_addresses,
        applications,
        action,
        services,
        dynamic_applications: condition_names(
            pi,
            "policy-dynamic-applications",
            &["dynamic-application-name", "dynamic-application-group-name"],
        ),
        url_categories: condition_names(pi, "policy-url-categories", &["url-category-name"]),
        scheduler: flagged_condition(
            pi,
            &action_node,
            "scheduled",
            "policy-scheduler",
            "attached-scheduler-name",
        ),
        firewall_authentication: flagged_condition(
            pi,
            &action_node,
            "firewall-authentication",
            "policy-firewall-authentication",
            "authentication-type",
        ),
        other_action_flags: element_names(action_node.children())
            .filter(|tag| !KNOWN_ACTION_CHILDREN.contains(&tag.as_str()))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect(),
        log: session_logging(pi, &action_node),
        hit_count: None,
    })
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use pretty_assertions::assert_eq;

    fn fixture(name: &str) -> String {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/list_policies")
            .join(name);
        std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("reading fixture {}: {e}", path.display()))
    }

    #[test]
    fn no_policies_yields_empty_active() {
        let xml = fixture("no_policies.xml");
        let resp = parse(&xml, None, 0, 500).expect("parse should not error");
        let data = resp.data.expect("data present");
        assert!(data.policies.is_empty());
        assert_eq!(data.total_count, 0);
        assert!(!data.truncated);
    }

    #[test]
    fn single_zone_pair_multiple_policies() {
        let xml = fixture("zone_pair_multiple.xml");
        let resp = parse(&xml, None, 0, 500).expect("parse should not error");
        let data = resp.data.expect("data present");
        assert_eq!(data.policies.len(), 2);
        assert_eq!(data.policies[0].from_zone, "trust");
        assert_eq!(data.policies[0].to_zone, "untrust");
        assert_eq!(data.policies[0].name, "allow-web");
        assert_eq!(data.policies[0].sequence, 1);
        assert_eq!(data.policies[0].source_addresses, vec!["any".to_string()]);
        assert_eq!(data.policies[0].action, PolicyAction::Permit);
    }

    #[test]
    fn every_rule_is_read_when_each_has_its_own_policies_container() {
        // Made-up names; the structure is what Junos 25.4R1 sends: one
        // `<policies>` per rule, not one per zone pair.
        let resp = parse(&fixture("one_container_per_rule.xml"), None, 0, 500).expect("parse");
        let data = resp.data.expect("data present");
        let rules: Vec<_> = data
            .policies
            .iter()
            .map(|p| (p.from_zone.as_str(), p.name.as_str(), p.sequence))
            .collect();
        assert_eq!(
            rules,
            [
                ("red", "example-web", 1),
                ("red", "example-dns", 2),
                ("red", "example-deny", 3),
                ("blue", "example-deny", 1),
            ]
        );
        assert_eq!(data.total_count, 4);
    }

    /// `xml` with the content of its first `<field>` replaced.
    fn with_content(xml: &str, field: &str, content: &str) -> String {
        let open = xml.find(&format!("<{field}")).expect("field present");
        let start = open + xml[open..].find('>').expect("tag closed") + 1;
        let end = start + xml[start..].find(&format!("</{field}>")).expect("end tag");
        format!("{}{content}{}", &xml[..start], &xml[end..])
    }

    #[test]
    fn default_only_fields_are_refused_at_any_other_value() {
        let xml = fixture("one_container_per_rule.xml");
        for (field, content) in [
            ("scope-policy-identifier", "7"),
            ("log-profile-id", "7"),
            // This fixture's rules belong to a zone pair, so they list no zones.
            (
                "multiple-source-zones",
                "<source-zone><source-zone-name>red</source-zone-name></source-zone>",
            ),
            (
                "multiple-destination-zones",
                "<destination-zone><destination-zone-name>red</destination-zone-name></destination-zone>",
            ),
            (
                "source-vrfs",
                "<source-vrf><source-vrf-name>example</source-vrf-name></source-vrf>",
            ),
            (
                "destination-vrfs",
                "<destination-vrf><destination-vrf-name>example</destination-vrf-name></destination-vrf>",
            ),
            ("source-identities", "example"),
            (
                "destination-identity-context",
                "<destination-context><role-name>example</role-name></destination-context>",
            ),
            (
                "source-identities-feeds",
                "<source-identity-feed><feed-name>example</feed-name></source-identity-feed>",
            ),
            (
                "destination-identities-feeds",
                "<destination-identity-feed><feed-name>example</feed-name></destination-identity-feed>",
            ),
            (
                "source-tags",
                "<source-tag><gbp-src-tag>7</gbp-src-tag></source-tag>",
            ),
            (
                "destination-tags",
                "<destination-tag><gbp-dst-tag>7</gbp-dst-tag></destination-tag>",
            ),
        ] {
            let err = parse(&with_content(&xml, field, content), None, 0, 500)
                .expect_err(&format!("{field} must be refused at a non-default value"));
            assert!(
                err.to_string().contains(&format!("<{field}>")),
                "{field}: {err}"
            );
        }
    }

    /// The first (permit) and last (deny) rule of the real-shaped fixture, with
    /// `flags` added to every action and `fields` to every rule.
    fn first_and_last(flags: &str, services: &str, fields: &str) -> [SecurityPolicy; 2] {
        let xml = fixture("one_container_per_rule.xml")
            .replace("</action-type>", &format!("</action-type>{flags}"))
            .replace(
                "<policy-application-services>",
                &format!("{fields}<policy-application-services>{services}"),
            );
        let resp = parse(&xml, None, 0, 500).expect("the list must not fail");
        let policies = resp.data.expect("data present").policies;
        assert_eq!(policies.len(), 4);
        [policies[0].clone(), policies[3].clone()]
    }

    fn permit_with(services: &[&str]) -> PolicyAction {
        PolicyAction::PermitWithServices {
            services: services.iter().map(|s| s.to_string()).collect(),
        }
    }

    #[test]
    fn bare_log_flag_reports_logging_without_guessing_when() {
        for rule in first_and_last("<log/>", "", "") {
            assert_eq!(rule.log, PolicyLog::Enabled);
        }
        for rule in first_and_last("<count/>", "", "") {
            assert_eq!(rule.log, PolicyLog::None);
        }
    }

    #[test]
    fn policy_log_element_says_when_sessions_are_logged() {
        let init = "<log-session-creation/>";
        let close = "<log-session-close/>";
        for (inside, expected) in [
            (init.to_string(), PolicyLog::SessionInit),
            (close.to_string(), PolicyLog::SessionClose),
            (format!("{init}{close}"), PolicyLog::Both),
            ("<example-event/>".to_string(), PolicyLog::Enabled),
        ] {
            let policy_log = format!("<policy-log>{inside}</policy-log>");
            for flags in ["", "<log/>"] {
                for rule in first_and_last(flags, "", &policy_log) {
                    assert_eq!(rule.log, expected, "{flags}{policy_log}");
                }
            }
        }
    }

    #[test]
    fn bare_services_flag_is_not_reported_as_a_plain_permit() {
        let [permit, _] = first_and_last("<application-services/>", "", "");
        assert_eq!(permit.action, permit_with(&["unspecified"]));
        assert_eq!(permit.services, ["unspecified"]);
    }

    #[test]
    fn named_services_are_listed_even_when_unknown() {
        let services = "<idp>enabled</idp><uac-policy>disabled</uac-policy>\
                        <security-intelligence>example-feed</security-intelligence>\
                        <example-service><example-name>x</example-name></example-service>";
        let expected = ["example-service", "idp", "security-intelligence"];
        for flags in ["", "<application-services/>"] {
            let [permit, deny] = first_and_last(flags, services, "");
            assert_eq!(permit.action, permit_with(&expected));
            assert_eq!(permit.services, expected);
            // A blocking rule keeps its action and still shows its services.
            assert_eq!(deny.action, PolicyAction::Deny);
            assert_eq!(deny.services, expected);
        }
    }

    #[test]
    fn disabled_services_leave_a_plain_permit() {
        let [permit, _] = first_and_last("", "<idp>disabled</idp><utm> Disabled </utm>", "");
        assert_eq!(permit.action, PolicyAction::Permit);
        assert!(permit.services.is_empty());
        // The device says something is attached, so do not contradict it.
        let [permit, _] = first_and_last("<application-services/>", "<idp>disabled</idp>", "");
        assert_eq!(permit.action, permit_with(&["unspecified"]));
    }

    #[test]
    fn unnamed_text_in_services_counts_as_a_service() {
        let [permit, _] = first_and_last("", "example text", "");
        assert_eq!(permit.action, permit_with(&["unspecified"]));
    }

    #[test]
    fn dynamic_applications_are_listed_in_every_schema_shape() {
        let fields = "<policy-dynamic-applications>\
            <policy-dynamic-application-name>\
              <dynamic-application-name>junos:EXAMPLE-B</dynamic-application-name>\
              <dynamic-application-id>7</dynamic-application-id>\
            </policy-dynamic-application-name>\
            <policy-dynamic-application>\
              <dynamic-application-name>junos:EXAMPLE-A</dynamic-application-name>\
            </policy-dynamic-application>\
            <policy-dynamic-application-group>\
              <dynamic-application-group-name>example-group</dynamic-application-group-name>\
              <dynamic-application-group-id>8</dynamic-application-group-id>\
            </policy-dynamic-application-group>\
          </policy-dynamic-applications>";
        for rule in first_and_last("", "", fields) {
            assert_eq!(
                rule.dynamic_applications,
                ["example-group", "junos:EXAMPLE-A", "junos:EXAMPLE-B"]
            );
        }
    }

    #[test]
    fn url_categories_are_listed_in_every_schema_shape() {
        let fields = "<policy-url-categories>\
            <policy-url-category-name>\
              <url-category-name>example-b</url-category-name>\
              <url-category-id>7</url-category-id>\
            </policy-url-category-name>\
            <policy-url-category>\
              <url-category-name>example-a</url-category-name>\
            </policy-url-category>\
          </policy-url-categories>";
        for rule in first_and_last("", "", fields) {
            assert_eq!(rule.url_categories, ["example-a", "example-b"]);
        }
    }

    #[test]
    fn unreadable_condition_entry_is_marked_not_dropped() {
        let entry = |inside: &str| {
            format!(
                "<policy-dynamic-applications>{inside}</policy-dynamic-applications>\
                 <policy-url-categories>{inside}</policy-url-categories>"
            )
        };
        for inside in [
            "example text",
            "<example-entry/>",
            "<example-entry><dynamic-application-id>7</dynamic-application-id></example-entry>",
            "<example-entry><dynamic-application-name/><url-category-name/></example-entry>",
        ] {
            let [rule, _] = first_and_last("", "", &entry(inside));
            assert_eq!(rule.dynamic_applications, ["unspecified"], "{inside}");
            assert_eq!(rule.url_categories, ["unspecified"], "{inside}");
        }
        // A readable name next to something unknown, such as an exclusion, or
        // next to an entry that has only a number.
        for (inside, after) in [
            ("<example-except/>", ""),
            (
                "",
                "<example-entry><dynamic-application-id>7</dynamic-application-id></example-entry>",
            ),
        ] {
            let fields = format!(
                "<policy-dynamic-applications><policy-dynamic-application>\
                 <dynamic-application-name>junos:EXAMPLE</dynamic-application-name>{inside}\
                 </policy-dynamic-application>{after}</policy-dynamic-applications>"
            );
            let [rule, _] = first_and_last("", "", &fields);
            assert_eq!(rule.dynamic_applications, ["junos:EXAMPLE", "unspecified"]);
        }
    }

    #[test]
    fn schedule_and_login_are_reported() {
        let details = "<policy-scheduler>\
              <attached-scheduler-name>example-hours</attached-scheduler-name>\
            </policy-scheduler>\
            <policy-firewall-authentication>\
              <authentication-type>pass-through</authentication-type>\
              <access-profile-name>example-profile</access-profile-name>\
            </policy-firewall-authentication>";
        for flags in ["", "<scheduled/><firewall-authentication/>"] {
            for rule in first_and_last(flags, "", details) {
                assert_eq!(rule.scheduler.as_deref(), Some("example-hours"));
                assert_eq!(
                    rule.firewall_authentication.as_deref(),
                    Some("pass-through")
                );
                assert!(rule.other_action_flags.is_empty());
            }
        }
    }

    #[test]
    fn schedule_or_login_without_details_is_unspecified() {
        for (flags, fields) in [
            ("<scheduled/>", ""),
            ("", "<policy-scheduler></policy-scheduler>"),
        ] {
            let [rule, _] = first_and_last(flags, "", fields);
            assert_eq!(rule.scheduler.as_deref(), Some("unspecified"));
            assert_eq!(rule.firewall_authentication, None);
        }
        for (flags, fields) in [
            ("<firewall-authentication/>", ""),
            (
                "",
                "<policy-firewall-authentication></policy-firewall-authentication>",
            ),
        ] {
            let [rule, _] = first_and_last(flags, "", fields);
            assert_eq!(rule.firewall_authentication.as_deref(), Some("unspecified"));
            assert_eq!(rule.scheduler, None);
        }
    }

    #[test]
    fn unknown_action_flags_are_named() {
        let known = "<log/><count/><application-services/>\
                     <policy-tcp-options><policy-tcp-options-syn-check>Yes\
                     </policy-tcp-options-syn-check></policy-tcp-options>";
        let unknown = "<uac-enabled/><example-flag>example-value</example-flag>";
        for rule in first_and_last(&format!("{known}{unknown}"), "", "") {
            assert_eq!(rule.other_action_flags, ["example-flag", "uac-enabled"]);
        }
        for rule in first_and_last(known, "", "") {
            assert!(rule.other_action_flags.is_empty());
        }
    }

    #[test]
    fn rule_without_conditions_leaves_the_new_fields_out() {
        let [rule, _] = first_and_last("", "", "");
        let json = serde_json::to_value(&rule).expect("serialize");
        for field in [
            "dynamic_applications",
            "url_categories",
            "scheduler",
            "firewall_authentication",
            "other_action_flags",
        ] {
            assert!(json.get(field).is_none(), "{field}");
        }
    }

    #[test]
    fn default_only_field_with_an_extra_element_is_refused() {
        let xml = fixture("one_container_per_rule.xml");
        for (field, value) in [
            (
                "source-vrfs",
                "<source-vrf><source-vrf-name>any</source-vrf-name></source-vrf>",
            ),
            (
                "source-tags",
                "<source-tag><gbp-src-tag>0</gbp-src-tag></source-tag>",
            ),
        ] {
            let altered = xml.replacen(value, &format!("{value}<example-except/>"), 1);
            assert_ne!(altered, xml);
            let err = parse(&altered, None, 0, 500).expect_err("must be refused");
            assert!(err.to_string().contains(&format!("<{field}>")), "{err}");
        }
    }

    #[test]
    fn reply_that_was_not_understood_is_an_error_not_an_empty_list() {
        let node = |body: &str| {
            format!(
                "<rpc-reply><multi-routing-engine-results>{body}</multi-routing-engine-results></rpc-reply>"
            )
        };
        let replies = [
            // Plain text instead of XML fields.
            "<output>\nFrom zone: red, To zone: blue\n  Policy: example-web\n</output>".to_string(),
            "<rpc-reply/>".to_string(),
            "<security-policies>\nFrom zone: red, To zone: blue\n</security-policies>".to_string(),
            // Renamed containers around, and in place of, the rules.
            fixture("one_container_per_rule.xml").replace("security-context", "example-context"),
            fixture("one_container_per_rule.xml").replace("policy-information", "example-rule"),
            node(""),
            // One readable node does not excuse an unreadable one.
            node(
                "<multi-routing-engine-item><re-name>node0</re-name><security-policies/>\
                 </multi-routing-engine-item><multi-routing-engine-item><re-name>node1</re-name>\
                 <output>Policy: example-web</output></multi-routing-engine-item>",
            ),
        ];
        for reply in replies {
            let result = parse(&reply, None, 0, 500);
            assert!(
                matches!(result, Err(SrxError::Parse(_))),
                "{reply}\n{result:?}"
            );
        }
    }

    #[test]
    fn unread_reply_error_names_elements_but_not_their_text() {
        let err = parse("<output>Policy: example-web</output>", None, 0, 500).expect_err("error");
        assert!(err.to_string().contains("output"), "{err}");
        assert!(!err.to_string().contains("example-web"), "{err}");
    }

    #[test]
    fn device_without_policies_still_yields_an_empty_list() {
        let xml = "<security-policies><default-policy>deny-all</default-policy>\
                   <default-policy-log-profile-id>0</default-policy-log-profile-id>\
                   <pre-id-default-policy>permit-all</pre-id-default-policy>\
                   <default-http-mux-policy>permit-all</default-http-mux-policy></security-policies>";
        let data = parse(xml, None, 0, 500).expect("parse").data.expect("data");
        assert!(data.policies.is_empty());
    }

    /// The real-shaped fixture as global rules: the context has no zones, and
    /// each rule lists its own.
    fn global_rules(source_zones: &[&str], destination_zones: &[&str]) -> Vec<SecurityPolicy> {
        let list = |tag: &str, zones: &[&str]| {
            let entry = |zone| format!("<{tag}><{tag}-name>{zone}</{tag}-name></{tag}>");
            zones.iter().map(entry).collect::<String>()
        };
        let mut xml = fixture("one_container_per_rule.xml")
            .replace(
                "</multiple-source-zones>",
                &format!(
                    "{}</multiple-source-zones>",
                    list("source-zone", source_zones)
                ),
            )
            .replace(
                "</multiple-destination-zones>",
                &format!(
                    "{}</multiple-destination-zones>",
                    list("destination-zone", destination_zones)
                ),
            );
        // Keep one context: rule names are unique within the global rules.
        let second = xml.rfind("<security-context>").expect("second context");
        let end = xml.rfind("</security-context>").expect("end") + "</security-context>".len();
        xml.replace_range(second..end, "");
        let xml = with_content(&xml, "context-information", "<global-context/>");
        let resp = parse(&xml, None, 0, 500).expect("the list must not fail");
        resp.data.expect("data present").policies
    }

    #[test]
    fn global_rules_for_any_zone_are_listed() {
        let rules = global_rules(&["any"], &["any"]);
        assert_eq!(rules.len(), 3);
        for rule in rules {
            assert_eq!((&*rule.from_zone, &*rule.to_zone), ("any", "any"));
            assert!(rule.source_zones.is_empty() && rule.destination_zones.is_empty());
        }
    }

    #[test]
    fn global_rules_keep_the_zones_they_name() {
        for rule in global_rules(&["red", "green"], &["blue"]) {
            assert_eq!((&*rule.from_zone, &*rule.to_zone), ("any", "any"));
            assert_eq!(rule.source_zones, ["red", "green"]);
            assert_eq!(rule.destination_zones, ["blue"]);
        }
        let [zone_pair_rule, _] = first_and_last("", "", "");
        let json = serde_json::to_value(&zone_pair_rule).expect("serialize");
        assert!(json.get("source_zones").is_none() && json.get("destination_zones").is_none());
    }

    #[test]
    fn unreadable_zones_of_a_global_rule_are_refused() {
        let xml = with_content(
            &fixture("one_container_per_rule.xml"),
            "context-information",
            "<global-context/>",
        );
        for content in [
            "red",
            "<source-zone/>",
            "<example-except/>",
            "<source-zone><source-zone-name>red</source-zone-name><example-except/></source-zone>",
        ] {
            let altered = with_content(&xml, "multiple-source-zones", content);
            let err = parse(&altered, None, 0, 500).expect_err("must be refused");
            assert!(
                err.to_string().contains("<multiple-source-zones>"),
                "{content}: {err}"
            );
        }
    }

    #[test]
    fn empty_condition_lists_are_no_condition() {
        // Devices send an empty list for a rule without URL categories.
        let empty = "<policy-dynamic-applications>\n</policy-dynamic-applications>\
                     <policy-url-categories>\n</policy-url-categories>";
        for rule in first_and_last("", "", empty) {
            assert!(rule.dynamic_applications.is_empty());
            assert!(rule.url_categories.is_empty());
        }
    }

    #[test]
    fn a_description_does_not_fail_the_list() {
        let [plain, _] = first_and_last("", "", "");
        let description = "<policy-description>example text</policy-description>";
        let [described, _] = first_and_last("", "", description);
        assert_eq!(described, plain);
    }

    #[test]
    fn global_policy_uses_any_zone() {
        let xml = fixture("global_policy.xml");
        let resp = parse(&xml, None, 0, 500).expect("parse should not error");
        let data = resp.data.expect("data present");
        assert_eq!(data.policies.len(), 1);
        assert_eq!(data.policies[0].from_zone, "any");
        assert_eq!(data.policies[0].to_zone, "any");
    }

    #[test]
    fn permit_with_services_captures_attached_services() {
        let xml = fixture("permit_with_services.xml");
        let resp = parse(&xml, None, 0, 500).expect("parse should not error");
        let data = resp.data.expect("data present");
        match &data.policies[0].action {
            PolicyAction::PermitWithServices { services } => {
                assert!(services.iter().any(|s| s.contains("idp")));
            }
            other => panic!("expected PermitWithServices, got {other:?}"),
        }
    }

    #[test]
    fn clustered_reply_dedupes_identical_policies() {
        let xml = fixture("clustered_identical.xml");
        let resp = parse(&xml, None, 0, 500).expect("parse should not error");
        let data = resp.data.expect("data present");
        assert_eq!(
            data.policies.len(),
            1,
            "identical policy on both nodes must dedupe"
        );
    }

    #[test]
    fn reserved_word_policy_name_not_special_cased() {
        let xml = fixture("reserved_word_name.xml");
        let resp = parse(&xml, None, 0, 500).expect("parse should not error");
        let data = resp.data.expect("data present");
        assert_eq!(data.policies[0].name, "default");
    }

    #[test]
    fn pagination_reports_truncated_and_total_count() {
        let xml = fixture("zone_pair_multiple.xml");
        let resp = parse(&xml, None, 0, 1).expect("parse should not error");
        let data = resp.data.expect("data present");
        assert_eq!(data.policies.len(), 1);
        assert_eq!(data.total_count, 2);
        assert!(data.truncated);
    }

    #[test]
    fn disabled_policy_reports_disabled_state() {
        // Percy H2 (MEC-83): a `deactivate`d policy must not read the same
        // as a live one — `state` must be surfaced and set to `Disabled`.
        let xml = fixture("disabled_policy.xml");
        let resp = parse(&xml, None, 0, 500).expect("parse should not error");
        let data = resp.data.expect("data present");
        assert_eq!(data.policies[0].state, PolicyState::Disabled);
    }

    #[test]
    fn enabled_policy_reports_enabled_state() {
        let xml = fixture("zone_pair_multiple.xml");
        let resp = parse(&xml, None, 0, 500).expect("parse should not error");
        let data = resp.data.expect("data present");
        assert_eq!(data.policies[0].state, PolicyState::Enabled);
    }

    #[test]
    fn unrecognised_policy_information_child_fails_closed() {
        // Percy H2 (MEC-83): an element this parser doesn't understand next
        // to `<source-addresses>` (e.g. a negate/exclusion flag) must error,
        // not be silently dropped — a denylist-style "ignore unknown
        // children" reads a negated match as a positive one.
        let xml = fixture("unrecognised_match_child.xml");
        let err = parse(&xml, None, 0, 500).expect_err("must fail closed on unknown child");
        assert!(err.to_string().contains("source-address-excluded"), "{err}");
    }

    #[test]
    fn per_node_permission_denied_errors_instead_of_reporting_empty() {
        // Percy M5 (MEC-83): both cluster nodes returning a real rpc-error
        // (not "not-configured") must surface as an error, not silently
        // report zero policies — that under-reports what the firewall
        // actually permits.
        let xml = fixture("clustered_permission_denied.xml");
        let err = parse(&xml, None, 0, 500).expect_err("must not report empty on real rpc-error");
        assert!(matches!(err, SrxError::Rpc { .. }), "{err}");
        assert!(err.to_string().contains("access-denied"), "{err}");
    }

    #[test]
    fn hit_counts_join_when_present() {
        let xml = fixture("zone_pair_multiple.xml");
        let mut hc = HashMap::new();
        hc.insert(
            (
                "trust".to_string(),
                "untrust".to_string(),
                "allow-web".to_string(),
            ),
            42u64,
        );
        let hc = HitCounts {
            counts: hc,
            problem: None,
        };
        let resp = parse(&xml, Some(&hc), 0, 500).expect("parse should not error");
        let data = resp.data.expect("data present");
        assert_eq!(data.policies[0].hit_count, Some(42));
        assert_eq!(data.policies[1].hit_count, None);
    }

    #[test]
    fn hit_counts_attributed_per_context_not_across_contexts() {
        // Percy M8 (MEC-83): two zone-pair contexts each have a policy
        // literally named "allow-web" with a different hit count. Before the
        // fix, `parse_hit_counts` walked `doc.descendants()` inside the
        // per-context loop, so the second context's count silently
        // overwrote the first's in the map (last one wins for every
        // context, not just its own).
        let xml = fixture("hit_counts_two_contexts.xml");
        let hc = parse_hit_counts(&xml).expect("parse_hit_counts should not error");
        assert_eq!(
            hc.counts.get(&(
                "trust".to_string(),
                "untrust".to_string(),
                "allow-web".to_string()
            )),
            Some(&11)
        );
        assert_eq!(
            hc.counts.get(&(
                "dmz".to_string(),
                "untrust".to_string(),
                "allow-web".to_string()
            )),
            Some(&99)
        );
    }

    #[test]
    fn hit_counts_read_with_catalog_field_names() {
        // Made-up sample, not a device capture. Field names come from
        // junos-catalog/catalog/notes/rpc/get-security-policies-hit-count.md,
        // which does not name the outer element: that one is a guess.
        let hc = parse_hit_counts(&fixture("hit_counts_catalog_names.xml"))
            .expect("parse_hit_counts should not error");
        let count = |from: &str, to: &str, name: &str| {
            hc.counts
                .get(&(from.to_string(), to.to_string(), name.to_string()))
                .copied()
        };
        assert_eq!(count("trust", "untrust", "allow-web"), Some(11));
        assert_eq!(count("trust", "untrust", "deny-rest"), Some(0));
        assert_eq!(count("dmz", "untrust", "allow-web"), Some(99));
    }

    /// Policies of `zone_pair_multiple.xml` joined with a hit-count reply.
    fn joined(hit_count_xml: &str) -> PolicyListData {
        let hc = parse_hit_counts(hit_count_xml).expect("parse_hit_counts should not error");
        parse(&fixture("zone_pair_multiple.xml"), Some(&hc), 0, 500)
            .expect("parse should not error")
            .data
            .expect("data present")
    }

    #[test]
    fn complete_hit_counts_carry_no_warning() {
        let data = joined(&fixture("hit_counts_catalog_names.xml"));
        assert_eq!(data.policies[0].hit_count, Some(11));
        assert_eq!(data.policies[1].hit_count, Some(0));
        assert_eq!(data.hit_count_warning, None);
    }

    #[test]
    fn global_rule_gets_its_own_hit_count() {
        // Made-up sample: the same rule name also counts hits in a zone pair.
        let entry = |zones: [&str; 2], count: u32| {
            format!(
                "<policy-hit-count-entry>\
                 <policy-hit-count-policy-name>global-permit-all</policy-hit-count-policy-name>\
                 <policy-hit-count-from-zone>{}</policy-hit-count-from-zone>\
                 <policy-hit-count-to-zone>{}</policy-hit-count-to-zone>\
                 <policy-hit-count-count>{count}</policy-hit-count-count>\
                 </policy-hit-count-entry>",
                zones[0], zones[1]
            )
        };
        let hit_count_xml = format!(
            "<policy-hit-count>{}{}</policy-hit-count>",
            entry(["junos-global", "junos-global"], 7),
            entry(["red", "blue"], 99),
        );
        let hc = parse_hit_counts(&hit_count_xml).expect("parse_hit_counts should not error");
        let rules = with_content(
            &fixture("global_policy.xml"),
            "context-information",
            "<global-context/>",
        );
        let resp = parse(&rules, Some(&hc), 0, 500).expect("parse should not error");
        let data = resp.data.expect("data present");
        assert_eq!(data.policies[0].hit_count, Some(7));
        assert_eq!(data.hit_count_warning, None);
    }

    #[test]
    fn hit_counts_not_requested_carry_no_warning() {
        let resp = parse(&fixture("zone_pair_multiple.xml"), None, 0, 500).expect("parse");
        assert_eq!(resp.data.expect("data present").hit_count_warning, None);
    }

    #[test]
    fn unknown_hit_count_entry_fields_are_reported() {
        let xml = fixture("hit_counts_catalog_names.xml")
            .replace("policy-hit-count-count", "policy-hit-count-total");
        let data = joined(&xml);
        assert!(data.policies.iter().all(|p| p.hit_count.is_none()));
        let warning = data.hit_count_warning.expect("warning present");
        assert!(warning.contains("2 of 2 policies"), "{warning}");
        assert!(warning.contains("policy-hit-count-total"), "{warning}");
    }

    #[test]
    fn unknown_hit_count_entry_element_is_reported() {
        let xml =
            fixture("hit_counts_catalog_names.xml").replace("policy-hit-count-entry", "hit-row");
        let warning = joined(&xml).hit_count_warning.expect("warning present");
        assert!(warning.contains("hit-row"), "{warning}");
    }

    #[test]
    fn hit_count_entry_without_zones_is_reported_not_guessed() {
        let xml = fixture("hit_counts_catalog_names.xml")
            .replace("policy-hit-count-from-zone", "source-zone");
        let hc = parse_hit_counts(&xml).expect("parse_hit_counts should not error");
        assert!(hc.counts.is_empty());
        assert!(hc.problem.expect("problem present").contains("source-zone"));
    }

    #[test]
    fn policy_absent_from_hit_count_reply_is_reported() {
        let xml = fixture("hit_counts_catalog_names.xml").replace("deny-rest", "other-rule");
        let data = joined(&xml);
        assert_eq!(data.policies[0].hit_count, Some(11));
        assert_eq!(data.policies[1].hit_count, None);
        let warning = data.hit_count_warning.expect("warning present");
        assert!(warning.contains("1 of 2 policies"), "{warning}");
        assert!(warning.contains("no entry"), "{warning}");
    }

    #[test]
    fn per_node_hit_count_error_is_reported_as_an_error() {
        let warning = joined(&fixture("clustered_permission_denied.xml"))
            .hit_count_warning
            .expect("warning present");
        assert!(warning.contains("node0"), "{warning}");
        assert!(warning.contains("access-denied"), "{warning}");
        assert!(!warning.contains("no entry"), "{warning}");
    }

    #[test]
    fn unknown_element_list_is_capped() {
        let fields: String = (0..30).map(|i| format!("<field-{i}/>")).collect();
        let hc = parse_hit_counts(&format!("<rpc-reply>{fields}</rpc-reply>"))
            .expect("parse_hit_counts should not error");
        // 30 fields plus <rpc-reply>, 20 of them listed.
        let problem = hc.problem.expect("problem present");
        assert!(problem.ends_with(" and 11 more"), "{problem}");
    }

    #[test]
    fn failed_hit_count_fetch_is_reported() {
        let hc = HitCounts::failed("the hit-count RPC failed");
        let resp = parse(&fixture("zone_pair_multiple.xml"), Some(&hc), 0, 500).expect("parse");
        let warning = resp.data.expect("data present").hit_count_warning;
        assert_eq!(
            warning.as_deref(),
            Some("hit count unknown for 2 of 2 policies: the hit-count RPC failed")
        );
    }
}
