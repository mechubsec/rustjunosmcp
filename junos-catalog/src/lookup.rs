//! Catalog queries: RPC and Configuration path lookup and path validation.

use serde::Serialize;

use super::{
    Catalog, ConfigEntry, Data, Inexact, OutputTree, Resolution, RpcInput, RpcVariant, Text, Train,
    platform::CsrxSupport, rank, write_check::edit_distance,
};

/// An RPC as defined for a Resolution's train.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RpcHit {
    /// The RPC name (`get-arp-table-information`).
    pub name: String,
    /// The trains this definition holds for.
    pub trains: Vec<Train>,
    /// False only from [`Catalog::rpc`] when the RPC is absent from the
    /// resolved train and the newest definition was returned instead.
    pub in_train: bool,
    /// The CLI equivalent (`show arp`).
    pub cli: Text,
    /// What the RPC does, in Juniper's YANG words: third-party data, not
    /// guidance from this server (that is `note`).
    #[serde(rename = "upstream_description")]
    pub description: Option<Text>,
    /// The arguments it accepts.
    pub input: Vec<RpcInput>,
    /// The reply element tree, only on an exact-name lookup hit and at most
    /// [`OUTPUT_DEPTH`] levels deep (fewer for very wide trees, see
    /// [`OUTPUT_MAX_BYTES`]); `None` on CLI and keyword hits.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output: Option<OutputTree>,
    /// True when `output` lost elements to the depth or size cap.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub output_truncated: bool,
    /// Generator guidance, when any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<Text>,
    /// Juniper's documentation page for this RPC, to cite.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub doc_url: Option<Text>,
    /// On a cSRX: how a probed cSRX handled this RPC and its CLI.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub csrx: Option<CsrxSupport>,
}

/// A Configuration path as defined for a Resolution's train.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ConfigHit {
    /// The space-joined path (`system name-server`); list keys appear as
    /// child leaves, never inside the path.
    pub path: String,
    /// The definition for the resolved train.
    #[serde(flatten)]
    pub entry: ConfigEntry,
}

/// The definition of an entry that holds for `train`.
fn for_train<T>(variants: &[T], train: Train, trains: impl Fn(&T) -> &[Train]) -> Option<&T> {
    variants
        .iter()
        .find(|variant| trains(variant).contains(&train))
}

fn rpc_variant(variants: &[RpcVariant], train: Train) -> Option<&RpcVariant> {
    for_train(variants, train, |variant| &variant.trains)
}

fn config_entry(variants: &[ConfigEntry], train: Train) -> Option<&ConfigEntry> {
    for_train(variants, train, |entry| &entry.trains)
}

/// Reply-tree levels an exact-name lookup returns. A full tree runs to
/// ~470 KB (`get-interface-information`); three levels are ~11 KB and name
/// the record element and its fields.
pub const OUTPUT_DEPTH: usize = 3;

/// Serialized size an exact-name hit's reply tree may take. Three levels are
/// under 5 KB for 99% of catalog RPCs but reach ~46 KB on the widest, which are
/// cut a level shallower until they fit.
pub const OUTPUT_MAX_BYTES: usize = 16 * 1024;

/// `tree` cut to `depth` levels, and whether anything was cut.
fn cut(tree: &OutputTree, depth: usize) -> (OutputTree, bool) {
    if depth == 0 {
        return (OutputTree::default(), !tree.0.is_empty());
    }
    let mut truncated = false;
    let children = tree
        .0
        .iter()
        .map(|(name, child)| {
            let (child, cut_below) = cut(child, depth - 1);
            truncated |= cut_below;
            (name.clone(), child)
        })
        .collect();
    (OutputTree(children), truncated)
}

/// `tree` cut to [`OUTPUT_DEPTH`] levels, or fewer while it serializes to more
/// than [`OUTPUT_MAX_BYTES`]; one level is kept whatever its size.
fn cut_to_budget(tree: &OutputTree) -> (OutputTree, bool) {
    let mut depth = OUTPUT_DEPTH;
    loop {
        let (cut_tree, truncated) = cut(tree, depth);
        let size = serde_json::to_string(&cut_tree).map_or(0, |json| json.len());
        if depth == 1 || size <= OUTPUT_MAX_BYTES {
            return (cut_tree, truncated);
        }
        depth -= 1;
    }
}

/// The hit for `variant`; `with_output` adds its reply tree (see [`cut_to_budget`]).
fn rpc_hit(
    res: &Resolution,
    data: &Data<RpcVariant>,
    name: &str,
    variant: &RpcVariant,
    in_train: bool,
    with_output: bool,
) -> RpcHit {
    let (output, output_truncated) = match data.outputs.get(variant.output) {
        Some(tree) if with_output => {
            let (tree, truncated) = cut_to_budget(tree);
            (Some(tree), truncated)
        }
        _ => (None, false),
    };
    RpcHit {
        name: name.to_owned(),
        trains: variant.trains.clone(),
        in_train,
        cli: variant.cli.clone(),
        description: variant.description.clone(),
        input: variant.input.clone(),
        output,
        output_truncated,
        note: variant.note.clone(),
        doc_url: variant.doc_url.clone(),
        csrx: (res.inexact == Some(Inexact::Csrx))
            .then(|| super::platform::csrx_support(res.requested, name))
            .flatten(),
    }
}

/// The number of tokens in `cli` when it is a whole-token prefix of `query`.
fn cli_prefix_len(cli: &str, query: &str) -> Option<usize> {
    let mut query_tokens = query.split_whitespace();
    let mut matched = 0;
    for token in cli.split_whitespace() {
        if query_tokens.next() != Some(token) {
            return None;
        }
        matched += 1;
    }
    (matched > 0).then_some(matched)
}

/// CLI keywords the YANG renames to avoid clashes: `match` under a NAT rule
/// (field-verified on the bench-lab baselines), `gigether-options 802.3ad ae0`
/// and `member-range ge-0/0/1 to ge-0/0/5`.
const RENAMED_KEYWORDS: &[(&str, &[&str])] = &[
    (
        "match",
        &[
            "src-nat-rule-match",
            "dest-nat-rule-match",
            "static-nat-rule-match",
        ],
    ),
    ("802.3ad", &["ieee-802.3ad"]),
    ("to", &["end-range"]),
];

/// Policy lists whose entry starts with an action: `community add C1`. The
/// schema lists the actions in `choice-ident`.
const ACTION_LISTS: &[&str] = &["community", "inline-community", "tunnel-attribute"];

/// Prefix lists whose key is followed by a match type from `choice-ident`:
/// `route-filter 10.0.0.0/8 exact`.
const MATCH_TYPE_LISTS: &[&str] = &[
    "route-filter",
    "source-address-filter",
    "prefix-list-filter",
    "martians",
];

/// Whether a match type is followed by a value (`upto /24`), and if so whether
/// `value` is one; `None` when the match type stands alone.
fn match_value_fits(match_type: &str, value: Option<&str>) -> Option<bool> {
    match match_type {
        "upto" | "prefix-length-range" => Some(value.is_some_and(|value| value.starts_with('/'))),
        "through" | "address-mask" => Some(value.is_some_and(is_address)),
        _ => None,
    }
}

/// Lists whose keyword the CLI omits, field-verified on the bench-lab
/// baselines: `interfaces ge-0/0/0` for `interfaces interface ge-0/0/0`,
/// `vlans v1` (EX), `routing-instances mgmt_junos`, and the syslog facility
/// in `system syslog file messages any any`. A key that is an enumeration (the
/// facility) must be one of its values. Add an entry when a real line is
/// rejected; never accept any list.
const ELIDED_LISTS: &[&str] = &[
    "interfaces interface",
    "vlans vlan",
    "routing-instances instance",
    "system syslog file contents",
    "system syslog host contents",
    "system syslog user contents",
    // Printed by lab SRXs.
    "services security-intelligence policy category-profiles",
    "services security-intelligence default-policy category-profiles",
    "class-of-service interfaces interface",
    // Documented CLI forms, not yet field-verified.
    "policy-options prefix-list prefix-list-item",
    "policy-options rtf-prefix-list prefix-list",
    "protocols mpls path path-list",
    "chassis cluster redundancy-group ip-monitoring family inet address",
    "forwarding-options dhcp-relay server-group server-group",
    "forwarding-options dhcp-relay server-group server-group address",
];

/// Leaves whose keyword the CLI omits, field-verified on the bench-lab
/// baselines (`storm-control default`, `traceoptions file f1`,
/// `default-policy deny-all`, `address a1 10.0.0.0/8`) and on a 26.2 vSRX
/// (`autonomous-system 65000`, `stream s1 host 192.0.2.1`, `source-nat pool
/// p1`, `unnumbered-address ge-0/0/0.0`). An entry matches the end of the
/// path: name the parent too unless the leaf name is unmistakable. Add an entry
/// when a real line is rejected; never accept any leaf.
const POSITIONAL_LEAVES: &[&str] = &[
    "profile-name",
    "filename",
    "default-action",
    "ip-prefix",
    "as-number",
    "ipaddr",
    "pool-name",
    "source",
    // Documented CLI forms, not yet field-verified: `route-distinguisher
    // 65000:100`, destination and static NAT `match destination-address
    // 198.51.100.10/32`, `static-nat prefix 192.0.2.10/32`.
    "rd-type",
    "dst-addr",
    "dst-addr-name",
    "addr-prefix",
    "addr-prefix-name",
    // Documented, not yet field-verified: `vrf-target target:65000:100`.
    "vrf-target community",
    // Printed by lab SRXs, with their direct siblings.
    "filter input filter-name",
    "filter output filter-name",
    "redundant-parent parent",
    "then metric metric",
    "then local-preference local-preference",
    "then preference preference",
    "then tag tag",
    "if-route-exists address-family inet address",
    "static route preference metric-value",
    "static route metric metric-value",
    "static route tag metric-value",
    "system backup-router address",
    "source pool port range low",
    "source pool port range to high",
    "range-address to range-high",
    "local-identity hostname identity-hostname",
    "local-identity inet identity-ipv4",
    "local-identity inet6 identity-ipv6",
    "local-identity user-at-hostname identity-user",
    "local-identity key-id string-key-id",
    "remote-identity hostname identity-hostname",
    "remote-identity inet identity-ipv4",
    "remote-identity inet6 identity-ipv6",
    "remote-identity user-at-hostname identity-user",
    "remote-identity key-id string-key-id",
    "chassis high-availability local-id id",
    "chassis high-availability local-domain-id id",
    "chassis high-availability grid-id id",
    "services-redundancy-group peer-id id",
    "services-redundancy-group active-signal-route ip-address",
    "services-redundancy-group backup-signal-route ip-address",
    "services-redundancy-group activeness-probe dest-ip ip-address",
    "forwarding-classes queue class-name",
    "advance-policy-based-routing profile rule then routing-instance routing-instance-name",
    // Documented CLI forms, not yet field-verified.
    "policy-options as-path path",
    "as-path-group as-path path",
    "ieee-802.3ad bundle",
    "static-nat-rule-match destination-port low",
    "destination-port to high",
    "source-port to high",
    "mapped-port low",
    "mapped-port to high",
    "source pool routing-instance ri-name",
    "destination pool routing-instance ri-name",
    "metric-out metric-value",
    "metric-out igp metric-offset",
    "metric-out minimum-igp metric-offset",
    "then metric igp metric_offset",
    "then next-hop address",
    "condition if-route-exists address",
    "routing-options confederation confederation-as",
    "filter term then routing-instance routing-instance-name",
    "snmp trap-options source-address address",
    "class-of-service interfaces interface unit shaping-rate rate",
    "class-of-service schedulers transmit-rate rate",
    "dhcp-relay active-server-group active-server-group",
    "switch-options vtep-source-interface interface-name",
];

/// Whether `value` looks like an IP address or prefix (`10.0.0.0/8`, `10/8`,
/// `::/0`). Loose on purpose: the device judges the value, this only tells it
/// from a mistyped keyword.
fn is_address(value: &str) -> bool {
    value.contains(['.', ':', '/'])
        && value
            .chars()
            .all(|ch| ch.is_ascii_hexdigit() || matches!(ch, '.' | ':' | '/'))
}

/// Whether `value` fits a leaf type: one of an enumeration's values
/// (`enumeration: deny-all | permit-all`), a number for an integer, an address
/// for an IP type; anything for any other type. A `$variable` or a group's
/// `<wildcard>` stands for any number or address.
fn value_fits(type_name: Option<&str>, value: &str) -> bool {
    let Some(name) = type_name else {
        return true;
    };
    let value = value.trim_matches('"');
    if let Some(values) = name.strip_prefix("enumeration:") {
        return values.split('|').any(|allowed| allowed.trim() == value);
    }
    if value.starts_with(['$', '<']) {
        return true;
    }
    if matches!(
        name.trim_start_matches('u'),
        "int8" | "int16" | "int32" | "int64"
    ) {
        return value
            .trim_start_matches('-')
            .starts_with(|ch: char| ch.is_ascii_digit());
    }
    let address = [
        "ipprefix",
        "ipv4prefix",
        "ipv6prefix",
        "ipv4addr",
        "ipv6addr",
        "ipaddr",
    ]
    .iter()
    .any(|kind| name.starts_with(kind));
    !address || is_address(value)
}

fn child(parent: &str, token: &str) -> String {
    if parent.is_empty() {
        token.to_owned()
    } else {
        format!("{parent} {token}")
    }
}

/// Score discount per level of configuration path depth in keyword ranking.
const DEPTH_PENALTY: f64 = 0.25;

impl Catalog {
    /// RPCs matching `query` on the resolved train, best first.
    ///
    /// Tries, in order, and returns the first stage that matches: the exact
    /// RPC name; the longest catalog CLI that is a whole-token prefix of the
    /// query (anything after the first `|` is dropped); then a case-insensitive
    /// keyword match over name, CLI and description, ranked by words matched.
    pub fn lookup_rpc(&self, res: &Resolution, query: &str, limit: usize) -> Vec<RpcHit> {
        let Some(data) = self.rpc_data(res.family) else {
            return Vec::new();
        };
        let query = query.trim().to_lowercase();
        let in_train = || {
            data.entries.iter().filter_map(|(name, variants)| {
                rpc_variant(variants, res.used).map(|variant| (name, variant))
            })
        };

        if let Some(variant) = data
            .entries
            .get(&query)
            .and_then(|variants| rpc_variant(variants, res.used))
        {
            return vec![rpc_hit(res, data, &query, variant, true, true)];
        }

        let command = query.split('|').next().unwrap_or_default();
        let mut best = 0;
        let mut by_cli = Vec::new();
        for (name, variant) in in_train() {
            let Some(len) = cli_prefix_len(&variant.cli, command) else {
                continue;
            };
            if len > best {
                best = len;
                by_cli.clear();
            }
            if len == best {
                by_cli.push(rpc_hit(res, data, name, variant, true, false));
            }
        }
        if !by_cli.is_empty() {
            by_cli.truncate(limit);
            return by_cli;
        }

        let index =
            data.index.get_or_init(|| {
                let texts: Vec<String> = data
                    .entries
                    .values()
                    .map(|variants| {
                        variants
                            .iter()
                            .flat_map(|variant| [&variant.description, &variant.note])
                            .flatten()
                            .map(|text| &**text)
                            .collect::<Vec<_>>()
                            .join(" ")
                    })
                    .collect();
                rank::Index::build(data.entries.iter().zip(&texts).map(
                    |((name, variants), text)| rank::Doc {
                        name,
                        cli: variants.first().map_or("", |variant| &variant.cli),
                        text,
                        prior: 1.0,
                    },
                ))
            });
        let entries: Vec<(&String, &Vec<RpcVariant>)> = data.entries.iter().collect();
        let mut ranked: Vec<(f64, &String, &RpcVariant)> = index
            .score(&query, |id| rpc_variant(entries[id].1, res.used).is_some())
            .into_iter()
            .filter_map(|(id, value)| {
                let (name, variants) = entries[id];
                Some((value, name, rpc_variant(variants, res.used)?))
            })
            .collect();
        ranked.sort_by(|left, right| right.0.total_cmp(&left.0).then(left.1.cmp(right.1)));
        ranked
            .into_iter()
            .take(limit)
            .map(|(_, name, variant)| rpc_hit(res, data, name, variant, true, false))
            .collect()
    }

    /// Longest query, in characters, a suggestion considers; edit distance is
    /// quadratic, and a longer query is no more likely to be a near-typo.
    const MAX_SUGGEST_QUERY: usize = 100;

    /// Up to 3 RPC names nearest `query` on the resolved train, by edit
    /// distance to the name or CLI, for a lookup that found nothing.
    pub fn suggest_rpc(&self, res: &Resolution, query: &str) -> Vec<String> {
        let Some(data) = self.rpc_data(res.family) else {
            return Vec::new();
        };
        let query: String = query
            .split('|')
            .next()
            .unwrap_or_default()
            .trim()
            .to_lowercase()
            .chars()
            .take(Self::MAX_SUGGEST_QUERY)
            .collect();
        let dashed = query.split_whitespace().collect::<Vec<_>>().join("-");
        let mut ranked: Vec<(usize, &String)> = data
            .entries
            .iter()
            .filter_map(|(name, variants)| {
                let variant = rpc_variant(variants, res.used)?;
                let distance = [
                    edit_distance(&dashed, name),
                    edit_distance(&query, &variant.cli),
                ];
                Some((distance.into_iter().min()?, name))
            })
            .collect();
        ranked.sort();
        ranked
            .into_iter()
            .take(3)
            .map(|(_, name)| name.clone())
            .collect()
    }

    /// Up to 3 configuration paths nearest `query`, for a lookup that found nothing.
    pub fn suggest_config(&self, res: &Resolution, query: &str) -> Vec<String> {
        let query: String = query.chars().take(Self::MAX_SUGGEST_QUERY).collect();
        let tokens: Vec<String> = query
            .to_lowercase()
            .split(|ch: char| ch == '/' || ch.is_whitespace())
            .filter(|word| !word.is_empty())
            .map(str::to_owned)
            .collect();
        super::write_check::nearest(self, res, &tokens)
    }

    /// Configuration paths matching `query` (space- or `/`-separated) on the
    /// resolved train: the exact path followed by its descendants, shallowest
    /// first; when neither exists, a keyword match over path and description.
    pub fn lookup_config(&self, res: &Resolution, query: &str, limit: usize) -> Vec<ConfigHit> {
        let Some(data) = self.config_data(res.family) else {
            return Vec::new();
        };
        let query = query.to_lowercase();
        let words: Vec<&str> = query
            .split(|ch: char| ch == '/' || ch.is_whitespace())
            .filter(|word| !word.is_empty())
            .collect();
        if words.is_empty() {
            return Vec::new();
        }
        let path = words.join(" ");
        let hit = |path: &String, entry: &ConfigEntry| ConfigHit {
            path: path.clone(),
            entry: entry.clone(),
        };
        let depth = |path: &str| path.matches(' ').count();

        let below = format!("{path} ");
        let mut found: Vec<(&String, &ConfigEntry)> = data
            .entries
            .range(path.clone()..)
            .take_while(|(candidate, _)| **candidate == path || candidate.starts_with(&below))
            .filter_map(|(candidate, variants)| {
                config_entry(variants, res.used).map(|entry| (candidate, entry))
            })
            .collect();
        if !found.is_empty() {
            found.sort_by(|left, right| {
                depth(left.0).cmp(&depth(right.0)).then(left.0.cmp(right.0))
            });
            return found
                .into_iter()
                .take(limit)
                .map(|(path, entry)| hit(path, entry))
                .collect();
        }

        let index = data.index.get_or_init(|| {
            // Every train's wording is searchable; identical texts are kept once.
            let texts: Vec<String> = data
                .entries
                .values()
                .map(|variants| {
                    let mut seen: Vec<&str> = Vec::new();
                    for text in variants
                        .iter()
                        .filter_map(|entry| entry.description.as_deref())
                    {
                        if !seen.contains(&text) {
                            seen.push(text);
                        }
                    }
                    seen.join(" ")
                })
                .collect();
            rank::Index::build(
                data.entries
                    .keys()
                    .zip(&texts)
                    .map(|(path, text)| rank::Doc {
                        name: path,
                        cli: "",
                        text,
                        prior: 1.0 / (1.0 + DEPTH_PENALTY * depth(path) as f64),
                    }),
            )
        });
        let entries: Vec<(&String, &Vec<ConfigEntry>)> = data.entries.iter().collect();
        let mut ranked: Vec<(f64, &String, &ConfigEntry)> = index
            .score(&query, |id| config_entry(entries[id].1, res.used).is_some())
            .into_iter()
            .filter_map(|(id, value)| {
                let (path, variants) = entries[id];
                Some((value, path, config_entry(variants, res.used)?))
            })
            .collect();
        ranked.sort_by(|left, right| {
            right
                .0
                .total_cmp(&left.0)
                .then(depth(left.1).cmp(&depth(right.1)))
                .then(left.1.cmp(right.1))
        });
        ranked
            .into_iter()
            .take(limit)
            .map(|(_, path, entry)| hit(path, entry))
            .collect()
    }

    /// The RPC `name` for the resolved train. When the RPC exists in the
    /// Family but not in that train, returns its newest definition with
    /// `in_train: false`; `None` when the Family has no such RPC at all.
    /// The hit carries no reply tree.
    pub fn rpc(&self, res: &Resolution, name: &str) -> Option<RpcHit> {
        let data = self.rpc_data(res.family)?;
        let variants = data.entries.get(name)?;
        if let Some(variant) = rpc_variant(variants, res.used) {
            return Some(rpc_hit(res, data, name, variant, true, false));
        }
        let newest = variants
            .iter()
            .max_by_key(|variant| variant.trains.iter().max().copied())?;
        Some(rpc_hit(res, data, name, newest, false, false))
    }

    /// Whether a `set`-style token path (`["system", "name-server",
    /// "1.1.1.2", "routing-instance", "mgmt_junos"]`) exists on the
    /// resolved train.
    ///
    /// Walks left to right. Tokens after a leaf or leaf-list are its value.
    /// The token after a list is its key value. Junos CLI shorthands are
    /// accepted: the elided keywords of [`ELIDED_LISTS`] (`interfaces
    /// ge-0/0/0` for `interfaces interface ge-0/0/0`), keyword-named keys (`from-zone X
    /// to-zone Y` for the `from-zone-name`/`to-zone-name` keys), the values of
    /// [`POSITIONAL_LEAVES`] without their keyword, the CLI names in
    /// [`RENAMED_KEYWORDS`], the actions and match types of [`ACTION_LISTS`]
    /// and [`MATCH_TYPE_LISTS`], and the
    /// root hierarchy repeated under `logical-systems <name>` and
    /// `tenants <name>`.
    pub fn config_path_exists(&self, res: &Resolution, path: &[&str]) -> bool {
        let Some(data) = self.config_data(res.family) else {
            return false;
        };
        let node = |path: &str| {
            data.entries
                .get(path)
                .and_then(|variants| config_entry(variants, res.used))
        };
        let is_list = |path: &str| node(path).is_some_and(|entry| entry.kind == "list");
        // Direct children of `parent` on the train, in catalog order.
        let direct_children = |parent: &str| {
            let below = child(parent, "");
            let start = below.clone();
            data.entries
                .range(start.clone()..)
                .take_while(move |(candidate, _)| candidate.starts_with(&start))
                .filter(move |(candidate, variants)| {
                    !candidate[below.len()..].contains(' ')
                        && config_entry(variants, res.used).is_some()
                })
                .map(|(candidate, _)| candidate.clone())
        };
        let list_children = |parent: &str| {
            direct_children(parent)
                .filter(|candidate| is_list(candidate))
                .collect::<Vec<_>>()
        };
        // Whether `token` is the value of a leaf of `parent` whose keyword the
        // CLI omits (`storm-control default`, `traceoptions file f1`,
        // `default-policy deny-all`, `address a1 10.0.0.0/8`).
        let positional = |parent: &str, token: &str| {
            direct_children(parent).any(|candidate| {
                POSITIONAL_LEAVES.iter().any(|leaf| {
                    candidate
                        .strip_suffix(leaf)
                        .is_some_and(|parent| parent.is_empty() || parent.ends_with(' '))
                }) && node(&candidate).is_some_and(|entry| {
                    // The YANG types a rate (`10m`) as a plain string.
                    let type_name = match candidate.ends_with(" rate") {
                        true => Some("uint64"),
                        false => entry.type_name.as_deref(),
                    };
                    entry.kind == "leaf" && value_fits(type_name, token)
                })
            })
        };
        // Whether `token` fits as a key of `list`, one the CLI may elide.
        let elided_key = |list: &str, token: &str| {
            ELIDED_LISTS.contains(&list)
                && node(&child(list, "name"))
                    .is_none_or(|key| value_fits(key.type_name.as_deref(), token))
        };

        let mut current = String::new();
        let mut index = 0;
        while index < path.len() {
            let token = path[index];
            let next = path.get(index + 1).copied();

            let mut named = child(&current, token);
            if node(&named).is_none()
                && let Some((_, renamed)) = RENAMED_KEYWORDS.iter().find(|(cli, _)| *cli == token)
                && let Some(found) = direct_children(&current).find(|candidate| {
                    renamed
                        .iter()
                        .any(|name| candidate.rsplit(' ').next() == Some(*name))
                })
            {
                named = found;
            }
            if let Some(entry) = node(&named) {
                if entry.kind != "list" && entry.kind != "container" {
                    return true;
                }
                current = named;
                index += 1;
                let name = current.rsplit(' ').next().unwrap_or_default();
                let choices = node(&child(&current, "choice-ident"))
                    .and_then(|choice| choice.type_name.as_deref());
                if let (Some(choices), Some(action)) = (choices, next)
                    && ACTION_LISTS.contains(&name)
                {
                    let fits = matches!(action, "+" | "-" | "=") && name != "tunnel-attribute"
                        || value_fits(Some(choices), action);
                    if !fits {
                        return false;
                    }
                    index += 2;
                    continue;
                }
                if entry.kind == "list" && next.is_some() {
                    // The key value; a list that mirrors the root hierarchy
                    // (`logical-systems <name>`) continues from the root.
                    index += 1;
                    if entry
                        .note
                        .as_deref()
                        .is_some_and(|note| note.contains("root hierarchy"))
                    {
                        current.clear();
                    } else if let (Some(choices), Some(match_type)) = (choices, path.get(index))
                        && MATCH_TYPE_LISTS.contains(&name)
                        && value_fits(Some(choices), match_type)
                    {
                        index += 1;
                        match match_value_fits(match_type, path.get(index).copied()) {
                            Some(true) => index += 1,
                            Some(false) => return false,
                            None => {}
                        }
                    }
                }
                continue;
            }

            let in_list = is_list(&current);
            if in_list && node(&child(&current, &format!("{token}-name"))).is_some() {
                index += 2;
                continue;
            }
            if current.is_empty() {
                return false;
            }
            let elided = list_children(&current).into_iter().find_map(|list| {
                if node(&child(&list, &format!("{token}-name"))).is_some() {
                    return Some((list, 2));
                }
                // Only a listed list may drop its keyword, and then the key
                // value must fit and be last or followed by what the list holds.
                let next_fits = next.is_none_or(|next| {
                    node(&child(&list, next)).is_some()
                        || positional(&list, next)
                        || list_children(&list)
                            .iter()
                            .any(|below| elided_key(below, next))
                });
                (elided_key(&list, token) && next_fits).then_some((list, 1))
            });
            if let Some((list, consumed)) = elided {
                current = list;
                index += consumed;
                continue;
            }
            let next_fits = next.is_none_or(|next| node(&child(&current, next)).is_some());
            if !(positional(&current, token) && next_fits) {
                return false;
            }
            index += 1;
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Family, fixture_catalog};
    use super::*;

    fn resolution(major: u16, minor: u16) -> Resolution {
        fixture_catalog().resolve(Family::JunosEs, Train { major, minor }, None)
    }

    fn names(hits: &[RpcHit]) -> Vec<&str> {
        hits.iter().map(|hit| hit.name.as_str()).collect()
    }

    #[test]
    fn lookup_by_exact_name_resolves_output_tree() {
        let catalog = fixture_catalog();
        let hits = catalog.lookup_rpc(&resolution(25, 4), "get-arp-table-information", 10);
        assert_eq!(names(&hits), ["get-arp-table-information"]);
        assert_eq!(
            hits[0].output.as_ref().unwrap().0[0].0,
            "arp-table-information"
        );
        // CLI and keyword hits carry no reply tree.
        let res = resolution(25, 4);
        assert!(catalog.lookup_rpc(&res, "show arp", 10)[0].output.is_none());
        assert!(hits[0].input.iter().any(|input| input.name == "no-resolve"));
    }

    #[test]
    fn wide_output_tree_is_cut_shallower_to_fit_the_budget() {
        let leaf = |name: &str| (Text::intern(name), OutputTree::default());
        // 40 records of 40 fields, each field with one child: ~100 KB at three levels.
        let record = |r: usize| {
            let fields = (0..40)
                .map(|f| {
                    let name = format!("field-{r}-{f}-with-a-long-element-name");
                    (Text::intern(&name), OutputTree(vec![leaf("value")]))
                })
                .collect();
            (Text::intern(&format!("record-{r}")), OutputTree(fields))
        };
        let wide = OutputTree(vec![(
            Text::intern("reply"),
            OutputTree((0..40).map(record).collect()),
        )]);
        assert!(
            serde_json::to_string(&cut(&wide, OUTPUT_DEPTH).0)
                .unwrap()
                .len()
                > OUTPUT_MAX_BYTES
        );

        let (fitted, truncated) = cut_to_budget(&wide);
        assert!(truncated);
        assert!(serde_json::to_string(&fitted).unwrap().len() <= OUTPUT_MAX_BYTES);
        // Two levels kept: the reply element and its records, without fields.
        assert_eq!(fitted.0[0].1.0.len(), 40);
        assert!(fitted.0[0].1.0[0].1.0.is_empty());

        // A small tree keeps all three levels.
        let small = OutputTree(vec![(Text::intern("reply"), OutputTree(vec![record(0)]))]);
        assert_eq!(cut_to_budget(&small), cut(&small, OUTPUT_DEPTH));
    }

    #[test]
    fn lookup_by_cli_text_with_pipe() {
        let catalog = fixture_catalog();
        let res = resolution(25, 4);
        let hits = catalog.lookup_rpc(&res, "show arp   no-resolve | match 10.", 10);
        assert_eq!(names(&hits), ["get-arp-table-information"]);
        let hits = catalog.lookup_rpc(&res, "show route summary extensive", 10);
        assert_eq!(names(&hits), ["get-route-summary-information"]);
    }

    #[test]
    fn lookup_by_keywords_ranks() {
        let catalog = fixture_catalog();
        let hits = catalog.lookup_rpc(&resolution(25, 4), "Route SUMMARY", 10);
        assert_eq!(
            names(&hits),
            ["get-route-summary-information", "get-route-information"]
        );
        let hits = catalog.lookup_rpc(&resolution(25, 4), "route summary", 1);
        assert_eq!(names(&hits), ["get-route-summary-information"]);
    }

    #[test]
    fn lookup_skips_rpcs_outside_the_train() {
        let catalog = fixture_catalog();
        assert!(
            catalog
                .lookup_rpc(&resolution(24, 2), "get-new-feature-information", 10)
                .is_empty()
        );
        let hits = catalog.lookup_rpc(&resolution(25, 4), "new feature", 10);
        assert_eq!(names(&hits), ["get-new-feature-information"]);
    }

    #[test]
    fn yang_text_is_serialized_as_upstream_description() {
        let catalog = fixture_catalog();
        let rpc = catalog
            .rpc(&resolution(25, 4), "get-software-information")
            .unwrap();
        let json = serde_json::to_value(&rpc).unwrap();
        assert!(json.get("upstream_description").is_some(), "{json}");
        assert!(json.get("description").is_none(), "{json}");
        let config = catalog.lookup_config(&resolution(25, 4), "system host-name", 1);
        let json = serde_json::to_value(&config[0]).unwrap();
        assert!(json.get("upstream_description").is_some(), "{json}");
        assert!(json.get("description").is_none(), "{json}");
    }

    #[test]
    fn rpc_picks_train_variant_and_falls_back() {
        let catalog = fixture_catalog();
        let hit = catalog
            .rpc(&resolution(25, 4), "get-software-information")
            .unwrap();
        assert_eq!(hit.note.as_deref(), Some("25.4 adds no arguments"));
        let hit = catalog
            .rpc(&resolution(24, 2), "get-software-information")
            .unwrap();
        assert!(hit.in_train && hit.note.is_none());
        let hit = catalog
            .rpc(&resolution(24, 2), "get-new-feature-information")
            .unwrap();
        assert!(!hit.in_train);
        assert!(catalog.rpc(&resolution(25, 4), "get-nothing").is_none());
    }

    #[test]
    fn lookup_config_exact_then_descendants_then_keywords() {
        let catalog = fixture_catalog();
        let res = resolution(25, 4);
        let hits = catalog.lookup_config(&res, "system/name-server", 10);
        let paths: Vec<&str> = hits.iter().map(|hit| hit.path.as_str()).collect();
        assert_eq!(
            paths,
            [
                "system name-server",
                "system name-server name",
                "system name-server routing-instance"
            ]
        );
        assert_eq!(hits[0].entry.kind, "list");
        let hits = catalog.lookup_config(&res, "dns", 10);
        assert_eq!(hits[0].path, "system name-server");
        assert!(catalog.lookup_config(&res, "  ", 10).is_empty());
        let hits = catalog.lookup_config(&resolution(24, 2), "system new-knob", 10);
        assert!(hits.iter().all(|hit| hit.path != "system new-knob"));
    }

    #[test]
    fn config_path_exists_ignores_list_keys() {
        let catalog = fixture_catalog();
        let res = resolution(25, 4);
        let accepted: &[&[&str]] = &[
            &[
                "system",
                "name-server",
                "1.1.1.2",
                "routing-instance",
                "mgmt_junos",
            ],
            &["system", "host-name", "r1"],
            &["system", "name-server", "1.1.1.2"],
            &[
                "interfaces",
                "ge-0/0/0",
                "unit",
                "0",
                "description",
                "\"uplink",
                "a\"",
            ],
            &["interfaces", "ge-0/0/0"],
            &[
                "security",
                "policies",
                "from-zone",
                "trust",
                "to-zone",
                "untrust",
                "policy",
                "p1",
                "match",
                "source-address",
                "any",
            ],
            &[
                "security",
                "address-book",
                "global",
                "address",
                "a1",
                "10.0.0.0/8",
            ],
            &["logical-systems", "LS1", "system", "host-name", "r1"],
            &["system", "new-knob", "1"],
        ];
        for path in accepted {
            assert!(catalog.config_path_exists(&res, path), "{path:?}");
        }
        let rejected: &[&[&str]] = &[
            &["securty", "policies"],
            &["system", "name-server", "1.1.1.2", "bogus", "extra"],
            &["interfaces", "ge-0/0/0", "unti", "0"],
            &["logical-systems", "LS1", "securty"],
            &["nonsense"],
        ];
        for path in rejected {
            assert!(!catalog.config_path_exists(&res, path), "{path:?}");
        }
        assert!(!catalog.config_path_exists(&resolution(24, 2), &["system", "new-knob", "1"]));
    }
}
