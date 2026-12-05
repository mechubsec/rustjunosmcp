//! Deterministic keyword ranking for catalog lookups: BM25F over name, CLI
//! and description text, a small reviewed Junos synonym table, and edit
//! distance 1 on query words the catalog has never seen. Offline, no model.
//!
//! An [`Index`] is built once per family and kind, then each query touches
//! only the posting lists of its own words.

use std::collections::{HashMap, HashSet};

use super::write_check::edit_distance;

/// The searchable text of one catalog entry.
pub(super) struct Doc<'a> {
    /// RPC name or configuration path: the strongest field.
    pub name: &'a str,
    /// The CLI equivalent (empty for configuration paths).
    pub cli: &'a str,
    /// Description and note text.
    pub text: &'a str,
    /// Multiplier for how specific the entry is: 1.0, less for a deep
    /// configuration path so a parent outranks its children.
    pub prior: f64,
}

const NAME_WEIGHT: f64 = 3.0;
const CLI_WEIGHT: f64 = 2.0;
const TEXT_WEIGHT: f64 = 1.0;
/// Share of the score a name keeps when none of its words matched the query.
const PRECISION_FLOOR: f64 = 0.4;
/// Distinct query words ranked; more is never a better question and each costs a pass over the postings.
const MAX_QUERY_WORDS: usize = 16;
const K1: f64 = 1.2;
const B: f64 = 0.75;
/// Weight of a synonym match against an exact word match.
const SYNONYM_FACTOR: f64 = 0.6;
/// Weight of a one-edit typo correction against an exact word match.
const TYPO_FACTOR: f64 = 0.7;
/// Shortest query word that is corrected; shorter words clash with real terms.
const MIN_TYPO_LEN: usize = 4;

/// Words that carry no signal in a catalog question.
const STOPWORDS: &[&str] = &[
    "a",
    "an",
    "the",
    "of",
    "to",
    "for",
    "on",
    "in",
    "is",
    "are",
    "which",
    "what",
    "me",
    "my",
    "how",
    "do",
    "i",
    "with",
    "and",
    "or",
    "show",
    "each",
    "per",
    "into",
    "rpc",
    "that",
    "get",
    "all",
    "list",
    "from",
    "create",
    "add",
    "configure",
    "where",
    "set",
    "can",
    "does",
    "use",
    "check",
    "see",
    "junos",
];

/// Reviewed Junos vocabulary: a query word also matches these catalog words,
/// at [`SYNONYM_FACTOR`] weight. Words are stemmed like the catalog text. Add
/// an entry only for a field-observed miss; each is one-directional on purpose.
const SYNONYMS: &[(&str, &[&str])] = &[
    ("neighbor", &["peer", "adjacency"]),
    ("adjacency", &["neighbor"]),
    ("hostname", &["host-name"]),
    ("peer", &["neighbor"]),
    ("session", &["neighbor", "peer"]),
    ("interface", &["ifd", "ifl", "port"]),
    ("port", &["interface"]),
    ("ifd", &["interface"]),
    ("ifl", &["interface", "unit"]),
    ("route", &["rib", "routing"]),
    ("routing", &["route", "rib"]),
    ("rib", &["route", "routing"]),
    ("mac", &["ethernet", "switching"]),
    ("spanning", &["stp"]),
    ("stp", &["spanning"]),
    ("vc", &["virtual", "chassis"]),
    ("lag", &["aggregated", "lacp"]),
    ("aggregation", &["aggregated", "lacp"]),
    ("trunk", &["tagging"]),
    ("disk", &["storage"]),
    ("space", &["storage"]),
    ("memory", &["mem"]),
    ("cpu", &["route", "engine"]),
    ("re", &["route", "engine"]),
    ("release", &["software"]),
    ("version", &["software"]),
    ("fan", &["environment"]),
    ("temperature", &["environment"]),
    ("sensor", &["environment"]),
    ("power", &["environment"]),
    ("serial", &["inventory", "chassis"]),
    ("model", &["inventory", "chassis"]),
    ("dns", &["name-server", "name", "server"]),
    ("account", &["login", "user"]),
    ("user", &["login"]),
    ("vrf", &["instance"]),
    ("policy", &["policy-statement"]),
    ("ip", &["inet", "address"]),
    ("process", &["task"]),
    ("802.1x", &["dot1x"]),
    ("8021x", &["dot1x"]),
    ("uptime", &["up", "time"]),
    ("package", &["software"]),
    ("route-engine", &["re"]),
];

/// RPC name prefixes of actions, which a state question seldom wants.
const ACTION_PREFIXES: &[&str] = &[
    "clear-", "request-", "delete-", "abort-", "restart-", "display-", "set-", "load-", "req-",
];
/// Query words that ask for an action.
const ACTION_WORDS: &[&str] = &[
    "clear", "reset", "request", "delete", "abort", "restart", "install", "upgrade", "zeroize",
];

/// Lowercase words of `text`, plural-stemmed (`neighbors` to `neighbor`).
fn tokens(text: &str) -> Vec<String> {
    text.split(|ch: char| !ch.is_alphanumeric() && ch != '.')
        .map(|word| word.trim_matches('.'))
        .filter(|word| !word.is_empty())
        .map(|word| stem(&word.to_lowercase()))
        .collect()
}

fn stem(word: &str) -> String {
    let len = word.len();
    if len > 4 && word.ends_with("ies") {
        return format!("{}y", &word[..len - 3]);
    }
    if len > 4
        && ["sses", "ches", "shes", "xes"]
            .iter()
            .any(|end| word.ends_with(end))
    {
        return word[..len - 2].to_owned();
    }
    if len > 3 && word.ends_with('s') && !word.ends_with("ss") && !word.ends_with("us") {
        return word[..len - 1].to_owned();
    }
    word.to_owned()
}

/// The word and the weight at which each catalog term stands in for it.
fn expand(word: &str, vocabulary: &HashMap<String, Vec<Posting>>) -> Vec<(String, f64)> {
    let mut terms = Vec::new();
    if vocabulary.contains_key(word) {
        terms.push((word.to_owned(), 1.0));
    }
    for (from, to) in SYNONYMS {
        if *from != word {
            continue;
        }
        for synonym in *to {
            terms.extend(
                tokens(synonym)
                    .into_iter()
                    .filter(|term| vocabulary.contains_key(term.as_str()))
                    .map(|term| (term, SYNONYM_FACTOR)),
            );
        }
    }
    if terms.is_empty() && word.chars().count() >= MIN_TYPO_LEN {
        let mut near: Vec<&str> = vocabulary
            .keys()
            .map(String::as_str)
            .filter(|term| term.len().abs_diff(word.len()) <= 1 && edit_distance(word, term) == 1)
            .collect();
        near.sort_unstable();
        terms.extend(near.into_iter().map(|term| (term.to_owned(), TYPO_FACTOR)));
    }
    terms
}

/// One entry's weighted frequency of a term.
struct Posting {
    doc: u32,
    tf: f32,
    in_name: bool,
}

/// An inverted index over one family's RPC names or configuration paths.
pub(super) struct Index {
    terms: HashMap<String, Vec<Posting>>,
    /// Name and CLI token count per doc: the BM25 length.
    lengths: Vec<f32>,
    /// Distinct name tokens per doc.
    name_terms: Vec<u16>,
    priors: Vec<f32>,
    is_action: Vec<bool>,
    average_length: f64,
}

impl Index {
    /// Indexes `docs`; a doc's position is its id in [`Index::score`].
    pub(super) fn build<'a>(docs: impl Iterator<Item = Doc<'a>>) -> Index {
        let mut terms: HashMap<String, Vec<Posting>> = HashMap::new();
        let (mut lengths, mut name_terms, mut priors, mut is_action) =
            (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        for (id, doc) in docs.enumerate() {
            let fields = [tokens(doc.name), tokens(doc.cli), tokens(doc.text)];
            let mut freq: HashMap<&str, (f32, bool)> = HashMap::new();
            for (index, (field, weight)) in fields
                .iter()
                .zip([NAME_WEIGHT, CLI_WEIGHT, TEXT_WEIGHT])
                .enumerate()
            {
                for term in field {
                    let slot = freq.entry(term.as_str()).or_default();
                    slot.0 += weight as f32;
                    slot.1 |= index == 0;
                }
            }
            for (term, (tf, in_name)) in freq {
                terms.entry(term.to_owned()).or_default().push(Posting {
                    doc: id as u32,
                    tf,
                    in_name,
                });
            }
            lengths.push((fields[0].len() + fields[1].len()) as f32);
            name_terms.push(fields[0].iter().collect::<HashSet<_>>().len() as u16);
            priors.push(doc.prior as f32);
            is_action.push(
                ACTION_PREFIXES
                    .iter()
                    .any(|prefix| doc.name.starts_with(prefix)),
            );
        }
        let average_length =
            (f64::from(lengths.iter().sum::<f32>()) / lengths.len().max(1) as f64).max(1.0);
        Index {
            terms,
            lengths,
            name_terms,
            priors,
            is_action,
            average_length,
        }
    }

    /// `(doc id, score)` for every doc `eligible` accepts that matches the
    /// query; higher is better. Ties are the caller's to break.
    pub(super) fn score(&self, query: &str, eligible: impl Fn(usize) -> bool) -> Vec<(usize, f64)> {
        let mut words = tokens(query);
        let all_words = words.clone();
        words.retain(|word| !STOPWORDS.contains(&word.as_str()));
        if words.is_empty() {
            words = all_words;
        }
        let mut seen = HashSet::new();
        words.retain(|word| seen.insert(word.clone()));
        words.truncate(MAX_QUERY_WORDS);
        let groups: Vec<Vec<(String, f64)>> = words
            .iter()
            .map(|word| expand(word, &self.terms))
            .filter(|terms| !terms.is_empty())
            .collect();
        if groups.is_empty() {
            return Vec::new();
        }
        let count = self.lengths.len() as f64;
        // A hyphenated single token is a name, not a question: every part must match.
        let query = query.trim();
        let exact_name_shape = query.contains('-') && !query.contains(char::is_whitespace);
        let asks_for_action = words
            .iter()
            .any(|word| ACTION_WORDS.contains(&word.as_str()));

        // doc -> (best score per group, distinct query terms in its name)
        let mut acc: HashMap<u32, (Vec<f64>, usize)> = HashMap::new();
        let mut seen_terms: HashSet<&str> = HashSet::new();
        for (group_index, group) in groups.iter().enumerate() {
            for (term, factor) in group {
                let Some(postings) = self.terms.get(term) else {
                    continue;
                };
                let df = postings.len() as f64;
                let idf = (1.0 + (count - df + 0.5) / (df + 0.5)).ln();
                let first_seen = seen_terms.insert(term.as_str());
                for posting in postings {
                    let id = posting.doc as usize;
                    if !eligible(id) {
                        continue;
                    }
                    let tf = f64::from(posting.tf);
                    let norm = 1.0 - B + B * f64::from(self.lengths[id]) / self.average_length;
                    let value = factor * idf * tf * (K1 + 1.0) / (tf + K1 * norm);
                    let slot = acc
                        .entry(posting.doc)
                        .or_insert_with(|| (vec![0.0; groups.len()], 0));
                    slot.0[group_index] = slot.0[group_index].max(value);
                    slot.1 += usize::from(first_seen && posting.in_name);
                }
            }
        }
        acc.into_iter()
            .map(|(doc, (per_group, name_hits))| {
                let id = doc as usize;
                let matched = per_group.iter().filter(|value| **value > 0.0).count();
                if exact_name_shape && matched < words.len() {
                    return (id, 0.0);
                }
                let coverage = matched as f64 / groups.len() as f64;
                let mut value = per_group.iter().sum::<f64>() * (0.5 + 0.5 * coverage);
                // Name precision: a name made of the query words beats a
                // longer one that merely contains them (parent over children).
                value *= PRECISION_FLOOR
                    + (1.0 - PRECISION_FLOOR) * name_hits as f64
                        / f64::from(self.name_terms[id].max(1));
                if !asks_for_action && self.is_action[id] {
                    value *= 0.5;
                }
                (id, value * f64::from(self.priors[id]))
            })
            .filter(|(_, value)| *value > 0.0)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn index() -> Index {
        let docs = [
            (
                "get-bgp-neighbor-information",
                "show bgp neighbor",
                "BGP peers",
                1.0,
            ),
            (
                "clear-bgp-neighbor",
                "clear bgp neighbor",
                "Reset a BGP peer",
                1.0,
            ),
            (
                "get-spanning-tree-bridge",
                "show spanning-tree bridge",
                "STP state",
                1.0,
            ),
        ];
        Index::build(docs.iter().map(|(name, cli, text, prior)| Doc {
            name,
            cli,
            text,
            prior: *prior,
        }))
    }

    fn best(index: &Index, query: &str) -> Option<usize> {
        index
            .score(query, |_| true)
            .into_iter()
            .max_by(|left, right| left.1.total_cmp(&right.1))
            .map(|(id, _)| id)
    }

    #[test]
    fn plural_synonym_and_typo_all_find_the_neighbor_rpc() {
        let index = index();
        assert_eq!(best(&index, "bgp neighbors"), Some(0));
        assert_eq!(best(&index, "bgp peer"), Some(0));
        assert_eq!(best(&index, "bgp neigbor"), Some(0));
        assert_eq!(best(&index, "spaning tree"), Some(2));
    }

    #[test]
    fn actions_rank_below_state_unless_asked_for() {
        let index = index();
        assert_eq!(best(&index, "bgp neighbor"), Some(0));
        assert_eq!(best(&index, "clear bgp neighbor"), Some(1));
    }

    #[test]
    fn repeated_words_are_deduplicated_and_bounded() {
        let query = "bgp neighbor ".repeat(10_000);
        assert_eq!(best(&index(), &query), Some(0));
    }

    #[test]
    fn unknown_words_match_nothing() {
        assert!(index().score("zzzzqqqq", |_| true).is_empty());
    }
}
