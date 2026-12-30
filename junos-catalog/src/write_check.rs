//! Write-path validation: reject configuration paths the device's release
//! does not have, the main defence against invented configuration.

use super::{Catalog, Resolution};
use crate::CatalogError;

/// `set`-format verbs whose argument is a configuration path. `edit`, `top`,
/// `up` and `exit` move the level (see `set_paths`); other verbs (`insert`,
/// `rename`, `annotate`, `copy`, ...) are left to the device.
const PATH_VERBS: [&str; 6] = [
    "set",
    "delete",
    "deactivate",
    "activate",
    "protect",
    "unprotect",
];
/// Bad lines named in one error or warning; the rest are counted.
const MAX_REPORTED: usize = 20;
const MAX_SUGGESTIONS: usize = 3;
/// Paths devices accept that Juniper's published YANG lacks, found by loading
/// real configurations (the bench-lab baselines). Matching is by prefix: an
/// entry accepts every path below it; `*` matches any one token (a list key).
/// Add to this when a real configuration line is falsely rejected.
const KNOWN_OMISSIONS: &[&[&str]] = &[
    // SRX branch factory default (SRX345, SRX1600 on 25.4).
    &["system", "phone-home"],
    // The preloaded CA bundle (SRX1600, SRX345, SRX440 on 25.4; vSRX 26.2).
    &["security", "pki", "ca-profile", "*", "pre-load"],
    // vSRX 26.2 and SRX440 25.4 managed by Security Director Cloud.
    &[
        "security",
        "log",
        "stream",
        "*",
        "transport",
        "division",
        "line-based",
    ],
    // vSRX and SRX440 on 25.4 and 26.2.
    &["system", "processes", "ntp", "enable"],
    // SRX440 on 25.4.
    &[
        "system",
        "configuration-database",
        "ephemeral",
        "purge-on-version",
    ],
    // vSRX on 24.4 and 26.2; the catalog has only `web-management https`.
    &["system", "services", "web-management", "http", "interface"],
    &[
        "system",
        "services",
        "extension-service",
        "request-response",
        "grpc",
        "clear-text",
        "port",
    ],
    // vSRX chassis cluster on 26.2.
    &["system", "services", "rlogin"],
];

/// Whether `tokens` starts with a [`KNOWN_OMISSIONS`] entry.
fn known_omission(tokens: &[&str]) -> bool {
    KNOWN_OMISSIONS.iter().any(|omitted| {
        omitted.len() <= tokens.len()
            && omitted
                .iter()
                .zip(tokens)
                .all(|(want, have)| *want == "*" || want == have)
    })
}

/// Whether a token path exists on a resolved train.
type PathCheck = fn(&Catalog, &Resolution, &[&str]) -> bool;

/// One path to check: the line it came from, its tokens, and whether an
/// unknown path may be an error (`false` only ever warns).
struct Checked {
    line: String,
    tokens: Vec<String>,
    strict: bool,
}

/// Configuration text to check, in the format a load would use.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConfigPayload {
    /// `set` / `delete` lines (display set).
    Set(String),
    /// Curly-brace configuration text.
    Text(String),
    /// Configuration XML.
    Xml(String),
}

/// A configuration line whose path is not in the catalog for a train.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnknownPath {
    /// The offending line (or path), as written.
    pub line: String,
    /// Up to 3 nearest catalog paths, best first.
    pub nearest: Vec<String>,
    /// False for `delete`/`deactivate` lines and lines after `up` or `exit`
    /// (whose hierarchy level is not tracked): callers should only warn.
    pub strict: bool,
}

/// The paths of `payload` the catalog does not know on the resolved train,
/// with no policy applied: [`check_config_paths`] adds the reject-or-warn
/// rule; a caller covering several devices applies its own.
///
/// `set` lines check the path after the verb, relative to any `edit`; text
/// and XML check top-level and second-level statement names only. Skips
/// `groups`, `apply-groups`, comments, blank lines and wildcard (`<*>`) or
/// `replace:`-style markers.
pub fn unknown_config_paths(
    catalog: &Catalog,
    res: &Resolution,
    payload: &ConfigPayload,
) -> Vec<UnknownPath> {
    unknown(catalog, res, payload)
        .into_iter()
        .map(|path| UnknownPath {
            nearest: nearest(catalog, res, &path.tokens),
            line: path.line,
            strict: path.strict,
        })
        .collect()
}

fn unknown(catalog: &Catalog, res: &Resolution, payload: &ConfigPayload) -> Vec<Checked> {
    let (paths, exists): (_, PathCheck) = match payload {
        ConfigPayload::Set(text) => (set_paths(text), Catalog::config_path_exists),
        ConfigPayload::Text(text) => (text_paths(text), Catalog::config_path_exists),
        ConfigPayload::Xml(text) => (xml_paths(text), xml_path_exists),
    };
    paths
        .into_iter()
        .filter(|path| !skipped(&path.tokens))
        .filter(|path| {
            let tokens: Vec<&str> = path.tokens.iter().map(String::as_str).collect();
            !(exists(catalog, res, &tokens) || known_omission(&tokens))
        })
        .collect()
}

/// Checks every configuration path in `payload` against the resolved train
/// (see [`unknown_config_paths`] for what is checked).
///
/// On an exact resolution (`res.warning.is_none()`) unknown paths are an
/// error naming each bad line and up to 3 nearest catalog paths. They are
/// warnings instead on any other resolution, since the catalog may not match
/// the device, and for `delete`/`deactivate` lines and lines after `up` or
/// `exit` (whose hierarchy level is not tracked).
pub fn check_config_paths(
    catalog: &Catalog,
    res: &Resolution,
    payload: &ConfigPayload,
) -> Result<Vec<String>, CatalogError> {
    let (errors, warnings): (Vec<Checked>, Vec<Checked>) = unknown(catalog, res, payload)
        .into_iter()
        .partition(|path| path.strict && res.warning.is_none());

    let target = format!("{} {}", res.family, res.used);
    if !errors.is_empty() {
        return Err(CatalogError::Validation(format!(
            "configuration paths not in the {target} API catalog: {}. Use lookup_junos_api \
             (kind=config) to find the right path.",
            describe(catalog, res, &errors)
        )));
    }
    if warnings.is_empty() {
        return Ok(Vec::new());
    }
    let why = res.warning.as_deref().unwrap_or(
        "they delete or deactivate, or follow an `up` or `exit` whose level is not tracked",
    );
    Ok(vec![format!(
        "configuration paths not in the {target} API catalog were not rejected because {why}: {}",
        describe(catalog, res, &warnings)
    )])
}

/// Bad lines with their nearest catalog paths, the first 20 by name.
fn describe(catalog: &Catalog, res: &Resolution, bad: &[Checked]) -> String {
    let mut lines: Vec<String> = bad
        .iter()
        .take(MAX_REPORTED)
        .map(|path| {
            let nearest = nearest(catalog, res, &path.tokens);
            if nearest.is_empty() {
                format!("`{}`", path.line)
            } else {
                format!("`{}` (nearest: {})", path.line, nearest.join(", "))
            }
        })
        .collect();
    if bad.len() > MAX_REPORTED {
        lines.push(format!("and {} more", bad.len() - MAX_REPORTED));
    }
    lines.join("; ")
}

/// True for paths the catalog cannot judge: group definitions and references,
/// and wildcard or template markers.
fn skipped(tokens: &[String]) -> bool {
    tokens.first().is_none_or(|first| first == "groups")
        || tokens.iter().any(|token| {
            token == "apply-groups"
                || token == "apply-groups-except"
                || token == "wildcard"
                || token.starts_with('<')
        })
}

/// Splits on whitespace, keeping a double-quoted string (with `\"` escapes)
/// as one token.
fn tokenize(line: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    let mut chars = line.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '\\' if quoted => {
                current.push(ch);
                current.extend(chars.next());
            }
            '"' => {
                quoted = !quoted;
                current.push(ch);
            }
            ch if ch.is_whitespace() && !quoted => {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
            }
            ch => current.push(ch),
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

/// Each path-verb line of a `set`-format load, with its `edit` level
/// prepended. `top` returns to the root; after `up` or `exit` the level is
/// unknown, so later lines only warn.
fn set_paths(text: &str) -> Vec<Checked> {
    let mut paths = Vec::new();
    let mut level: Vec<String> = Vec::new();
    let mut level_known = true;
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') || line.starts_with("/*") {
            continue;
        }
        let mut tokens = tokenize(line);
        // `top <command>` runs one command from the root.
        let rooted = tokens.first().is_some_and(|verb| verb == "top");
        if rooted {
            tokens.remove(0);
            if tokens.is_empty() {
                level.clear();
                level_known = true;
                continue;
            }
        }
        let Some(verb) = tokens.first().cloned() else {
            continue;
        };
        let base: Vec<String> = if rooted { Vec::new() } else { level.clone() };
        let known = level_known || rooted;
        match verb.as_str() {
            "up" | "exit" => {
                level_known = false;
                continue;
            }
            "edit" => {
                let mut path = base.clone();
                path.extend(tokens.drain(1..));
                if path.len() > base.len() {
                    paths.push(Checked {
                        line: line.to_owned(),
                        tokens: path.clone(),
                        strict: known,
                    });
                }
                level = path;
                level_known = known;
                continue;
            }
            _ => {}
        }
        if tokens.len() < 2 || !PATH_VERBS.contains(&verb.as_str()) {
            continue;
        }
        let mut path = base.clone();
        path.extend(tokens.drain(1..));
        paths.push(Checked {
            line: line.to_owned(),
            tokens: path,
            strict: known && !matches!(verb.as_str(), "delete" | "deactivate"),
        });
    }
    paths
}

/// Strips `/* ... */` and `#` comments outside quoted strings.
fn strip_comments(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    let mut quoted = false;
    while let Some(ch) = chars.next() {
        match ch {
            '\\' if quoted => {
                out.push(ch);
                out.extend(chars.next());
            }
            '"' => {
                quoted = !quoted;
                out.push(ch);
            }
            '/' if !quoted && chars.peek() == Some(&'*') => {
                chars.next();
                let mut last = ' ';
                for next in chars.by_ref() {
                    if last == '*' && next == '/' {
                        break;
                    }
                    last = next;
                }
                out.push(' ');
            }
            '#' if !quoted => {
                for next in chars.by_ref() {
                    if next == '\n' {
                        out.push('\n');
                        break;
                    }
                }
            }
            ch => out.push(ch),
        }
    }
    out
}

/// `(statement, path tokens)` for each top-level and second-level statement
/// of a curly-brace load.
fn text_paths(text: &str) -> Vec<Checked> {
    let text = strip_comments(text);
    let mut paths = Vec::new();
    // Tokens of the open top-level statement while at depth >= 1.
    let mut top: Vec<String> = Vec::new();
    let mut depth = 0usize;
    let mut statement = String::new();
    let mut quoted = false;
    let mut escaped = false;
    for ch in text.chars() {
        if quoted {
            statement.push(ch);
            match ch {
                _ if escaped => escaped = false,
                '\\' => escaped = true,
                '"' => quoted = false,
                _ => {}
            }
            continue;
        }
        match ch {
            '"' => {
                quoted = true;
                statement.push(ch);
            }
            '{' | ';' | '}' => {
                let mut tokens = tokenize(&statement);
                statement.clear();
                // `replace:`, `inactive:`, `protect:` ... mark a statement.
                if tokens.first().is_some_and(|token| token.ends_with(':')) {
                    tokens.remove(0);
                }
                if !tokens.is_empty() {
                    match depth {
                        0 => {
                            paths.push(Checked {
                                line: tokens.join(" "),
                                tokens: tokens.clone(),
                                strict: true,
                            });
                            top = tokens;
                        }
                        1 => {
                            let mut path = top.clone();
                            path.extend(tokens);
                            paths.push(Checked {
                                line: path.join(" "),
                                tokens: path,
                                strict: true,
                            });
                        }
                        _ => {}
                    }
                }
                match ch {
                    '{' => depth += 1,
                    '}' => depth = depth.saturating_sub(1),
                    _ => {}
                }
            }
            ch => statement.push(ch),
        }
    }
    paths
}

/// `(element path, names)` for each top-level and second-level element of an
/// XML load, below an optional `<configuration>` wrapper.
fn xml_paths(text: &str) -> Vec<Checked> {
    let mut paths = Vec::new();
    let mut stack: Vec<String> = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find('<') {
        rest = &rest[start + 1..];
        if let Some(after) = rest.strip_prefix("!--") {
            rest = after.find("-->").map_or("", |end| &after[end + 3..]);
            continue;
        }
        if let Some(after) = rest.strip_prefix("![CDATA[") {
            rest = after.find("]]>").map_or("", |end| &after[end + 3..]);
            continue;
        }
        let Some(end) = rest.find('>') else {
            break;
        };
        let tag = &rest[..end];
        rest = &rest[end + 1..];
        if tag.starts_with('?') || tag.starts_with('!') {
            continue;
        }
        if tag.starts_with('/') {
            stack.pop();
            continue;
        }
        let name = tag
            .split(|ch: char| ch.is_whitespace() || ch == '/')
            .next()
            .unwrap_or_default();
        // Namespace prefixes (`junos:`) are not part of the path.
        let name = name.rsplit(':').next().unwrap_or_default().to_owned();
        // `<undocumented>` wraps statements without adding a level, and
        // `<junos:comment>` is an annotation, not a statement.
        let wrapped = stack.first().is_some_and(|first| first == "configuration");
        let ancestors: Vec<String> = stack
            .iter()
            .skip(usize::from(wrapped))
            .filter(|ancestor| *ancestor != "undocumented")
            .cloned()
            .collect();
        let statement = !(stack.is_empty() && name == "configuration")
            && name != "undocumented"
            && name != "comment"
            && !ancestors.iter().any(|ancestor| ancestor == "comment");
        if statement && ancestors.len() < 2 {
            let mut path = ancestors;
            path.push(name.clone());
            paths.push(Checked {
                line: path.join(" "),
                tokens: path,
                strict: true,
            });
        }
        if !tag.ends_with('/') {
            stack.push(name);
        }
    }
    paths
}

/// Whether XML element names (`["system", "host-name"]`) are a catalog
/// path. XML never elides list keywords, so the names must match exactly,
/// except below a list that mirrors the root hierarchy (`logical-systems`).
fn xml_path_exists(catalog: &Catalog, res: &Resolution, names: &[&str]) -> bool {
    let Some(data) = catalog.config_data(res.family) else {
        return false;
    };
    let node = |path: &str| {
        data.entries
            .get(path)
            .and_then(|variants| variants.iter().find(|v| v.trains.contains(&res.used)))
    };
    let mirrors_root = names
        .first()
        .and_then(|first| node(first))
        .is_some_and(|entry| {
            entry
                .note
                .as_deref()
                .is_some_and(|note| note.contains("root hierarchy"))
        });
    match names {
        [_, second] if mirrors_root => node(second).is_some() || second == &"name",
        _ => node(&names.join(" ")).is_some(),
    }
}

/// Levenshtein distance between two tokens.
pub(super) fn edit_distance(left: &str, right: &str) -> usize {
    let right: Vec<char> = right.chars().collect();
    let mut row: Vec<usize> = (0..=right.len()).collect();
    for (i, lch) in left.chars().enumerate() {
        let mut diagonal = row[0];
        row[0] = i + 1;
        for (j, rch) in right.iter().enumerate() {
            let above = row[j + 1];
            row[j + 1] = (above + 1)
                .min(row[j] + 1)
                .min(diagonal + usize::from(lch != *rch));
            diagonal = above;
        }
    }
    row[right.len()]
}

/// Up to 3 catalog paths nearest the first bad token of `tokens`: paths whose
/// parent words all appear earlier in the line, most shared words first, then
/// by edit distance of their last word to the bad token.
pub(super) fn nearest(catalog: &Catalog, res: &Resolution, tokens: &[String]) -> Vec<String> {
    let Some(data) = catalog.config_data(res.family) else {
        return Vec::new();
    };
    let in_train: Vec<&String> = data
        .entries
        .iter()
        .filter(|(_, variants)| variants.iter().any(|v| v.trains.contains(&res.used)))
        .map(|(path, _)| path)
        .collect();
    let words: std::collections::HashSet<&str> =
        in_train.iter().flat_map(|path| path.split(' ')).collect();
    let closest_word = |token: &str| {
        words
            .iter()
            .map(|word| edit_distance(token, word))
            .min()
            .unwrap_or(usize::MAX)
    };
    // The bad token: the first one that is not a catalog word but is close to
    // one (a typo), else the last token (an invented name or value).
    let bad = tokens
        .iter()
        .position(|token| {
            !words.contains(token.as_str()) && closest_word(token) <= token.len().div_ceil(3)
        })
        .unwrap_or(tokens.len().saturating_sub(1));
    let Some(bad_token) = tokens.get(bad) else {
        return Vec::new();
    };
    let before: std::collections::HashSet<&str> =
        tokens[..bad].iter().map(String::as_str).collect();

    let is_list = |path: &str| {
        data.entries.get(path).is_some_and(|variants| {
            variants
                .iter()
                .any(|v| v.trains.contains(&res.used) && v.kind == "list")
        })
    };
    // (parent words found in the line, edit distance, depth, path). A parent
    // word missing from the line is allowed only where the CLI elides it: a
    // list keyword (`interfaces ge-0/0/0` for `interfaces interface ge-0/0/0`).
    let mut ranked: Vec<(usize, usize, usize, &String)> = in_train
        .into_iter()
        .filter_map(|path| {
            let (parent, last) = path.rsplit_once(' ').unwrap_or(("", path));
            let mut matched = 0;
            let mut prefix = String::new();
            for word in parent.split(' ').filter(|w| !w.is_empty()) {
                if !prefix.is_empty() {
                    prefix.push(' ');
                }
                prefix.push_str(word);
                if before.contains(word) {
                    matched += 1;
                } else if !is_list(&prefix) {
                    return None;
                }
            }
            Some((
                matched,
                edit_distance(bad_token, last),
                path.matches(' ').count(),
                path,
            ))
        })
        .collect();
    ranked.sort_by(|left, right| {
        right
            .0
            .cmp(&left.0)
            .then(left.1.cmp(&right.1))
            .then(left.2.cmp(&right.2))
            .then(left.3.cmp(right.3))
    });
    ranked
        .into_iter()
        .take(MAX_SUGGESTIONS)
        .map(|(.., path)| path.clone())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::super::{Family, Train, fixture_catalog};
    use super::*;

    fn resolution(major: u16, minor: u16) -> Resolution {
        fixture_catalog().resolve(Family::JunosEs, Train { major, minor }, None)
    }

    fn set(text: &str) -> ConfigPayload {
        ConfigPayload::Set(text.into())
    }

    #[test]
    fn write_check_accepts_known_set_paths() {
        let warnings = check_config_paths(
            &fixture_catalog(),
            &resolution(25, 4),
            &set(
                "set system name-server 1.1.1.2 routing-instance mgmt_junos\n\
                  delete interfaces ge-0/0/0 unit 0\n\
                  deactivate security policies from-zone a to-zone b policy \"p 1\"\n\
                  set system host-name \"r1 lab\"\n\
                  rename interfaces ge-0/0/0 to ge-0/0/1",
            ),
        )
        .unwrap();
        assert!(warnings.is_empty());
    }

    #[test]
    fn write_check_rejects_typo_with_suggestion() {
        let catalog = fixture_catalog();
        let res = resolution(25, 4);
        let error = check_config_paths(
            &catalog,
            &res,
            &set("set securty policies from-zone a to-zone b policy p match source-address any"),
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("set securty policies"), "{error}");
        assert!(error.contains("nearest: security"), "{error}");

        let error = check_config_paths(&catalog, &res, &set("set system name-serverz 1.1.1.1"))
            .unwrap_err()
            .to_string();
        assert!(error.contains("nearest: system name-server"), "{error}");

        let error = check_config_paths(&catalog, &res, &set("set firewal family inet"))
            .unwrap_err()
            .to_string();
        assert!(error.contains("set firewal family inet"), "{error}");

        let error = check_config_paths(&catalog, &res, &set("set interfaces ge-0/0/0 unti 0"))
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("nearest: interfaces interface unit"),
            "{error}"
        );
    }

    #[test]
    fn write_check_skips_groups_and_comments() {
        let warnings = check_config_paths(
            &fixture_catalog(),
            &resolution(25, 4),
            &set("# set bogus\n\n/* set bogus */\n\
                  set groups G bogus thing\n\
                  set apply-groups G\n\
                  set interfaces ge-0/0/0 apply-groups G\n\
                  set interfaces <ge-*> unit 0 bogus\n\
                  set interfaces wildcard range bogus"),
        )
        .unwrap();
        assert!(warnings.is_empty());
    }

    #[test]
    fn write_check_fallback_only_warns() {
        let catalog = fixture_catalog();
        for res in [resolution(25, 2), resolution(24, 2)] {
            assert!(res.warning.is_some());
            let warnings =
                check_config_paths(&catalog, &res, &set("set securty policies")).unwrap();
            assert_eq!(warnings.len(), 1);
            assert!(warnings[0].contains("set securty policies"), "{warnings:?}");
        }
        let guessed = catalog.resolve(
            Family::JunosEs,
            Train {
                major: 25,
                minor: 4,
            },
            Some(crate::Inexact::SrxEvo),
        );
        assert_eq!(
            check_config_paths(&catalog, &guessed, &set("set securty x"))
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn write_check_text_format_top_level() {
        let catalog = fixture_catalog();
        let res = resolution(25, 4);
        let good = "/* lab */\nsystem {\n    host-name \"r1 {x}\";\n    name-server {\n        \
                    1.1.1.2;\n    }\n}\nreplace: interfaces {\n    ge-0/0/0 {\n        unit 0 { \
                    bogus-deep; }\n    }\n}\ngroups { G { anything; } }\n";
        let payload = ConfigPayload::Text(good.into());
        assert!(
            check_config_paths(&catalog, &res, &payload)
                .unwrap()
                .is_empty()
        );

        let error = check_config_paths(
            &catalog,
            &res,
            &ConfigPayload::Text("system { host-nam r1; }\nsecurty { }".into()),
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("`system host-nam r1`"), "{error}");
        assert!(error.contains("`securty`"), "{error}");
    }

    #[test]
    fn write_check_xml_format_two_levels() {
        let catalog = fixture_catalog();
        let res = resolution(25, 4);
        let good = "<configuration><!-- c --><system><host-name>r1</host-name>\
                    <name-server><name>1.1.1.2</name></name-server></system>\
                    <interfaces><interface><name>ge-0/0/0</name><bogus/></interface>\
                    </interfaces></configuration>";
        assert!(
            check_config_paths(&catalog, &res, &ConfigPayload::Xml(good.into()))
                .unwrap()
                .is_empty()
        );
        let error = check_config_paths(
            &catalog,
            &res,
            &ConfigPayload::Xml("<system><host-nam>r1</host-nam></system>".into()),
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("`system host-nam`"), "{error}");
    }

    #[test]
    fn write_check_tracks_edit_levels() {
        let catalog = fixture_catalog();
        let res = resolution(25, 4);
        let relative = "edit system\nset host-name r1\nset name-server 1.1.1.2\ntop\n\
                        set interfaces ge-0/0/0 unit 0 description x\n\
                        edit security policies\ntop set system host-name r2";
        assert!(
            check_config_paths(&catalog, &res, &set(relative))
                .unwrap()
                .is_empty()
        );

        let error = check_config_paths(&catalog, &res, &set("edit system\nset host-nam r1"))
            .unwrap_err()
            .to_string();
        assert!(error.contains("`set host-nam r1`"), "{error}");
        let error = check_config_paths(&catalog, &res, &set("edit securty"))
            .unwrap_err()
            .to_string();
        assert!(error.contains("`edit securty`"), "{error}");

        // After `up` the level is unknown: unknown paths only warn, until `top`.
        let warnings = check_config_paths(
            &catalog,
            &res,
            &set("edit system name-server\nup\nset host-name r1"),
        )
        .unwrap();
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("`up`"), "{warnings:?}");
        let error = check_config_paths(&catalog, &res, &set("edit system\nup\ntop\nset securty x"))
            .unwrap_err()
            .to_string();
        assert!(error.contains("securty"), "{error}");
    }

    #[test]
    fn write_check_delete_and_deactivate_only_warn() {
        let catalog = fixture_catalog();
        let res = resolution(25, 4);
        let warnings = check_config_paths(
            &catalog,
            &res,
            &set("delete system host-nam r1\ndeactivate securty policies"),
        )
        .unwrap();
        assert_eq!(warnings.len(), 1);
        assert!(
            warnings[0].contains("delete system host-nam") && warnings[0].contains("securty"),
            "{warnings:?}"
        );
        assert!(check_config_paths(&catalog, &res, &set("activate securty policies")).is_err());
    }

    #[test]
    fn write_check_xml_skips_comment_and_undocumented() {
        let catalog = fixture_catalog();
        let res = resolution(25, 4);
        let xml = "<configuration><junos:comment>/* lab */</junos:comment>\
                   <system><undocumented><host-name>r1</host-name></undocumented>\
                   <junos:comment>note</junos:comment></system>\
                   <undocumented><security><policies/></security></undocumented></configuration>";
        assert!(
            check_config_paths(&catalog, &res, &ConfigPayload::Xml(xml.into()))
                .unwrap()
                .is_empty()
        );
        let bad = "<system><undocumented><host-nam>r1</host-nam></undocumented></system>";
        let error = check_config_paths(&catalog, &res, &ConfigPayload::Xml(bad.into()))
            .unwrap_err()
            .to_string();
        assert!(error.contains("`system host-nam`"), "{error}");
    }

    #[test]
    fn known_omissions_match_by_prefix_with_wildcards() {
        assert!(known_omission(&["system", "phone-home", "server", "x"]));
        assert!(known_omission(&[
            "security",
            "pki",
            "ca-profile",
            "CA1",
            "pre-load"
        ]));
        assert!(!known_omission(&[
            "security",
            "pki",
            "ca-profile",
            "CA1",
            "pre-lod"
        ]));
        assert!(!known_omission(&["system", "phone"]));
    }

    /// The bench-lab baselines (`tests/fixtures/write_check/`, secrets and
    /// public addresses replaced) must load without a single rejection, even
    /// when the resolution is forced exact.
    #[test]
    fn write_check_accepts_bench_lab_baselines() {
        let devices = [
            (
                "bench-ex2300",
                Family::JunosEx,
                "23.4R2-S2.1",
                include_str!("../tests/fixtures/write_check/bench-ex2300.set"),
            ),
            (
                "bench-srx1600",
                Family::JunosEs,
                "25.4R1.12",
                include_str!("../tests/fixtures/write_check/bench-srx1600.set"),
            ),
            (
                "bench-srx440",
                Family::JunosEs,
                "25.4X300-D40.2-EVO",
                include_str!("../tests/fixtures/write_check/bench-srx440.set"),
            ),
            (
                "bench-srx345",
                Family::JunosEs,
                "25.4R1-S2.3",
                include_str!("../tests/fixtures/write_check/bench-srx345.set"),
            ),
            (
                "bench-vsrx-inet",
                Family::JunosEs,
                "26.2R1.7",
                include_str!("../tests/fixtures/write_check/bench-vsrx-inet.set"),
            ),
            (
                "bench-csrx",
                Family::JunosEs,
                "26.2R1.7",
                include_str!("../tests/fixtures/write_check/bench-csrx.set"),
            ),
        ];
        let catalog = Catalog::embedded();
        let mut failures = Vec::new();
        for (device, family, release, text) in devices {
            let train = super::super::train_for(release).unwrap();
            let res = Resolution {
                warning: None,
                ..catalog.resolve(family, train, None)
            };
            if let Err(error) = check_config_paths(catalog, &res, &set(text)) {
                failures.push(format!("{device}: {error}"));
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));

        // Lines a 26.2 vSRX commits whose leaf keyword the CLI omits; each
        // was rejected before its leaf joined POSITIONAL_LEAVES.
        let res = Resolution {
            warning: None,
            ..catalog.resolve(
                Family::JunosEs,
                super::super::train_for("26.2R1.7").unwrap(),
                None,
            )
        };
        for line in [
            "set routing-options autonomous-system 65000",
            "set security log stream s1 host 192.0.2.1",
            "set security nat source rule-set r1 rule n1 then source-nat pool p1",
            "set interfaces st0 unit 30 family inet unnumbered-address ge-0/0/0.0",
            "set routing-instances CUST-A route-distinguisher 65000:100",
            "set security nat destination rule-set RS rule R1 match destination-address 198.51.100.10/32",
            "set security nat source rule-set RS rule R1 match source-address 192.0.2.0/24",
            "set security nat destination rule-set RS rule R1 match destination-address-name WEB",
            "set security nat destination rule-set RS rule R1 match destination-port 443",
            "set security nat destination rule-set RS rule R1 then destination-nat pool P1",
            "set security nat static rule-set RS rule R1 match destination-address 198.51.100.10/32",
            "set security nat static rule-set RS rule R1 then static-nat prefix 192.0.2.10/32",
            "set security nat static rule-set RS rule R1 then static-nat prefix-name WEB",
        ] {
            assert!(
                check_config_paths(catalog, &res, &set(line)).is_ok(),
                "{line}"
            );
        }
        // Invented paths an LLM wrote for the same features stay rejected.
        for line in [
            "set security ike gateway g1 pre-shared-key ascii-text x",
            "set security policies global policy p1 from-zone a to-zone b then permit",
            "set security idp idp-policy i1 active-policy",
            "set routing-options autonomous-system 65000 bogus",
            "set routing-instances CUST-A route-distinguisher 65000:100 bogus",
            "set security nat static rule-set RS rule R1 match destination-adress 198.51.100.10/32",
            "set security nat static rule-set RS rule R1 then static-nat prefix 192.0.2.10/32 bogus",
            "set security nat destination rule-set RS rule R1 match destinaton-address 198.51.100.10/32",
        ] {
            assert!(
                check_config_paths(catalog, &res, &set(line)).is_err(),
                "{line}"
            );
        }

        // The lenience that admits those lines still rejects invented ones.
        for family in [Family::JunosEs, Family::JunosEvo, Family::JunosEx] {
            let res = catalog.resolve(
                family,
                Train {
                    major: 25,
                    minor: 4,
                },
                None,
            );
            let res = Resolution {
                warning: None,
                ..res
            };
            for line in [
                "set securty policies from-zone a to-zone b policy p then permit",
                "set system name-serverz 1.1.1.1",
                "set firewal family inet",
                "set interfaces ge-0/0/0 unti 0 family inet",
                "set security policies default-policy deny-all extra-knob",
                "set security policies default-policy deny-al",
                "set system server 1.1.1.1",
                "set interfaces ge-0/0/0 disabel",
                "set system services ssh login allow",
                "set interfaces ge-0/0/0 mode trunk",
                "set security zones security-zone trust tcp-rstt",
                "set protocols ospf area 0 interfacee",
                "set interfaces ge-0/0/0 unit 0 disabel",
            ] {
                assert!(
                    check_config_paths(catalog, &res, &set(line)).is_err(),
                    "{family}: {line}"
                );
            }
        }
    }

    /// Each line with whether the check accepts it, on a 26.2 resolution.
    fn verdicts<'a>(family: Family, lines: &[&'a str]) -> Vec<(&'a str, bool)> {
        let catalog = Catalog::embedded();
        let train = super::super::train_for("26.2R1.7").unwrap();
        let res = Resolution {
            warning: None,
            ..catalog.resolve(family, train, None)
        };
        lines
            .iter()
            .map(|line| {
                let accepted = check_config_paths(catalog, &res, &set(line)).is_ok();
                (*line, accepted)
            })
            .collect()
    }

    /// Every line of `accepted` passes and every line of `refused` does not.
    fn assert_verdicts(accepted: &[&str], refused: &[&str]) {
        for (line, ok) in verdicts(Family::JunosEs, accepted) {
            assert!(ok, "refused: {line}");
        }
        for (line, ok) in verdicts(Family::JunosEs, refused) {
            assert!(!ok, "accepted: {line}");
        }
    }

    /// Lists and leaves whose keyword the CLI omits, and CLI names the YANG
    /// spells differently.
    #[test]
    fn write_check_accepts_the_remaining_omitted_keywords() {
        assert_verdicts(
            &[
                "set policy-options prefix-list PL 192.0.2.0/24",
                "set policy-options prefix-list PL 2001:db8::/32",
                "set groups G policy-options prefix-list <*> <*>",
                "set policy-options prefix-list PL apply-path \"system ntp server <*>\"",
                "set policy-options rtf-prefix-list R 65000:1/64",
                "set policy-options as-path A1 65000",
                "set policy-options as-path-group AG as-path A1 65000",
                "set interfaces ge-0/0/1 gigether-options 802.3ad ae0",
                "set interfaces ge-0/0/1 ether-options 802.3ad ae0",
                "set interfaces interface-range R member-range ge-0/0/1 to ge-0/0/5",
                "set security nat static rule-set RS rule R match destination-port 80",
                "set security nat static rule-set RS rule R match destination-port 80 to 90",
                "set security nat static rule-set RS rule R then static-nat prefix 192.0.2.1/32 mapped-port 80 to 90",
                "set security nat source rule-set RS rule R match destination-port 80 to 90",
                "set security nat destination rule-set RS rule R match destination-port 80 to 90",
                "set security nat destination pool P routing-instance C",
                "set protocols bgp group G metric-out 10",
                "set protocols bgp group G neighbor 192.0.2.2 metric-out igp 10",
                "set protocols bgp group G metric-out minimum-igp 10",
                "set policy-options policy-statement P term T then metric igp 5",
                "set policy-options policy-statement P term T then next-hop 192.0.2.1",
                "set policy-options policy-statement P term T then next-hop self",
                "set policy-options condition C if-route-exists 192.0.2.0/24 table inet.0",
                "set routing-options confederation 65000 members 65001",
                "set firewall family inet filter F term T then routing-instance C",
                "set security advance-policy-based-routing profile P rule R then routing-instance C",
                "set protocols mpls path P1 192.0.2.9 strict",
                "set snmp trap-options source-address 192.0.2.1",
                "set class-of-service interfaces ge-0/0/0 unit 0 shaping-rate 10m",
                "set class-of-service forwarding-classes queue 5 ef",
                "set class-of-service schedulers S transmit-rate 10m",
                "set class-of-service schedulers S transmit-rate remainder",
                "set forwarding-options dhcp-relay server-group SG 192.0.2.1",
                "set forwarding-options dhcp-relay active-server-group SG",
                "set switch-options vtep-source-interface lo0.0",
                "set chassis cluster redundancy-group 1 ip-monitoring family inet 192.0.2.1 weight 100",
            ],
            &[
                "set policy-options prefix-list PL bogus",
                "set policy-options prefix-list PL 192.0.2.0/24 bogus",
                "set policy-options as-path A1 65000 bogus",
                "set interfaces ge-0/0/1 gigether-options 802.3ax ae0",
                "set interfaces ge-0/0/1 802.3ad ae0",
                "set interfaces interface-range R member-range ge-0/0/1 too ge-0/0/5",
                "set security nat static rule-set RS rule R match destination-port http",
                "set security nat source rule-set RS rule R match destination-port 80 too 90",
                "set protocols bgp group G metric-out igpp",
                "set protocols bgp group G metric 10",
                "set policy-options policy-statement P term T then metric bogus",
                "set policy-options policy-statement P term T then next-hop sef",
                "set policy-options condition C if-route-exists bogus",
                "set routing-options confederation 65000 bogus",
                "set class-of-service interfaces ge-0/0/0 bogus",
                "set class-of-service schedulers S transmit-rate remander",
                "set forwarding-options dhcp-relay server-group SG bogus",
                "set interfaces ge-0/0/0 bogus",
                "set routing-instances C bogus",
            ],
        );
    }

    /// Match types, community actions and SecIntel categories: only the
    /// words the schema names, with a value only where one belongs.
    #[test]
    fn write_check_reads_match_types_actions_and_secintel_categories() {
        assert_verdicts(
            &[
                "set policy-options policy-statement P term T from route-filter 192.0.2.0/24 exact",
                "set policy-options policy-statement P from route-filter 192.0.2.0/24 orlonger accept",
                "set policy-options policy-statement P term T from route-filter 192.0.2.0/24 upto /28",
                "set policy-options policy-statement P term T from route-filter 192.0.2.0/24 prefix-length-range /25-/28",
                "set policy-options policy-statement P term T from route-filter 192.0.2.0/24 through 192.0.2.0/28",
                "set policy-options policy-statement P term T from source-address-filter 192.0.2.0/24 longer",
                "set policy-options policy-statement P term T from prefix-list-filter PL orlonger",
                "set routing-options martians 192.0.2.0/24 orlonger allow",
                "set policy-options policy-statement P term T then community add C1",
                "set policy-options policy-statement P term T then community + C1",
                "set policy-options policy-statement P then community delete C1",
                "set policy-options community C1 members 65000:1",
                "set services security-intelligence policy SI CC PROF",
                "set services security-intelligence default-policy Infected-Hosts PROF",
            ],
            &[
                "set policy-options policy-statement P term T from route-filter 192.0.2.0/24 exactt",
                "set policy-options policy-statement P term T from route-filter 192.0.2.0/24 exact 28",
                "set policy-options policy-statement P term T from route-filter 192.0.2.0/24 upto",
                "set policy-options policy-statement P term T from route-filter 192.0.2.0/24 upto 28",
                "set policy-options policy-statement P term T from route-filter 192.0.2.0/24 through bogus",
                "set policy-options policy-statement P term T from prefix-list-filter PL upto /28",
                "set policy-options policy-statement P term T then community C1",
                "set policy-options policy-statement P term T then community ad C1",
                "set policy-options policy-statement P term T then community add C1 C2",
                "set policy-options policy-statement P term T then tunnel-attribute add TA",
                "set services security-intelligence policy SI BOGUS PROF",
                "set services security-intelligence policy SI CC PROF bogus",
            ],
        );
    }

    /// Statements lab devices print but Juniper's YANG lacks, and typos of them.
    #[test]
    fn write_check_accepts_only_the_printed_part_of_known_omissions() {
        assert_verdicts(
            &[
                "set security log stream S transport division line-based",
                "set system processes ntp enable",
                "set system configuration-database ephemeral purge-on-version 50",
                "set system services web-management http interface fxp0.0",
                "set system services extension-service request-response grpc clear-text port 32767",
                "set system services rlogin",
            ],
            &[
                "set security log stream S transport division line-ased",
                "set system processes ntp enabled",
                "set system configuration-database ephemeral purge-on-versoin 50",
                "set system services web-management http inteface fxp0.0",
                "set system services extension-service request-response grpc clear-text pot 32767",
                "set system services rloginn",
            ],
        );
    }

    /// #810: valid lines whose keyword the CLI omits, and near misses that must
    /// stay refused.
    #[test]
    fn write_check_accepts_syslog_host_and_vrf_target_without_their_keyword() {
        for family in [Family::JunosEs, Family::JunosEvo, Family::JunosEx] {
            for (line, accepted) in verdicts(
                family,
                &[
                    "set system syslog host 192.0.2.10 any info",
                    "set system syslog host 192.0.2.10 interactive-commands any",
                    "set system syslog host 192.0.2.10 change-log none",
                    "set system syslog host 192.0.2.10 port 514",
                    "set routing-instances CUST-A vrf-target target:65000:100",
                    "set routing-instances CUST-A vrf-target import target:65000:100",
                    "set routing-instances CUST-A vrf-target target:65000:1 export target:65000:2",
                    "set protocols evpn vni-options vni 100 vrf-target target:65000:100",
                    "set switch-options vrf-target target:65000:100",
                    "set logical-systems LS1 routing-instances CUST-A vrf-target target:65000:100",
                ],
            ) {
                assert!(accepted, "{family}: {line}");
            }
            for (line, accepted) in verdicts(
                family,
                &[
                    "set system syslog host 192.0.2.10 bogus info",
                    "set system syslog host 192.0.2.10 any bogus",
                    "set system syslog host 192.0.2.10 bogus",
                    "set system syslog file messages bogus info",
                    "set system syslog hots 192.0.2.10 any info",
                    "set routing-instances CUST-A vrf-target target:65000:100 bogus",
                    "set routing-instances CUST-A vrf-target exprot target:65000:100",
                    "set routing-instances CUST-A vrf-targe target:65000:100",
                    // `community` stays a keyword everywhere else.
                    "set routing-options static route 192.0.2.0/24 65000:100",
                ],
            ) {
                assert!(!accepted, "{family}: {line}");
            }
        }
    }

    /// Statements with the same gap as #810, as lab SRXs print them, plus their
    /// direct siblings; each entry is tied to its parent.
    #[test]
    fn write_check_accepts_other_omitted_keywords_only_below_their_parent() {
        for (line, accepted) in verdicts(
            Family::JunosEs,
            &[
                "set interfaces lo0 unit 0 family inet filter input PROTECT-RE",
                "set interfaces lo0 unit 0 family inet6 filter output F6",
                "set interfaces ge-0/0/1 gigether-options redundant-parent reth0",
                "set policy-options policy-statement P term T then metric 20",
                "set policy-options policy-statement P term T then metric add 5",
                "set policy-options policy-statement P then local-preference 200",
                "set policy-options policy-statement P term T then preference 5",
                "set policy-options policy-statement P term T then tag 10",
                "set policy-options condition C if-route-exists address-family inet 192.0.2.0/24 table inet.0",
                "set routing-options static route 0.0.0.0/0 preference 5",
                "set routing-options static route 0.0.0.0/0 metric 5",
                "set routing-options static route 0.0.0.0/0 tag 5",
                "set system backup-router 192.0.2.1",
                "set system backup-router 192.0.2.1 destination 198.51.100.0/24",
                "set security nat source pool P port range 10000",
                "set security nat source pool P port range to 10099",
                "set security nat source pool P port range 10000 to 10099",
                "set security address-book global address A range-address 192.0.2.1 to 192.0.2.9",
                "set security ike gateway G local-identity hostname a.example.com",
                "set security ike gateway G remote-identity inet 192.0.2.1",
                "set security ike gateway G local-identity inet6 2001:db8::1",
                "set security ike gateway G remote-identity user-at-hostname u@example.com",
                "set security ike gateway G local-identity key-id K1",
                "set chassis high-availability local-id 1",
                "set chassis high-availability local-id 1 local-ip 192.0.2.1",
                "set chassis high-availability local-domain-id 1",
                "set chassis high-availability grid-id 1",
                "set chassis high-availability services-redundancy-group 1 peer-id 2",
                "set chassis high-availability services-redundancy-group 1 active-signal-route 192.0.2.1",
                "set chassis high-availability services-redundancy-group 1 backup-signal-route 192.0.2.1",
                "set chassis high-availability services-redundancy-group 1 activeness-probe dest-ip 192.0.2.1",
            ],
        ) {
            assert!(accepted, "{line}");
        }
        for (line, accepted) in verdicts(
            Family::JunosEs,
            &[
                "set interfaces lo0 unit 0 family inet filter PROTECT-RE",
                "set interfaces lo0 unit 0 family inet filter input F bogus",
                "set interfaces ge-0/0/1 gigether-options redundant-parnt reth0",
                "set policy-options policy-statement P term T then metric 20 bogus",
                "set policy-options policy-statement P term T then metrik 20",
                "set policy-options condition C if-route-exists address-family inett 192.0.2.0/24",
                "set routing-options static route 0.0.0.0/0 preference 5 bogus",
                "set routing-options static route 0.0.0.0/0 192.0.2.1",
                "set system backup-router 192.0.2.1 bogus",
                "set security nat source pool P port 10000",
                "set security nat source pool P port range 10000 too 10099",
                "set security address-book global address A range-address 192.0.2.1 192.0.2.9",
                "set security ike gateway G local-identity a.example.com",
                "set security ike gateway G local-identity hostname a.example.com bogus",
                "set chassis high-availability 1",
                "set chassis high-availability services-redundancy-group 1 activeness-probe 192.0.2.1",
            ],
        ) {
            assert!(!accepted, "{line}");
        }
    }

    #[test]
    fn edit_distance_counts_edits() {
        assert_eq!(edit_distance("securty", "security"), 1);
        assert_eq!(edit_distance("", "abc"), 3);
        assert_eq!(edit_distance("unti", "unit"), 2);
    }
}
