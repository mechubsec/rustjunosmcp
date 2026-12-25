//! Resolve `set`-format configuration lines to absolute statements.
//!
//! Config deny rules are globs over one line of text, but a `set`-format load
//! is a small program: `edit` moves a level, `top`/`up` move it back, quotes
//! hide keywords, `;` and a bare `\r` separate statements. Matching raw lines
//! lets `edit system services` + `set telnet` slip past a rule on
//! `set system services telnet*`. This module turns every line into the
//! absolute statement the device will execute, so rules see that instead.
//!
//! A line whose meaning depends on state this module cannot know (an
//! abbreviated verb, `exit`, `copy`, `rename`, `wildcard`, `replace pattern`,
//! `load`, any verb not listed) is an [`Unresolved`] error: the caller refuses
//! the payload, because a rule cannot be applied to it with certainty.
//!
//! An unquoted `[ a b ]` list expands to one statement per element (at most
//! [`MAX_EXPANDED_STATEMENTS`]); unbalanced, nested or empty lists are refused.
//!
//! Known limits, both because they need the device's schema: path keywords are
//! not expanded (`set sys serv telnet` stays as typed), and several leaf
//! statements on one line (`set snmp community x view v authorization
//! read-write`) are not split, so a rule on the trailing leaf
//! (`set snmp community x authorization*`) does not match that line. Anchor such
//! rules with a wildcard before the leaf.

/// Verbs of the form `<verb> <path...>` whose path is relative to the level.
const PATH_VERBS: &[&str] = &[
    "set",
    "delete",
    "deactivate",
    "activate",
    "protect",
    "unprotect",
    "annotate",
    "insert",
];

/// One statement with its path resolved against the `edit` level.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Statement {
    /// 1-indexed line of the payload it came from.
    pub line_number: usize,
    /// The verb, for example `set` or `delete`.
    pub verb: String,
    /// Absolute path tokens, with quotes removed.
    pub path: Vec<String>,
}

impl Statement {
    /// The statement as one line, `verb` then path tokens; a token containing
    /// whitespace is quoted so it stays one token.
    pub fn text(&self) -> String {
        let mut text = self.verb.clone();
        for token in &self.path {
            text.push(' ');
            if token.is_empty() || token.contains(char::is_whitespace) || token.contains('"') {
                text.push('"');
                text.push_str(&token.replace('\\', "\\\\").replace('"', "\\\""));
                text.push('"');
            } else {
                text.push_str(token);
            }
        }
        text
    }
}

/// A line that cannot be resolved to an absolute statement with certainty.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unresolved {
    /// 1-indexed line of the payload.
    pub line_number: usize,
    /// Why, in a form safe to show a caller (never echoes the line).
    pub reason: &'static str,
}

/// Resolve every statement of a `set`-format payload to its absolute form.
///
/// # Errors
///
/// [`Unresolved`] for the first line that cannot be resolved with certainty.
pub fn resolve(text: &str) -> Result<Vec<Statement>, Unresolved> {
    let mut statements = Vec::new();
    // `None` once the level is unknown (after `exit`, or `top <command>`).
    let mut level: Option<Vec<String>> = Some(Vec::new());
    for (index, line) in text.lines().enumerate() {
        let line_number = index + 1;
        // A bare CR may be a line break to the device, so each CR-separated
        // segment is its own line; a comment hides only its own segment.
        for segment in line.split('\r') {
            if segment.trim_start().starts_with('#') {
                continue;
            }
            let fail = |reason| Unresolved {
                line_number,
                reason,
            };
            if segment.chars().any(|ch| ch.is_control() && ch != '\t') {
                return Err(fail("it contains a control character"));
            }
            for pieces in split_statements(segment).map_err(fail)? {
                for tokens in expand_lists(&pieces).map_err(fail)? {
                    apply(&tokens, &mut level, &mut statements, line_number).map_err(fail)?;
                }
            }
        }
    }
    Ok(statements)
}

/// Apply one statement to the level, recording the statement it resolves to.
fn apply(
    tokens: &[String],
    level: &mut Option<Vec<String>>,
    out: &mut Vec<Statement>,
    line_number: usize,
) -> Result<(), &'static str> {
    let (rooted, tokens) = match tokens.split_first() {
        Some((first, rest)) if first == "top" => {
            if rest.is_empty() {
                *level = Some(Vec::new());
                return Ok(());
            }
            (true, rest)
        }
        _ => (false, tokens),
    };
    let Some((verb, arguments)) = tokens.split_first() else {
        return Ok(());
    };
    let base = if rooted {
        Some(Vec::new())
    } else {
        level.clone()
    };
    // `top <command>` may or may not leave the level where it was; `edit`
    // sets it explicitly, so only that case stays certain.
    if rooted && verb != "edit" && level.as_ref().is_none_or(|current| !current.is_empty()) {
        *level = None;
    }
    match verb.as_str() {
        "exit" => *level = None,
        // One level can span several tokens (`unit 0`, `user bob`), so how far
        // `up` goes cannot be known without the schema.
        "up" => {
            if !matches!(arguments, [] | [_])
                || arguments
                    .iter()
                    .any(|count| count.parse::<usize>().is_err())
            {
                return Err("`up` takes at most one number");
            }
            *level = None;
        }
        "edit" => {
            if arguments.is_empty() {
                return Err("`edit` has no path");
            }
            let mut path = base.ok_or("it follows `exit` or `top <command>`")?;
            path.extend_from_slice(arguments);
            *level = Some(path);
        }
        verb if PATH_VERBS.contains(&verb) => {
            let mut path = base.ok_or("it follows `exit` or `top <command>`")?;
            // A bare `delete` removes the whole current level.
            if arguments.is_empty() && (verb != "delete" || path.is_empty()) {
                return Err("the statement has no path");
            }
            path.extend_from_slice(arguments);
            out.push(Statement {
                line_number,
                verb: verb.to_owned(),
                path,
            });
        }
        _ => {
            return Err(
                "its keyword cannot be resolved to a fixed path (abbreviated, or one of \
                 copy, rename, wildcard, replace, load, or not a set-format statement)",
            );
        }
    }
    Ok(())
}

/// A token of a statement: a word (quotes removed) or an unquoted list bracket.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Piece {
    Word(String),
    Open,
    Close,
}

/// Most statements one bracketed-list line may expand into.
const MAX_EXPANDED_STATEMENTS: usize = 256;

/// Expand every unquoted `[ a b ]` into one token list per element, keeping
/// the tokens around it. Nested, unbalanced or empty lists, a list in verb
/// position or after a non-path verb, and more than
/// [`MAX_EXPANDED_STATEMENTS`] results are refused.
fn expand_lists(pieces: &[Piece]) -> Result<Vec<Vec<String>>, &'static str> {
    let mut variants: Vec<Vec<String>> = vec![Vec::new()];
    let mut list: Option<Vec<String>> = None;
    let mut saw_list = false;
    for piece in pieces {
        match (piece, list.as_mut()) {
            (Piece::Word(word), None) => variants.iter_mut().for_each(|v| v.push(word.clone())),
            (Piece::Word(word), Some(items)) => items.push(word.clone()),
            (Piece::Open, None) => {
                list = Some(Vec::new());
                saw_list = true;
            }
            (Piece::Open, Some(_)) => return Err("it nests `[` lists"),
            (Piece::Close, None) => return Err("it has a `]` without a `[`"),
            (Piece::Close, Some(items)) => {
                if items.is_empty() {
                    return Err("it has an empty `[ ]` list");
                }
                if variants.len().saturating_mul(items.len()) > MAX_EXPANDED_STATEMENTS {
                    return Err("a `[ ]` list expands to too many statements");
                }
                variants = variants
                    .iter()
                    .flat_map(|variant| {
                        items.iter().map(|item| {
                            let mut next = variant.clone();
                            next.push(item.clone());
                            next
                        })
                    })
                    .collect();
                list = None;
            }
        }
    }
    if list.is_some() {
        return Err("it has a `[` without a `]`");
    }
    if !saw_list {
        return Ok(variants);
    }
    // `[` is only understood in the arguments of `set`-like verbs.
    let verb = match pieces {
        [Piece::Word(top), Piece::Word(verb), ..] if top == "top" => verb,
        [Piece::Word(verb), ..] => verb,
        _ => return Err("a `[ ]` list is not allowed here"),
    };
    if !PATH_VERBS.contains(&verb.as_str()) {
        return Err("a `[ ]` list is only understood after set-like verbs");
    }
    Ok(variants)
}

/// Split one line into statements at unquoted `;` and `\r`, and each
/// statement into pieces at unquoted whitespace, with quotes removed. An
/// unquoted `[` at the start of a token, and `]` at its end, are list brackets.
fn split_statements(line: &str) -> Result<Vec<Vec<Piece>>, &'static str> {
    let mut statements = Vec::new();
    let mut pieces: Vec<Piece> = Vec::new();
    let mut token = String::new();
    let mut in_token = false;
    let mut quoted = false;
    // An unquoted `[` inside the current word (`b[0]`), whose `]` is literal.
    let mut bracket_in_word = false;
    let mut chars = line.chars().peekable();
    while let Some(ch) = chars.next() {
        bracket_in_word &= in_token;
        let ends_token = |next: Option<&char>| {
            next.is_none_or(|next| next.is_whitespace() || matches!(next, ';' | '\r' | ']'))
        };
        match ch {
            '\\' if quoted => {
                token.push(chars.next().ok_or("it ends inside a quoted string")?);
            }
            '"' => {
                quoted = !quoted;
                in_token = true;
            }
            _ if quoted => token.push(ch),
            '[' if !in_token => pieces.push(Piece::Open),
            ']' if !bracket_in_word && ends_token(chars.peek()) => {
                if in_token {
                    pieces.push(Piece::Word(std::mem::take(&mut token)));
                    in_token = false;
                }
                pieces.push(Piece::Close);
            }
            ';' | '\r' => {
                if in_token {
                    pieces.push(Piece::Word(std::mem::take(&mut token)));
                    in_token = false;
                }
                if !pieces.is_empty() {
                    statements.push(std::mem::take(&mut pieces));
                }
            }
            _ if ch.is_whitespace() => {
                if in_token {
                    pieces.push(Piece::Word(std::mem::take(&mut token)));
                    in_token = false;
                }
            }
            _ => {
                bracket_in_word |= ch == '[';
                token.push(ch);
                in_token = true;
            }
        }
    }
    if quoted {
        return Err("it ends inside a quoted string");
    }
    if in_token {
        pieces.push(Piece::Word(token));
    }
    if !pieces.is_empty() {
        statements.push(pieces);
    }
    Ok(statements)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn texts(payload: &str) -> Vec<String> {
        resolve(payload)
            .unwrap()
            .iter()
            .map(Statement::text)
            .collect()
    }

    fn reason(payload: &str) -> &'static str {
        resolve(payload).unwrap_err().reason
    }

    #[test]
    fn plain_absolute_lines_are_unchanged() {
        assert_eq!(
            texts("set system host-name r1\ndelete protocols bgp\n# note\n\n"),
            ["set system host-name r1", "delete protocols bgp"]
        );
    }

    #[test]
    fn edit_makes_later_lines_absolute() {
        assert_eq!(
            texts("edit system services\nset telnet\ndelete ssh"),
            ["set system services telnet", "delete system services ssh"]
        );
    }

    #[test]
    fn top_runs_one_command_from_the_root() {
        assert_eq!(
            texts("edit system\ntop delete protocols bgp"),
            ["delete protocols bgp"]
        );
        // The level after `top <command>` is not certain, so a relative line
        // that follows is refused, while `top` alone re-anchors it.
        assert!(resolve("edit system\ntop set a b\nset c d").is_err());
        assert_eq!(
            texts("edit system\ntop set a b\ntop\nset c d"),
            ["set a b", "set c d"]
        );
        assert_eq!(
            texts("edit system\ntop edit protocols\nset bgp"),
            ["set protocols bgp"]
        );
    }

    #[test]
    fn up_makes_the_level_unknown_until_top() {
        // A level can span several tokens (`unit 0`), so `up` cannot be resolved.
        for payload in [
            "edit interfaces ge-0/0/0 unit 0\nup\nset description x",
            "edit system services ssh\nup 2\nset login",
            "up\nset system host-name r1",
        ] {
            assert!(resolve(payload).is_err(), "{payload:?}");
        }
        assert_eq!(
            texts("edit system\nup\ntop\nset system host-name r1"),
            ["set system host-name r1"]
        );
        assert_eq!(
            texts("edit system\nup\ntop edit protocols\nset bgp"),
            ["set protocols bgp"]
        );
        assert!(resolve("up x").is_err());
    }

    #[test]
    fn consecutive_edits_append_their_paths() {
        assert_eq!(
            texts("edit interfaces ge-0/0/0\nedit unit 0\nset description x"),
            ["set interfaces ge-0/0/0 unit 0 description x"]
        );
    }

    /// A bare CR may be a line break on the device: a comment must not hide
    /// what follows it.
    #[test]
    fn a_bare_cr_after_a_comment_does_not_hide_the_statement() {
        assert_eq!(
            texts("# note\rset system services telnet"),
            ["set system services telnet"]
        );
    }

    #[test]
    fn bracketed_lists_expand_to_one_statement_per_element() {
        assert_eq!(texts("set a b [ c d ] e"), ["set a b c e", "set a b d e"]);
        assert_eq!(texts("set a [c d]"), ["set a c", "set a d"]);
        assert_eq!(texts("set a [ c ]"), ["set a c"]);
        assert_eq!(texts("set a [ b c ] [ x y ]").len(), 4);
        assert_eq!(texts(r#"set a "[" b "]""#), ["set a [ b ]"]);
        assert_eq!(texts("set a [ \"x y\" z ]"), [r#"set a "x y""#, "set a z"]);
        assert_eq!(texts("set a b[0] c"), ["set a b[0] c"]);
        // Brackets inside a quoted element do not hide the closing one.
        assert_eq!(
            texts(r#"set a members [ "^65000:[0-9]+$"]"#),
            ["set a members ^65000:[0-9]+$"]
        );
    }

    #[test]
    fn a_bare_delete_removes_the_current_level() {
        assert_eq!(
            texts("edit protocols bgp\ndelete"),
            ["delete protocols bgp"]
        );
        // At the root it would remove everything; after `up` it is unknown.
        assert!(resolve("delete").is_err());
        assert!(resolve("edit a b\nup\ndelete").is_err());
        assert!(resolve("edit a b\nset").is_err());
    }

    #[test]
    fn malformed_or_oversized_lists_are_refused() {
        for payload in [
            "set a [ b",
            "set a b ]",
            "set a [ [ b ] ]",
            "set a [ ]",
            "[ set ] a b",
            "edit [ a b ]",
            "top [ set ] a",
        ] {
            assert!(resolve(payload).is_err(), "{payload}");
        }
        let many = (0..17).map(|n| n.to_string()).collect::<Vec<_>>().join(" ");
        let payload = format!("set a [ {many} ] [ {many} ]");
        assert_eq!(
            reason(&payload),
            "a `[ ]` list expands to too many statements"
        );
        assert_eq!(texts(&format!("set a [ {many} ]")).len(), 17);
    }

    #[test]
    fn exit_makes_relative_lines_unresolvable_until_top() {
        assert!(resolve("edit system\nexit\nset host-name r1").is_err());
        assert_eq!(
            texts("edit system\nexit\ntop\nset system host-name r1"),
            ["set system host-name r1"]
        );
    }

    #[test]
    fn quotes_semicolons_tabs_extra_spaces_and_crlf_are_resolved() {
        assert_eq!(
            texts("set  \"system\"\t\"services\"   telnet;\r\nset a b; delete c d\r"),
            ["set system services telnet", "set a b", "delete c d"]
        );
        assert_eq!(
            texts("set a b\rset system services telnet"),
            ["set a b", "set system services telnet"]
        );
        assert_eq!(
            texts("set interfaces ge-0/0/0 description \"two words; still one\""),
            ["set interfaces ge-0/0/0 description \"two words; still one\""]
        );
    }

    #[test]
    fn line_numbers_follow_the_payload() {
        let statements = resolve("set a b\n\n# c\nset d e").unwrap();
        assert_eq!(statements[1].line_number, 4);
    }

    #[test]
    fn what_cannot_be_resolved_is_refused() {
        for payload in [
            "del system services telnet",
            "se system host-name x",
            "copy system services ssh to telnet",
            "rename system services ssh to telnet",
            "wildcard delete system services telnet*",
            "replace pattern a with b",
            "load override /var/tmp/x",
            "show configuration",
            "set system services \"telnet",
            "set system host-name x\0y",
            "edit",
            "set",
        ] {
            assert!(resolve(payload).is_err(), "{payload:?} must be refused");
        }
        assert!(reason("copy a to b").contains("cannot be resolved"));
    }
}
