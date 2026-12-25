//! Resolve `set`-format configuration lines to absolute statements.
//!
//! Config deny rules are globs over one line of text, but a `set`-format load
//! is a small program: `edit` moves a level, `top`/`up` move it back, quotes
//! hide keywords, `;` and a bare `\r` separate statements. Matching raw lines
//! lets `edit system services` + `set telnet` slip past a rule on
//! `set system services telnet*` (GHSA-8vg4). This module turns every line into
//! the absolute statement the device will execute, so rules see that instead.
//!
//! A line whose meaning depends on state this module cannot know (an
//! abbreviated verb, `exit`, `copy`, `rename`, `wildcard`, `replace pattern`,
//! `load`, any verb not listed) is an [`Unresolved`] error: the caller refuses
//! the payload, because a rule cannot be applied to it with certainty.
//!
//! Path keywords are not expanded (`set sys serv telnet` stays as typed); that
//! needs the device's schema and is not attempted here.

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
            for tokens in split_statements(segment).map_err(fail)? {
                apply(&tokens, &mut level, &mut statements, line_number).map_err(fail)?;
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
            if arguments.is_empty() {
                return Err("the statement has no path");
            }
            let mut path = base.ok_or("it follows `exit` or `top <command>`")?;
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

/// Split one line into statements at unquoted `;` and `\r`, and each
/// statement into tokens at unquoted whitespace, with quotes removed.
fn split_statements(line: &str) -> Result<Vec<Vec<String>>, &'static str> {
    let mut statements = Vec::new();
    let mut tokens: Vec<String> = Vec::new();
    let mut token = String::new();
    let mut in_token = false;
    let mut quoted = false;
    let mut chars = line.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '\\' if quoted => {
                token.push(chars.next().ok_or("it ends inside a quoted string")?);
            }
            '"' => {
                quoted = !quoted;
                in_token = true;
            }
            _ if quoted => token.push(ch),
            ';' | '\r' => {
                if in_token {
                    tokens.push(std::mem::take(&mut token));
                    in_token = false;
                }
                if !tokens.is_empty() {
                    statements.push(std::mem::take(&mut tokens));
                }
            }
            _ if ch.is_whitespace() => {
                if in_token {
                    tokens.push(std::mem::take(&mut token));
                    in_token = false;
                }
            }
            _ => {
                token.push(ch);
                in_token = true;
            }
        }
    }
    if quoted {
        return Err("it ends inside a quoted string");
    }
    if in_token {
        tokens.push(token);
    }
    if !tokens.is_empty() {
        statements.push(tokens);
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
