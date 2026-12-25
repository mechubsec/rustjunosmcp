//! Redaction for unstructured Junos CLI/config text.
//!
//! Thin wrapper over [`mecmcp_redact::junos::redact_text`], which runs the
//! generic scan, then the Junos log vocabulary, while preserving vetted
//! non-secret `session` counters, keywords and flow-session command echoes.

/// Redact unstructured Junos text (fails closed; linear time).
#[must_use]
pub fn redact_junos_text(input: &str) -> String {
    mecmcp_redact::junos::redact_text(input)
}

/// The structured format a caller asked the device for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Structure {
    /// `| display json`.
    Json,
    /// `| display xml`, or an RPC reply.
    Xml,
}

/// The structured format `command` asks the device for through a
/// `| display json` or `| display xml` stage, if any.
#[must_use]
pub fn requested_structure(command: &str) -> Option<Structure> {
    // Every `|` counts, even a quoted one: guessing at quotes could miss a real
    // stage and lose the fail-closed check. JSON wins, as its check is stricter.
    let requested = command.split('|').skip(1).filter_map(|stage| {
        let mut words = stage.split_whitespace();
        // Junos accepts any unambiguous prefix of a pipe keyword.
        if !"display".starts_with(words.next()?) {
            return None;
        }
        let format = words.next()?;
        if "json".starts_with(format) && words.next().is_none() {
            Some(Structure::Json)
        } else if "xml".starts_with(format) {
            Some(Structure::Xml)
        } else {
            None
        }
    });
    requested.max_by_key(|structure| *structure == Structure::Json)
}

/// Remove commas that directly precede a closing `}` or `]` (outside strings).
///
/// Junos emits `, }` in `| display inheritance | display json`, which no JSON
/// parser accepts. Nothing else is repaired.
#[must_use]
pub fn drop_trailing_commas(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let chars: Vec<char> = text.chars().collect();
    let (mut in_string, mut escaped) = (false, false);
    for (index, &ch) in chars.iter().enumerate() {
        if in_string {
            let was_escaped = escaped;
            escaped = ch == '\\' && !was_escaped;
            in_string = ch != '"' || was_escaped;
        } else if ch == '"' {
            in_string = true;
        } else if ch == ','
            && chars[index + 1..]
                .iter()
                .find(|next| !next.is_whitespace())
                .is_some_and(|next| matches!(next, '}' | ']'))
        {
            continue;
        }
        out.push(ch);
    }
    out
}

/// Redact raw device output of unknown shape: JSON and XML structurally, so
/// a value protected only by its parent key (an SNMP community) is caught,
/// anything else as text. Runs on the whole output, before any pipe filter or
/// size cap can cut away the context a redactor needs.
///
/// Output that looks like JSON or XML but does not parse falls back to the
/// line scan, because command output may be legitimate text that begins with
/// `{` or `[` (a `{master:0}` banner). The exception is when `required` says
/// the caller asked the device for that format: a reply that should have been
/// structured and cannot be parsed is withheld wherever the structure starts,
/// since the line scan cannot see values protected by their parent key. A plain
/// message with no JSON or XML in it still reaches the caller.
///
/// # Errors
///
/// [`crate::error::JmcpError::Validation`] when `required` output cannot be
/// parsed and so cannot be redacted reliably.
pub fn redact_device_output(
    raw: &str,
    required: Option<Structure>,
) -> Result<String, crate::error::JmcpError> {
    let unwrapped = crate::helpers::strip_json_output_wrapper(raw);
    let body = unwrapped.as_deref().unwrap_or(raw);
    let trimmed = body.trim_start();
    if trimmed.starts_with(['{', '[']) {
        let repaired = drop_trailing_commas(body);
        if let Ok(mut value) = serde_json::from_str::<serde_json::Value>(&repaired)
            && let Ok(pretty) = {
                mecmcp_redact::junos::redact_json_value(&mut value);
                serde_json::to_string_pretty(&value)
            }
        {
            return Ok(pretty);
        }
    }
    // XML around a JSON reply would hide the JSON's own keys from the redactor.
    if required != Some(Structure::Json)
        && trimmed.starts_with('<')
        && let Ok(redacted) = mecmcp_redact::junos::redact_xml(raw)
    {
        return Ok(redacted);
    }
    let holds_structure = match required {
        Some(Structure::Json) => body.contains(['{', '"', '<']),
        Some(Structure::Xml) => body.contains('<'),
        None => false,
    };
    if holds_structure {
        return Err(crate::error::JmcpError::Validation(
            "the device's structured output could not be parsed, so it cannot be redacted \
             reliably and was withheld; retry without `| display json` or `| display xml`"
                .into(),
        ));
    }
    Ok(redact_junos_text(raw))
}

#[cfg(test)]
mod tests {
    use super::*;

    const INHERIT_JSON: &str = r#"{"configuration":{"snmp":{"community":[{"name":"s3cretCommunity","authorization":"read-only",},],},},}"#;

    #[test]
    fn trailing_comma_json_is_redacted_structurally() {
        let out = redact_device_output(INHERIT_JSON, None).unwrap();
        assert!(!out.contains("s3cretCommunity"), "{out}");
        assert!(out.contains("community"), "{out}");
    }

    #[test]
    fn requested_json_that_does_not_parse_is_withheld() {
        let broken = r#"{"snmp":{"community":[{"name":"s3cretCommunity""#;
        assert!(redact_device_output(broken, Some(Structure::Json)).is_err());
        let wrapped = "<json-output>{\"a\": nope</json-output>";
        assert!(redact_device_output(wrapped, Some(Structure::Json)).is_err());
    }

    #[test]
    fn requested_xml_that_does_not_parse_is_withheld() {
        let broken = "<snmp><community><name>s3cretCommunity</name><unterminated";
        assert!(redact_device_output(broken, Some(Structure::Xml)).is_err());
    }

    #[test]
    fn requested_structure_behind_other_text_is_withheld() {
        for (body, structure) in [
            (
                "warning: x\n{\"community\":[{\"name\":\"s3cretCommunity\"}]}",
                Structure::Json,
            ),
            ("\"name\" : \"s3cretCommunity\"", Structure::Json),
            (
                "node0:\n<community><name>s3cretCommunity</name></community>",
                Structure::Xml,
            ),
        ] {
            assert!(
                redact_device_output(body, Some(structure)).is_err(),
                "{body}"
            );
        }
        // A plain message carries no structure, so the caller still sees it.
        let message = "error: configuration database locked";
        for structure in [Structure::Json, Structure::Xml] {
            assert_eq!(
                redact_device_output(message, Some(structure)).unwrap(),
                message
            );
        }
    }

    #[test]
    fn json_envelope_text_is_xml_decoded() {
        let reply =
            "<json-output>{&quot;description&quot;: \"R&amp;D &lt;uplink&gt;\"}</json-output>";
        let out = redact_device_output(reply, Some(Structure::Json)).unwrap();
        assert!(out.contains("R&D <uplink>"), "{out}");
    }

    #[test]
    fn text_starting_with_a_brace_is_still_line_scanned() {
        let banner = "{master:0}\nroot@lab> show version\nModel: vsrx";
        let out = redact_device_output(banner, None).unwrap();
        assert!(out.contains("Model: vsrx"), "{out}");
    }

    #[test]
    fn display_stages_are_detected() {
        assert_eq!(
            requested_structure("show configuration | display inheritance | display json"),
            Some(Structure::Json)
        );
        assert_eq!(
            requested_structure("show x | display xml | match a"),
            Some(Structure::Xml)
        );
        assert_eq!(requested_structure("show x | match \"display json\""), None);
        // A quoted pipe with other words is no stage, and quotes never hide one.
        assert_eq!(
            requested_structure(r#"show log messages | match "error|display json failed""#),
            None
        );
        assert_eq!(
            requested_structure(r#"show x | match "a\"|b" |display json"#),
            Some(Structure::Json)
        );
        assert_eq!(
            requested_structure(r#"show x | match '"' | display json"#),
            Some(Structure::Json)
        );
        assert_eq!(
            requested_structure(r#"show x | except "Z|display xml |Y" | display json"#),
            Some(Structure::Json)
        );
        // Junos accepts abbreviated pipe keywords.
        assert_eq!(
            requested_structure("show x | disp j"),
            Some(Structure::Json)
        );
        assert_eq!(requested_structure("show x | display set"), None);
    }

    /// Vetted non-secret `session` text from #579 (and the config keywords).
    const PRESERVED: &[&str] = &[
        "SESSION_OPEN       1234        0",
        "SESSION_CLOSE      1233        0",
        "Valid sessions: 12",
        "Active sessions: 3",
        "Total sessions: 5",
        "Total processed sessions:      42",
        "show security flow session destination-prefix 10.9.0.2",
        "Unicast-sessions: 12\nMulticast-sessions: 0\nSessions-in-use: 3\nMaximum-sessions: 524288\nValid sessions: 12\nFailed sessions: 0",
        "log {\n    session-init;\n    session-close;\n}",
        "then log session-init",
    ];

    /// Session-shaped and real secrets that must stay masked.
    const MASKED: &[(&str, &str)] = &[
        ("session-id abcdef0123456789", "abcdef0123456789"),
        ("Session-Key: abcdef0123456789", "abcdef0123456789"), // gitleaks:allow -- fake fixture
        ("Valid sessions: abcdef0123456789", "abcdef0123456789"),
        (
            "set security ike policy p pre-shared-key ascii-text \"hunter2hunter2\"",
            "hunter2hunter2",
        ),
        ("then log session-init; hunter2hunter2", "hunter2hunter2"),
    ];

    #[test]
    fn non_secret_session_text_survives_issue_579() {
        for case in PRESERVED {
            assert_eq!(redact_junos_text(case), *case, "over-masked: {case}");
        }
    }

    #[test]
    fn session_secrets_stay_masked() {
        for (case, secret) in MASKED {
            let out = redact_junos_text(case);
            assert!(!out.contains(secret), "secret survived: {out}");
        }
    }

    /// Documented leftovers (upstream rulings): the DHCP `Session Id` header
    /// and `Dynamic-address session scan status : Disable` stay masked.
    #[test]
    fn documented_leftovers_stay_masked() {
        assert!(!redact_junos_text("Session Id").contains("Session Id"));
        let scan = redact_junos_text("Dynamic-address session scan status            : Disable");
        assert!(!scan.contains("Disable"), "{scan}");
    }

    /// Secrets the old local shield pinned; each must stay masked.
    #[test]
    fn legacy_still_masked_pins() {
        let cases = [
            ("session-token: s3cr3tvalue", "s3cr3tvalue"),
            (
                "set system login session-key supersecretvalue",
                "supersecretvalue",
            ),
            ("session abcdef0123456789", "abcdef0123456789"),
            (
                "set snmp community s3cr3tcomm authorization read-only",
                "s3cr3tcomm",
            ),
            (
                "set system root-authentication encrypted-password \"$6$abc$defghijklmnop\"",
                "$6$abc",
            ),
            ("Authorization: Bearer abcdef0123456789", "abcdef0123456789"), // gitleaks:allow -- fake fixture
            (
                "ftp://svc:hunter2hunter2@archive.example.net/cfg",
                "hunter2hunter2",
            ), // gitleaks:allow -- fake fixture
            (
                "session init 0123456789abcdef0123456789abcdef01234567",
                "0123456789abcdef",
            ),
            (
                "session close id=0123456789abcdef0123456789abcdef01234567",
                "0123456789abcdef",
            ),
            ("limit-session notanumber9f8e7d6c5b4a", "notanumber"),
            ("session summary token 0123456789abcdef", "0123456789abcdef"), // gitleaks:allow -- fake fixture
        ];
        for (case, secret) in cases {
            let out = redact_junos_text(case);
            assert!(!out.contains(secret), "secret survived: {case} -> {out}");
        }
    }

    /// Crafted input must not turn the redactor quadratic (fixed upstream).
    /// The bound is generous: a quadratic pass over 600 KB takes minutes.
    #[test]
    fn crafted_input_is_linear() {
        let inputs = [
            "session-init ".repeat(50_000),
            format!("JMCPKEEP{} session-init", "X".repeat(300_000)),
        ];
        for input in inputs {
            assert!(input.len() >= 200_000);
            let start = std::time::Instant::now();
            let out = redact_junos_text(&input);
            assert!(!out.is_empty());
            assert!(
                start.elapsed() < std::time::Duration::from_secs(10),
                "redaction too slow: {:?}",
                start.elapsed()
            );
        }
    }
}
