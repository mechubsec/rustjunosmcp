#![allow(clippy::unwrap_used)]
#![allow(missing_docs)]
//! e2e: request-body limit returns 413; happy-path still works with limits on.

mod common;
use common::{
    close_session, http_post, http_post_raw, init_body, initialize, spawn_with_args,
    spawn_with_auth_args, write_inv, write_tokens,
};
use rust_junosmcp_auth::{KnownNames, ScopeSet, TokenStoreFile};

#[test]
fn oversized_body_returns_413() {
    // Start the server with a tiny body cap so the test payload exceeds it.
    let server = spawn_with_args(&["--max-request-body-bytes", "512"]);
    let big = "x".repeat(4096);
    let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"ping","params":"{big}"}}"#);
    let status = http_post_raw(server.port, &server.token, None, &body);
    assert_eq!(
        status, 413,
        "oversized body must be rejected before buffering"
    );
}

#[test]
fn global_session_cap_returns_stable_503_and_releases_on_close() {
    let server = spawn_with_args(&["--max-sessions", "1"]);
    let first = initialize(server.port, &server.token);

    let shed = http_post(server.port, Some(&server.token), None, init_body());
    assert_eq!(shed.code, 503);
    assert_eq!(shed.retry_after.as_deref(), Some("1"));
    assert!(shed.session_id.is_none());
    assert_eq!(
        shed.body,
        serde_json::json!({"error": "overloaded", "limit": "session_cap"})
    );

    assert!(matches!(
        close_session(server.port, &server.token, &first),
        200 | 202 | 204
    ));
    let replacement = initialize(server.port, &server.token);
    assert!(matches!(
        close_session(server.port, &server.token, &replacement),
        200 | 202 | 204
    ));
}

#[test]
fn token_session_cap_isolated_by_token_and_released_on_close() {
    let inv = write_inv(
        r#"{"r1":{"ip":"203.0.113.1","port":1,"username":"u","auth":{"type":"password","password":"x"}}}"#,
    );
    let tokens = write_tokens(r#"{"version":1,"tokens":[]}"#);
    let alice = TokenStoreFile::add(
        tokens.path(),
        "alice",
        ScopeSet::Wildcard,
        ScopeSet::Wildcard,
        &KnownNames {
            devices: None,
            tools: rust_junosmcp_auth::KNOWN_TOOLS,
        },
    )
    .unwrap();
    let bob = TokenStoreFile::add(
        tokens.path(),
        "bob",
        ScopeSet::Wildcard,
        ScopeSet::Wildcard,
        &KnownNames {
            devices: None,
            tools: rust_junosmcp_auth::KNOWN_TOOLS,
        },
    )
    .unwrap();
    let server = spawn_with_auth_args(
        inv.path(),
        tokens.path(),
        &["--max-sessions-per-token", "1"],
    );

    let alice_session = initialize(server.port, alice.expose_secret());
    let shed = http_post(server.port, Some(alice.expose_secret()), None, init_body());
    assert_eq!(shed.code, 503);
    assert_eq!(shed.body["limit"], "token_session_cap");

    let bob_session = initialize(server.port, bob.expose_secret());
    assert!(matches!(
        close_session(server.port, alice.expose_secret(), &alice_session),
        200 | 202 | 204
    ));
    let alice_again = initialize(server.port, alice.expose_secret());

    assert!(matches!(
        close_session(server.port, alice.expose_secret(), &alice_again),
        200 | 202 | 204
    ));
    assert!(matches!(
        close_session(server.port, bob.expose_secret(), &bob_session),
        200 | 202 | 204
    ));
}

#[test]
fn per_token_rate_limit_returns_stable_429() {
    let inv = write_inv(
        r#"{"r1":{"ip":"203.0.113.1","port":1,"username":"u","auth":{"type":"password","password":"x"}}}"#,
    );
    let tokens = write_tokens(r#"{"version":1,"tokens":[]}"#);
    let alice = TokenStoreFile::add(
        tokens.path(),
        "alice",
        ScopeSet::Wildcard,
        ScopeSet::Wildcard,
        &KnownNames {
            devices: None,
            tools: rust_junosmcp_auth::KNOWN_TOOLS,
        },
    )
    .unwrap();
    let server = spawn_with_auth_args(
        inv.path(),
        tokens.path(),
        &[
            "--max-requests-per-second-per-token",
            "1",
            "--max-request-burst-per-token",
            "1",
        ],
    );

    let admitted = http_post(server.port, Some(alice.expose_secret()), None, init_body());
    assert_eq!(admitted.code, 200);
    assert!(admitted.session_id.is_some());

    let limited = http_post(server.port, Some(alice.expose_secret()), None, init_body());
    assert_eq!(limited.code, 429);
    assert_eq!(limited.retry_after.as_deref(), Some("1"));
    assert!(limited.session_id.is_none());
    assert_eq!(
        limited.body,
        serde_json::json!({"error": "rate_limited", "limit": "token_rate"})
    );
}

/// Sends two calls at once to a device that never answers, with a limit of one
/// per router, and returns the second answer. `None`: it was not refused.
fn second_call_to_a_busy_device(
    tool: &str,
    arguments: serde_json::Value,
) -> Option<common::PostResult> {
    let silent_device = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let device_port = silent_device.local_addr().unwrap().port();
    // Commands are refused by default, which would end the first call at once.
    let inv = write_inv(
        &serde_json::json!({
            "_blocklist_defaults": {"mode": "allowlist", "allow": ["show version"]},
            "r1": {"ip": "127.0.0.1", "port": device_port, "username": "u",
                   "auth": {"type": "password", "password": "x"}}
        })
        .to_string(),
    );
    let tokens = write_tokens(r#"{"version":1,"tokens":[]}"#);
    let alice = TokenStoreFile::add(
        tokens.path(),
        "alice",
        ScopeSet::Wildcard,
        ScopeSet::Wildcard,
        &KnownNames {
            devices: None,
            tools: rust_junosmcp_auth::KNOWN_TOOLS,
        },
    )
    .unwrap();
    let server = spawn_with_auth_args(
        inv.path(),
        tokens.path(),
        &["--max-inflight-requests-per-router", "1"],
    );
    let session = initialize(server.port, alice.expose_secret());
    let call = serde_json::json!({
        "jsonrpc": "2.0", "id": 2, "method": "tools/call",
        "params": {"name": tool, "arguments": arguments}
    });
    let post = || {
        http_post(
            server.port,
            Some(alice.expose_secret()),
            Some(&session),
            call.clone(),
        )
    };

    let (answer_sender, answers) = std::sync::mpsc::channel();
    std::thread::scope(|scope| {
        let first = scope.spawn(post);
        silent_device.set_nonblocking(true).unwrap();
        let held_connection = loop {
            if let Ok((connection, _)) = silent_device.accept() {
                break connection;
            }
            if first.is_finished() {
                panic!(
                    "no connection to the device: {}",
                    first.join().unwrap().body
                );
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        };
        scope.spawn(move || {
            let _ = answer_sender.send(post());
        });
        let second = answers
            .recv_timeout(std::time::Duration::from_secs(10))
            .ok();
        // Hang up, so that every call still waiting for the device ends.
        drop((held_connection, silent_device));
        second
    })
}

/// Each argument that names a target counts toward the per-router limit (#801).
#[test]
fn per_router_limit_counts_calls_that_name_a_device() {
    for (argument, tool, arguments) in [
        (
            "device",
            "execute_junos_command",
            serde_json::json!({"device": "r1", "command": "show version"}),
        ),
        (
            "router",
            "execute_junos_command",
            serde_json::json!({"router": "r1", "command": "show version"}),
        ),
        (
            "devices",
            "execute_junos_command_batch",
            serde_json::json!({"devices": ["r1"], "commands": ["show version"]}),
        ),
    ] {
        let second = second_call_to_a_busy_device(tool, arguments)
            .unwrap_or_else(|| panic!("`{argument}` did not count toward the limit"));
        assert_eq!(second.code, 503, "`{argument}`: {}", second.body);
        assert_eq!(
            second.body,
            serde_json::json!({"error": "overloaded", "limit": "target_concurrency"})
        );
    }
}
