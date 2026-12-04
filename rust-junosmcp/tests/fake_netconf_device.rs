#![allow(clippy::unwrap_used)]
#![allow(missing_docs)]
//! End-to-end through the real binary against a loopback fake NETCONF device
//! (`common::fake_netconf`): a read succeeds, a refused lock and a failed
//! commit surface as coded errors and never as success.
mod common;

use common::fake_netconf::{FakeNetconf, OK, Script, client_key_pem, rpc_error};
use common::{StdioChild, call_tool, spawn_stdio_server_with_protocol, write_restricted};
use serde_json::{Value, json};

const VERSION_REPLY: &str = "<software-information><host-name>fake</host-name><product-model>fake-srx</product-model></software-information>";

/// What opening a session asks for (facts gathering), then `rest`.
fn script(rest: Script) -> Script {
    let mut table: Script = vec![
        ("get-software-information", VERSION_REPLY.to_string()),
        (
            "get-chassis-inventory",
            "<chassis-inventory><chassis><serial-number>FAKE1</serial-number></chassis></chassis-inventory>".to_string(),
        ),
        (
            "get-route-engine-information",
            "<route-engine-information><route-engine><slot>0</slot></route-engine></route-engine-information>".to_string(),
        ),
        ("close-session", OK.to_string()),
    ];
    table.splice(0..0, rest);
    table
}

/// Spawn the binary (2025-06-18, so errors carry `structuredContent`) with
/// the fake as its only device, trusted via `--known-hosts-file`.
fn start(script: Script) -> (FakeNetconf, StdioChild, tempfile::TempDir) {
    let fake = FakeNetconf::start(script);
    let dir = tempfile::tempdir().unwrap();
    let key = dir.path().join("id_ed25519");
    write_restricted(&key, &client_key_pem());
    let known_hosts = dir.path().join("known_hosts");
    write_restricted(&known_hosts, fake.known_hosts_line());
    let inventory = common::write_inventory_temp(&[(
        "fake",
        "127.0.0.1",
        fake.port,
        "netconf",
        key.to_str().unwrap(),
    )]);
    // Commands are fail-closed by default; these are the CLI forms of the
    // RPCs the tests call (facts, and execute_junos_rpc's get-arp-table-information).
    let mut devices: Value =
        serde_json::from_slice(&std::fs::read(inventory.path()).unwrap()).unwrap();
    devices["_blocklist_defaults"] = json!({ "mode": "allowlist", "allow": ["show version", "show arp"], "allowed_pipes": ["display xml", "display json", "display set"] });
    std::fs::write(inventory.path(), devices.to_string()).unwrap();
    let server = spawn_stdio_server_with_protocol(
        &[
            "-f",
            inventory.path().to_str().unwrap(),
            "--known-hosts-file",
            known_hosts.to_str().unwrap(),
            "--allow-direct-commit",
        ],
        "2025-06-18",
    );
    (fake, server, dir)
}

fn load_and_commit(server: &mut StdioChild) -> Value {
    call_tool(
        server,
        "load_and_commit_config",
        json!({ "device": "fake", "config_text": "set system host-name x", "config_format": "set" }),
    )
}

fn assert_error(resp: &Value) {
    assert_eq!(resp.get("isError"), Some(&json!(true)), "{resp}");
    let body = resp.get("structuredContent").expect("coded error body");
    assert!(body["code"].is_string(), "{resp}");
}

#[test]
fn read_tool_succeeds_against_the_fake() {
    let (fake, mut server, _dir) = start(script(vec![]));
    let resp = call_tool(
        &mut server,
        "gather_device_facts",
        json!({ "router_name": "fake" }),
    );
    assert_ne!(resp.get("isError"), Some(&json!(true)), "{resp}");
    assert!(resp.to_string().contains("fake-srx"), "{resp}");
    assert!(
        fake.saw("get-software-information"),
        "{:?}",
        fake.requests()
    );
}

#[test]
fn refused_lock_is_an_error_and_nothing_is_committed() {
    let (fake, mut server, _dir) = start(script(vec![
        // An undeclared device is probed for its managing plane before locking.
        ("outbound-ssh", "<output></output>".to_string()),
        ("<nc:lock>", rpc_error("configuration database locked")),
        ("<nc:unlock", OK.to_string()),
        ("discard", OK.to_string()),
    ]));
    let resp = load_and_commit(&mut server);
    assert_error(&resp);
    let body = &resp["structuredContent"];
    // Conservative: an rpc-error mid-workflow is not classed as retryable.
    assert_eq!(body["code"], "outcome_unknown", "{resp}");
    assert_eq!(body["retryable"], false, "{resp}");
    assert!(
        body["message"]
            .as_str()
            .is_some_and(|message| message.contains("configuration database locked")),
        "{resp}"
    );
    assert!(
        fake.saw("<nc:lock>"),
        "never reached the lock: {:?}",
        fake.requests()
    );
    assert!(
        !fake.saw("<nc:commit"),
        "commit sent after refused lock: {:?}",
        fake.requests()
    );
}

#[test]
fn commit_rpc_error_is_an_error() {
    let (fake, mut server, _dir) = start(script(vec![
        ("<nc:commit>", rpc_error("commit failed: fake")),
        ("", OK.to_string()),
    ]));
    let resp = load_and_commit(&mut server);
    // This path reports failure in the tool result body, not as `isError`.
    assert_eq!(resp["success"], json!(false), "{resp}");
    assert!(resp.to_string().contains("commit failed: fake"), "{resp}");
    // The failed commit is cleaned up: candidate rolled back, then unlocked.
    let requests = fake.requests();
    let position = |needle: &str| {
        requests
            .iter()
            .position(|request| request.contains(needle))
            .unwrap_or_else(|| panic!("never sent {needle}: {requests:?}"))
    };
    let commit = position("<nc:commit>");
    let rollback = position(r#"<nc:load-configuration rollback="0"/>"#);
    let unlock = position("<nc:unlock>");
    assert!(commit < rollback && rollback < unlock, "{requests:?}");
}

/// Facts reply that the API catalog can place: an SRX on 24.4.
const SRX_VERSION_REPLY: &str = "<software-information><host-name>fake</host-name><product-model>SRX345</product-model><junos-version>24.4R1.9</junos-version></software-information>";

#[test]
fn rpc_get_software_information_returns_reply() {
    let (fake, mut server, _dir) = start(script(vec![(
        "get-software-information",
        SRX_VERSION_REPLY.to_string(),
    )]));
    let resp = call_tool(
        &mut server,
        "execute_junos_rpc",
        json!({ "device": "fake", "rpc": "get-software-information" }),
    );
    assert_ne!(resp.get("isError"), Some(&json!(true)), "{resp}");
    assert_eq!(resp["rpc"], "get-software-information", "{resp}");
    assert_eq!(resp["train_used"], "24.4", "{resp}");
    assert!(
        resp["output"]
            .as_str()
            .is_some_and(|xml| xml.contains("<junos-version>24.4R1.9</junos-version>")),
        "{resp}"
    );
    assert!(
        fake.saw("<get-software-information"),
        "{:?}",
        fake.requests()
    );
}

/// execute_junos_rpc skips call_tool's last-mile redaction (its success is
/// in STATIC_CONTENT_TOOLS), so its handler must redact the device reply itself.
#[test]
fn execute_junos_rpc_redacts_secrets_in_the_device_reply() {
    const SECRET: &str = "$9$FAKErpcReplySecretValue0123";
    let reply = format!(
        "<arp-table-information><arp-table-entry><ip-address>192.0.2.7</ip-address>\
         </arp-table-entry><authentication-key>{SECRET}</authentication-key></arp-table-information>"
    );
    // The catalog needs a family and train to resolve the RPC.
    let facts = "<software-information><host-name>fake</host-name><product-model>srx1600</product-model>\
                 <junos-version>24.4R1.9</junos-version></software-information>";
    let (fake, mut server, _dir) = start(script(vec![
        ("get-software-information", facts.to_string()),
        ("get-arp-table-information", reply),
    ]));
    let resp = call_tool(
        &mut server,
        "execute_junos_rpc",
        json!({ "device": "fake", "rpc": "get-arp-table-information" }),
    );
    assert_ne!(resp.get("isError"), Some(&json!(true)), "{resp}");
    assert!(
        fake.saw("get-arp-table-information"),
        "{:?}",
        fake.requests()
    );
    let text = resp.to_string();
    assert!(
        !text.contains("FAKErpcReplySecretValue0123"),
        "secret leaked: {resp}"
    );
    assert!(
        text.contains("192.0.2.7"),
        "non-secret reply data lost: {resp}"
    );
    // The catalog RPC name is not device data and must not be mangled.
    assert!(text.contains("get-arp-table-information"), "{resp}");
}

/// Bug 16: a trailing `| display xml` must reach the device as
/// `<command format="xml">` (the pipe stripped), not as text, and the pipe is
/// still policy-checked (`start` allows `display xml`/`display json` only).
#[test]
fn execute_command_display_xml_requests_xml_format() {
    let (fake, mut server, _dir) = start(script(vec![(
        "format=\"xml\">show arp",
        "<arp-table-information><arp-table-entry><ip-address>192.0.2.7</ip-address>\
         </arp-table-entry></arp-table-information>"
            .to_string(),
    )]));
    let resp = call_tool(
        &mut server,
        "execute_junos_command",
        json!({ "device": "fake", "command": "show arp | display xml" }),
    );
    assert_ne!(resp.get("isError"), Some(&json!(true)), "{resp}");
    assert!(resp.to_string().contains("<ip-address>192.0.2.7"), "{resp}");
    assert!(
        fake.requests()
            .iter()
            .all(|request| !request.contains("display")),
        "{:?}",
        fake.requests()
    );

    let denied = call_tool(
        &mut server,
        "execute_junos_command",
        json!({ "device": "fake", "command": "show arp | display json | save /tmp/x" }),
    );
    assert_eq!(denied.get("isError"), Some(&json!(true)), "{denied}");
}

/// Bug 16 (json) and bug 17: rustnetconf 0.19.4 parses a bare JSON reply and
/// a Junos OS Evolved bare-text failure.
#[test]
fn execute_command_display_json_and_evo_bare_text_error() {
    let (_fake, mut server, _dir) = start(script(vec![(
        "format=\"json\">show arp",
        "\n{\n \"arp\" : [ { \"data\" : \"a<b&c\" } ]\n}\n".to_string(),
    )]));
    let resp = call_tool(
        &mut server,
        "execute_junos_command",
        json!({ "device": "fake", "command": "show arp | display json" }),
    );
    assert_ne!(resp.get("isError"), Some(&json!(true)), "{resp}");
    assert!(resp.to_string().contains("a<b&c"), "{resp}");

    let (_fake, mut server, _dir) = start(script(vec![(
        "show arp",
        "\nprotocol: operation-failed\nerror: the l2cpd-service subsystem is not running\n"
            .to_string(),
    )]));
    let resp = call_tool(
        &mut server,
        "execute_junos_command",
        json!({ "device": "fake", "command": "show arp" }),
    );
    assert_eq!(resp.get("isError"), Some(&json!(true)), "{resp}");
    let text = resp.to_string();
    assert!(
        text.contains("l2cpd-service subsystem is not running"),
        "{resp}"
    );
    assert!(!text.contains("significant text"), "{resp}");
}

/// #724: a `| display set` text reply arrives in a
/// `<configuration-information><configuration-output>` envelope; the tool
/// returns the bare set lines.
#[test]
fn execute_command_display_set_unwraps_configuration_envelope() {
    let (_fake, mut server, _dir) = start(script(vec![(
        "show arp",
        "<configuration-information><configuration-output>\nset system host-name fake\nset system services ssh\n</configuration-output></configuration-information>"
            .to_string(),
    )]));
    let resp = call_tool(
        &mut server,
        "execute_junos_command",
        json!({ "device": "fake", "command": "show arp | display set" }),
    );
    assert_ne!(resp.get("isError"), Some(&json!(true)), "{resp}");
    let text = resp.to_string();
    assert!(text.contains("set system host-name fake"), "{resp}");
    assert!(!text.contains("configuration-output"), "{resp}");
}

/// #672: `get_junos_commit_history` returns typed entries, bounded by `limit`.
#[test]
fn commit_history_returns_typed_entries() {
    let (_fake, mut server, _dir) = start(script(vec![(
        "show system commit",
        "<output>\n0   2026-12-01 10:00:00 UTC by alice via cli\n    tighten ssh &amp; audit\n1   2026-11-30 09:00:00 UTC by netconf via netconf\n</output>"
            .to_string(),
    )]));
    let resp = call_tool(
        &mut server,
        "get_junos_commit_history",
        json!({ "device": "fake", "limit": 1 }),
    );
    assert_ne!(resp.get("isError"), Some(&json!(true)), "{resp}");
    let text = resp.to_string();
    assert!(
        text.contains("alice") && text.contains("tighten ssh & audit"),
        "{resp}"
    );
    assert!(!text.contains("netconf via"), "{resp}");
    assert!(!text.contains("2026-11-30"), "{resp}");

    let too_many = call_tool(
        &mut server,
        "get_junos_commit_history",
        json!({ "device": "fake", "limit": 51 }),
    );
    assert_eq!(too_many.get("isError"), Some(&json!(true)), "{too_many}");
}
