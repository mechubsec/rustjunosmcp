# Threat model

## What this project does and where untrusted input enters
- rust-junosmcp is an MCP server (Rust, streamable HTTP, optional TLS) that lets an LLM client operate Juniper Junos and SRX devices over NETCONF/SSH and SCP. It can read config and state, load and commit config, roll back, transfer files, collect support bundles and upgrade software, so it holds SSH credentials for a firewall fleet.
- Untrusted input enters at:
  - **The MCP HTTP transport**: request bodies, headers, bearer tokens, session handling, and request size/time limits. The client and anything steering the model (documents, device output) are treated as untrusted even with a valid token.
  - **Tool arguments**: device names, CLI commands, config text (set/text/xml), templates and `vars_content`, rollback numbers, file paths and URLs for transfer/fetch, change-set identifiers. These become device commands, NETCONF RPCs, scp arguments and local file paths.
  - **Device responses**: command output, config, XML replies, file contents and support-bundle data are attacker-influenced (interface descriptions, banners, logs) and are parsed and relayed back to the model.
  - **Operator files**: `devices.json` (inventory, per-device command/config policy), `tokens.json` (hashed tokens and scopes), `known_hosts`, TLS cert/key, and the audit log and change-set state under the state directory. These are trusted operator inputs, but parsing must be safe and must fail closed on malformed content.

## Components that matter most / least
- Most important:
  - `rust-junosmcp-auth` and the token and scope checks in `rust-junosmcp/src/server.rs` (`check_tool_scope`, `check_router_scope`): per-token tool and device allowlists.
  - Two-person change control: create, approve and apply of change sets, the approver-must-differ-from-planner rule, plan digests and candidate fingerprints, and change-set recovery.
  - Command and config policy (`rust-junosmcp-core/src/policy.rs`, `plane_guard.rs`): allowlist/blocklist for `execute_junos_command`, `_batch`, `_pfe_command`, config loads and rollback, and the guard on plane-owned writes.
  - Host-key checking (`bootstrap.rs`, `device_manager.rs`): strict `known_hosts` for NETCONF and `StrictHostKeyChecking=yes` for scp.
  - Secret handling: token hashing and zeroization, redaction of device output (`text_redact.rs`, support-bundle redaction) and audit redaction, so credentials and tokens never reach logs, audit records or tool responses.
  - File transfer, SCP, support-bundle and package-lifecycle tools: path handling and injection.
  - The tamper-evident audit chain and its egress options.
- Less important: CLI parsing, packaging scripts under `packaging/` and `scripts/`, docs, and the SRX workflow helpers where they only format read-only output.
- Out of scope: third-party crates and the shared `mecmcp-*` libraries (separate repositories consumed by git tag; report issues there), the vendored Juniper YANG-derived data under `rust-junosmcp-core/catalog/data`, and the Junos device itself or its privilege model (the server can do what its SSH login class allows).

## How to exercise it
- `cargo test --locked --workspace --all-features` runs the offline suite. It uses loopback fake NETCONF/SSH servers and an offline fake IdP, so no real device or network is needed.
- `rust-junosmcp --help` lists flags. Run the server with an inventory file such as `devices-template.json` and a token file made by `rust-junosmcp token add`; see `docs/REFERENCE.md` for the tool list, policy format and safety modes.
- `tests/` in `rust-junosmcp/` and `rust-junosmcp-core/` hold HTTP, auth, scope, change-set and policy regression tests. The real-device integration test is `#[ignore]`d and cannot run here.
- `docs/THREAT-MODEL.md` lists known and accepted risks; do not re-report items it already marks as accepted.

## How you rate severity
- Critical: authentication bypass; a token reaching a tool or a device outside its scope; bypass of two-person approval or the change-set lifecycle (including self-approval); a blocklist or allowlist bypass that lets a forbidden command or config reach a device; command, config or NETCONF/XML injection; path traversal or injection in file transfer or SCP; bypass of host-key verification when strict checking is configured.
- High: secrets or bearer tokens leaking into logs, audit records, error messages or tool responses; audit-log tampering or silent audit loss; memory-safety issues or panics reachable from device output that corrupt state.
- Medium: denial of service (unbounded memory or CPU, hangs, resource exhaustion, panics from untrusted input).
- Low or out of scope: issues that need an already fully privileged token or host root; behaviour that only exists under documented insecure options (`--lab-mode` waives the second approver by design and records `approval_waiver: "lab-mode"`; `--allow-insecure-bind`, `--ssh-accept-new-host-keys`, `--allow-direct-commit`) unless it breaks a documented guarantee of the mode in use; a fail-open blocklist with no rules configured; device output being prompt-injection text.

## Anything to leave alone
- Findings only in third-party dependencies or the `mecmcp-*` crates with no exploitable path in this repo.
- Items listed as accepted residual risk in `docs/THREAT-MODEL.md`.
- Test-only code, fixtures and the fake servers under `tests/`.
