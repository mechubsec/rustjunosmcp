# Threat model: rust-junosmcp

One page, for a SOC engineer deciding whether to point an LLM at their Junos
fleet through this server. Shared controls (tokens, transport, audit chain,
change sets, secret files) come from the mecmcp foundation. They are described once in
the [mecmcp threat model](https://github.com/mechubsec/mecmcp/blob/main/docs/THREAT-MODEL.md).
This page covers what is Junos-specific. Verified against `main` at `7251814` (v3.0.3, mecmcp `0.39.0`) on 2026-12-07.

**Status key:** ✅ mitigated in code · 🟡 partial, or opt-in only · ❌ not mitigated.
Every 🟡 or ❌ row names its open issue, or is accepted in [Residual risk](#residual-risk-accepted).

## Assets

- **Device SSH credentials** (inventory) and the `known_hosts` trust store.
- **Running configuration of every inventoried device.** This server can commit, roll back and upgrade.
- **Device output:** configs, which include `$9$`/`$6$` secret material, plus routing, sessions and logs.
- **Staged files and support bundles** on the host (`--staging-dir`, `--support-bundle-staging-dir`): device images, fetched files and collected logs.
- **Audit trail and change-set state** (`/var/lib/jmcp`).

## Trust boundaries

```text
LLM / MCP client ──(1)── rust-junosmcp ──(2) NETCONF/SSH, scp── Junos device
                               │
                               └──(3)── stderr / file / journald / SSDF (opt-in)
```

1. **Client → server.** Model output is untrusted, even with a valid token. That includes
   commands, config text, device names and rollback numbers.
2. **Server ↔ device.** The device must be authenticated by host key. Everything it
   returns is untrusted. It is relayed to the model after redaction (J6), which is a
   best-effort filter, not a sanitizer: injected text passes through.
3. **Audit egress.** The only non-device egress. It is off unless configured.

## Threats and mitigations

| # | Threat | Control | Status |
|---|---|---|---|
| J1 | **Prompt-injected tool call.** The model is steered by the user, a document, or text in device output such as descriptions, banners or log lines. | Per-token tool and device allowlists (`check_tool_scope` / `check_router_scope` in [`server.rs`](../rust-junosmcp/src/server.rs)). A wildcard tool scope does **not** confer write tools: `WRITE_TOOLS` in [`rust-junosmcp-auth/src/lib.rs`](../rust-junosmcp-auth/src/lib.rs) (change-set, commit, rollback, upgrade, file transfer and fetch, support-bundle, inventory and signature-package tools, plus `execute`) must be named. Two-person change sets (`create/approve/apply/confirm_junos_change_set`): self-approval is refused ([`changeset.rs`](../rust-junosmcp-core/src/tools/changeset.rs)), with an optional OIDC-verified approver (`--require-verified-approver`). `--inventory-readonly`. `--allow-plane-owned-writes` is off by default ([`plane_guard.rs`](../rust-junosmcp-core/src/plane_guard.rs)). The discovery tools (`lookup_junos_api`, `list_junos_skills`, `read_junos_skill`) touch no device. **Nothing detects the injection.** | 🟡 |
| J2 | **Free-form command policy.** `execute_junos_command`, `_batch`, `_pfe_command` and `execute_junos_rpc` (read-only `get-*` RPCs from the catalog) run what policy permits. | **Fail-closed by default.** A command runs only if it is a whole-token prefix of an `allow` / `pfe_allow` entry, and `allowed_pipes` gates each `\|` stage. Abbreviations are refused and per-device lists never leak across devices ([`policy.rs`](../rust-junosmcp-core/src/policy.rs)). Deny globs are a carve-out on top. `execute_junos_rpc` is checked as its CLI equivalent against the same policy, so it is not a bypass ([`execute_rpc.rs`](../rust-junosmcp-core/src/tools/execute_rpc.rs)). **Config rules** also see each `[ ]` list element and the absolute statement a `set` line resolves to ([`config_lines.rs`](../rust-junosmcp-core/src/config_lines.rs)); still not covered: abbreviated path keywords, and several leaf statements on one line (`set snmp community x view v authorization read-write` slips past a rule on `set snmp community x authorization*`; write the rule with a wildcard before the leaf). **Still fail-open:** the legacy `mode: blocklist` (also inferred from a deny-only config, with a startup warning) allows anything no `deny` glob matches, and the `config` domain used by `load_and_commit_config` is always a deny-pattern blocklist. Denylists miss variants. A token can read the deny globs of its in-scope devices via `get_device_list` `include_blocklist` (opt-in, scope-filtered); that needs the `get_device_list.include_blocklist` scope, which a wildcard grants, so give untrusted callers an explicit tool list (#590). | 🟡 |
| J3 | **Direct commit bypasses two-person control.** `load_and_commit_config`, `render_and_apply_j2_template`, `rollback_config` (`commit=true`) and `upgrade_junos` (`confirm=true`) change the device in one call. | Refused by default, on stdio and HTTP alike. `--allow-direct-commit` re-enables them; it is logged at startup and every such call is audited with `direct_commit_allowed=true` ([`cli.rs`](../rust-junosmcp/src/cli.rs), `mecmcp_audit::DirectCommitPolicy`). A `commit=true` rollback on a plane-owned device is refused even with that flag ([`rollback_config.rs`](../rust-junosmcp-core/src/tools/rollback_config.rs)). `rollback_config` skips the config blocklist, so its scope grants full config-change authority. With the flag on, the second-person review is gone: keep these tools off unattended tokens. `--lab-mode` waives approval on change sets. | ✅ |
| J4 | **Commit without auto-rollback.** A bad commit that cuts management access stays in place. | Commits are **confirmed by default**: `--commit-confirm-default-mins` (10) applies to the direct-commit tools and `apply_junos_change_set`, and the device reverts unless a confirm lands ([`load_commit.rs`](../rust-junosmcp-core/src/tools/load_commit.rs), [`rollback_config.rs`](../rust-junosmcp-core/src/tools/rollback_config.rs)). A caller can still opt out with `confirm_timeout_mins: 0`, audited as `commit_confirmed=false`. `rollback_config` with rollback 1 ends an open window as a plain commit. | 🟡 |
| J5 | **MITM or impersonated device.** A wrong host key means stolen credentials and false results. | The default is strict: NETCONF uses `KnownHosts(--known-hosts-file)`, and scp, `fetch_file` and `upgrade_junos` follow the same policy ([`bootstrap.rs`](../rust-junosmcp-core/src/bootstrap.rs) `build_host_key_policy`). `--ssh-accept-new-host-keys` is real TOFU (`AcceptNew`): it pins first contact and refuses a changed key. `--ssh-insecure-accept-any-host-key` is `AcceptAll`, lab-only, mutually exclusive with the former, logged at startup and audited. Library callers of `DeviceManager::new` still get `AcceptAll` unless they override it ([`device_manager.rs`](../rust-junosmcp-core/src/device_manager.rs)). | ✅ |
| J6 | **Tool output leaks secrets to the model provider.** `get_junos_config` returns `$9$` strings, which are reversibly obfuscated rather than hashed, plus SNMP communities and PSKs. | Device output is redacted before it reaches the caller ([`server.rs`](../rust-junosmcp/src/server.rs) `redact_body`, [`text_redact.rs`](../rust-junosmcp-core/src/text_redact.rs), [`get_config.rs`](../rust-junosmcp-core/src/tools/get_config.rs), [`config_diff.rs`](../rust-junosmcp-core/src/tools/config_diff.rs)) by the external `mecmcp-redact` crate (`0.39.0`). JSON and XML are redacted structurally, text by the generic scan and then the Junos vocabulary, and it fails closed. Names containing `session` are the tuned edge (mecmcp#681): an unknown `session` element name passes only numeric or typed values, and text passes only for a closed list of known Junos element names. Flow-session and BFD output stays readable, while `session-id` and `session-key` forms stay masked. Server-owned fields exempted from the denylist are re-redacted rather than pasted back. Redaction runs on the whole output **before** `max_lines`, `max_bytes`, `tail`, `\| match`, `\| except`, `\| last` and `\| count` are applied ([`output.rs`](../rust-junosmcp-core/src/output.rs)), so a cut or filter cannot hide the keyword that marks a secret; `get_junos_config` with `format: json` or `xml`, and any command asking for `\| display json` or `\| display xml`, is refused when the reply cannot be parsed (JSON with trailing commas, as Junos emits for `\| display inheritance`, is repaired first). Output that merely begins with `{` or `[` but was not requested as structured is line-scanned instead. A filter the *device* applies (some `\|` pipes are honoured by Junos itself) runs before redaction and can still remove that context. **It is a denylist and best effort:** a secret in an unrecognised field or format reaches the model. Not covered: `fetch_file` stages raw device files, skills are served verbatim ([REFERENCE.md](REFERENCE.md)), and `collect_jtac_support_bundle` accepts a caller-supplied `redact=false`. | 🟡 |
| J7 | **Metrics or audit data escape.** | `--enable-metrics` is off by default. When on, `/metrics` is unauthenticated by design, carries only aggregate bounded labels (no token, router or caller identifiers), and shares the listener; restrict it at the network ([`METRICS.md`](METRICS.md)). `--audit-redact` (`devices`, `host`, `name`, `basename`, `command`, `pfe_command` → `drop`/`hmac`) defaults to **empty**. The container image now provisions its own audit HMAC key, so `hmac` works out of the box (mecmcp#376). Audit events come from `mecmcp-audit` ([`AUDIT.md`](AUDIT.md)), and skill-read records do not echo caller-supplied names. SSDF export, hash-chained, only runs if `--ssdf-audit-endpoint` is set. | 🟡 |
| J8 | **Supply chain.** A malicious crate or image. | `Cargo.lock` is committed and CI builds with `--locked`. All mecmcp crates are pinned to one exact git tag. Gitleaks, `cargo audit` and `cargo deny check advisories licenses bans sources` run in CI ([`security.yml`](../.github/workflows/security.yml)). `trivy fs` and `trivy image` run against [`trivy.yaml`](../trivy.yaml) on push and PR. Releases are cosign-signed (image via `release-image.yml`, LXC tarball via `release-sign-tarball.yml`), and image-signature verification steps are documented in `docs/REFERENCE.md`. A Rust dependency CycloneDX SBOM is generated on release, attached to the GitHub release, and pushed as a `cosign attest` attestation on the image; the attestation is signed by mecmcp's reusable `reusable-attest-release-sbom.yml` identity (called from this repo's own `release-sbom.yml`), constrained to this repository via `--certificate-github-workflow-repository`, distinct from the image signature's `release-image.yml` identity, and `docs/REFERENCE.md` documents `cosign verify-attestation` steps for it separately ([`release-sbom.yml`](../.github/workflows/release-sbom.yml); [#418](https://github.com/mechubsec/rustjunosmcp/issues/418)). | ✅ |
| J9 | **Resource exhaustion by a client or a stuck device.** | HTTP limits on streamable-http: 10 MiB request body, 64 in-flight requests (16 per token, 4 per device), 128 sessions (**16 per token**), idle sessions reaped at 300 s, 3600 s maximum lifetime ([`cli.rs`](../rust-junosmcp/src/cli.rs)). Idle pooled device sessions are reaped after 300 s ([`device_manager.rs`](../rust-junosmcp-core/src/device_manager.rs)). Per-device leases serialize writes, transfers and upgrades. Output caps (`max_lines`, `max_bytes`) and per-call timeouts apply. **Per-IP and per-token rate limits default to off.** | 🟡 |
| J10 | **File transfer, upgrade and support-bundle misuse.** `transfer_file`, `fetch_file`, `upgrade_junos`, `collect_jtac_support_bundle` and the signature-package tools move files and reboot devices. | `transfer_file`, `fetch_file`, `collect_jtac_support_bundle`, `upgrade_junos` and the signature-package tools are all write tools (J1) since v3.1.0, which a wildcard scope does not grant: each needs an explicit grant, and that includes `collect_jtac_support_bundle` with `redact=false`. Only `upgrade_junos` (`confirm=true`) is direct-commit-gated (J3). `transfer_file` is deliberately not: it commits nothing and reboots nothing, and the gate would leave a two-person deployment with no way to stage an image. Transfers take a basename only, between `--staging-dir` and `/var/tmp/` on the device, over SSH-key auth with sha256 verification; scp stderr is scrubbed of local paths and IPs ([`transfer_file.rs`](../rust-junosmcp-core/src/tools/transfer_file.rs), [`fetch_file.rs`](../rust-junosmcp-core/src/tools/fetch_file.rs)). `upgrade_junos` preflights and acts only with `confirm=true`; on a plane-owned device it warns and proceeds ([`upgrade_junos.rs`](../rust-junosmcp-core/src/tools/upgrade_junos.rs)). Support bundles stage under `--support-bundle-staging-dir`, capped by `--support-bundle-staging-max-bytes`. |✅ |
| J11 | **Inventory mutation.** `add_device` and `reload_devices` change which devices, and which credentials, the server uses. | `--inventory-readonly` rejects both for every token. Password auth on `add_device` needs `--allow-password-auth-add`. Both are write tools. | ✅ |

## Residual risk (accepted)

- **Device output is attacker-controllable prompt text.** Anyone who can set an interface
  description, a login banner or a syslog message can talk to the model. Scopes and
  two-person approval bound the damage. Nothing prevents the attempt.
- **Two tokens are not two people.** One operator holding both an owner token and an
  approver token defeats J1's approval step. `--lab-mode` waives approval, and that is
  recorded as `approval_waiver: "lab-mode"`.
- **The host operator and root are trusted.** They can read device credentials from inventory.
- **Staged files hold device data.** Anything in `--staging-dir` or the support-bundle
  directory is readable by the host operator and is not subject to J6.
- **Redaction is a denylist.** A new vendor field name or secret format can pass until
  `mecmcp-redact` learns it.
- **A committed change is only as safe as the reviewer.** Two-person approval checks
  that someone looked at the plan digest. It does not check that the change is correct.

## Out of scope

- Compromise of the Junos device itself.
- Junos privilege model: the server can do what its SSH user can do, so use a least-privilege login class.
- MCP client security.
- Physical access.

## Deployment minimum

1. Pre-populate `known_hosts`. Use `--ssh-accept-new-host-keys` only for first contact, and never `--ssh-insecure-accept-any-host-key` outside a lab.
2. Issue read-only tokens to any model-driven client, with explicit tool lists. Put write tools only on tokens that a human drives.
3. Keep `--allow-direct-commit` off. Write `allow`, `pfe_allow` and `allowed_pipes` in `_blocklist_defaults` and stay in allowlist mode; treat deny globs as a speed bump.
4. Leave commit-confirmed on (`--commit-confirm-default-mins`), and use a second approver rather than `--lab-mode`.
5. Set `--audit-redact` and `--audit-hmac-key-file` before sending audit to a shared SIEM. Keep `/metrics` off or firewalled.
6. Set the per-IP and per-token rate limits, which default to off.
