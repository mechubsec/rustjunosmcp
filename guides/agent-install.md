# Agent-guided install

[Back to the README](../README.md)

These are instructions for an AI agent installing rust-junosmcp from
https://github.com/mechubsec/rustjunosmcp on a user's behalf. Follow the steps
in order and stop for the user's answer where a step says so. Show every command
before you run it.

<!--
  TEMPLATE NOTE (delete before publishing in a sibling repo).
  Steps 1-7 and "Rules that always apply" are generic. Everything marked
  `repo-specific` below is what a sibling repo must replace: the facts table,
  the verification identities, the security-review checklist, the questions in
  step 4, the install and registration commands, and the step 7 checks.
-->

## Rules that always apply

- **Never print, log or paste a token, API key, password or private key**, in
  chat or in a command line. Refer to secret files by path. Never ask the user
  to paste a secret into the chat; the user writes secret files themselves.
- Credential and token files must be mode `0600`. If one is wider, stop and
  tell the user. Do not continue until it is fixed.
- Keep secrets out of the client's MCP config. Use a file path or an
  environment-variable reference instead.
- Never use `main`, `:latest` or any unpinned tag. Never pipe `curl` into a
  shell.
- Stop on any failed check and tell the user. Do not work around it.
- Test only against devices the user names. Never run upgrades, writes or
  `--lab-mode` against production.

## Project facts (repo-specific)

| | |
|---|---|
| Repository | `mechubsec/rustjunosmcp` |
| Release tag format | `vX.Y.Z` (signed, annotated) |
| Tarball asset | `rust-junosmcp_<version>_amd64.tar.gz` plus `.sha256` and `.cosign.bundle` |
| Image | `ghcr.io/mechubsec/rustjunosmcp:<version>` (also `docker.io/mechub/rustjunosmcp`) |
| Signing workflow (tarball) | `mechubsec/mecmcp/.github/workflows/reusable-sign-release-tarball.yml`, trigger `release` |
| Signing workflow (image) | `mechubsec/mecmcp/.github/workflows/reusable-release-image.yml`, trigger `push` |
| OIDC issuer | `https://token.actions.githubusercontent.com` |
| Endpoint | `http://127.0.0.1:30030/mcp` (HTTP) or stdio |
| Platform | Linux only. LXC needs Debian 13 (the binary needs GLIBC 2.39; Debian 12 has 2.36) |

## 1. Detect your environment

Tell the user which agent you are (Claude Code, Codex, Hermes or other), the
host OS, and where the agent's MCP config lives. Check which of `gh`, `cosign`,
`curl`, `sha256sum` and `docker` are present. `cosign` is required; if it is
missing, stop and tell the user to install it. If you cannot run shell
commands, say so and print the commands for the user to run instead.

## 2. Pin and verify the latest release

Resolve the newest release tag at run time. Do not use a version from memory or
from this file:

```sh
tag=$(gh release view --repo mechubsec/rustjunosmcp --json tagName --jq .tagName)
# without gh:
# git ls-remote --tags --refs https://github.com/mechubsec/rustjunosmcp.git 'v*' \
#   | sed 's#.*refs/tags/##' | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' | sort -V | tail -1
version=${tag#v}
```

Download only that tag's assets into a new, empty directory and verify them.
The checksum proves the download is intact; the signature proves it came from
this project's release workflow.

```sh
mkdir rjm-install && cd rjm-install
base="https://github.com/mechubsec/rustjunosmcp/releases/download/$tag"
tarball="rust-junosmcp_${version}_amd64.tar.gz"
for f in "$tarball" "$tarball.sha256" "$tarball.cosign.bundle"; do curl -fsSLO "$base/$f"; done

sha256sum -c "$tarball.sha256"
cosign verify-blob \
  --certificate-identity-regexp '^https://github\.com/mechubsec/mecmcp/\.github/workflows/reusable-sign-release-tarball\.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-github-workflow-repository mechubsec/rustjunosmcp \
  --certificate-github-workflow-trigger release \
  --certificate-github-workflow-ref "refs/tags/$tag" \
  --bundle "$tarball.cosign.bundle" "$tarball"
```

Both must pass (`OK`, `Verified OK`).

For Docker, resolve the image digest for that version, then verify the digest
and run it by digest. The digest is the bytes you verified; the tag can move.

```sh
repo=ghcr.io/mechubsec/rustjunosmcp
digest=$(docker buildx imagetools inspect "$repo:$version" | awk '/^Digest:/{print $2}')
image="$repo@$digest"
cosign verify \
  --certificate-identity-regexp '^https://github\.com/mechubsec/mecmcp/\.github/workflows/reusable-release-image\.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-github-workflow-repository mechubsec/rustjunosmcp \
  --certificate-github-workflow-trigger push \
  --certificate-github-workflow-ref "refs/tags/$tag" \
  "$image"
```

If `cosign` or `docker` reports `DENIED` for a public image, a stale registry
login is the usual cause: run `docker logout ghcr.io` or point `DOCKER_CONFIG`
at an empty directory, then retry.

## 3. Security review, reported before anything is installed

Unpack the tarball into its own empty directory (`tar xzf`), without running
anything. Then read and report:

- `install.sh` in full. State what it creates. Expected for the LXC install
  (verify against what you read; report any difference):
  - system user and group `jmcp` (shell `/usr/sbin/nologin`, home `/var/lib/jmcp`);
  - `/usr/local/bin/rust-junosmcp`, `/etc/systemd/system/rust-junosmcp.service`,
    `/etc/jmcp/` (mode 0750, with `devices.json.example`),
    `/var/lib/jmcp/` (state, staging, device leases, an empty `tokens.json`,
    `known_hosts`, an audit HMAC key) and `/usr/share/rust-junosmcp/skills/`;
  - `apt-get install` of `openssh-client` (needed for `ProxyCommand` inventory
    entries), plus `curl` when `JMCP_INSTALL_VERIFY_TOOLS=1`;
  - removal of the retired `rust-srxmcp` service and binary, and of stale
    journald drop-ins (it then reloads `systemd-journald`);
  - no listening port of its own, and it does not start the service. The unit
    binds `127.0.0.1:30030`.
  - It makes no network calls other than `apt-get`.
- `etc/systemd/system/rust-junosmcp.service`: the hardening flags, the bind
  address, and that it does not pass `--lab-mode` or `--allow-direct-commit`.
- [Choosing a safety mode](../docs/REFERENCE.md#choosing-a-safety-mode)
  and [`docs/THREAT-MODEL.md`](../docs/THREAT-MODEL.md). Summarize them.
- The token scope you intend to mint (see step 4).
- That the binary is the one the release built: `BUILD-INFO` carries
  `binary_sha256`; compare it with `sha256sum usr/local/bin/rust-junosmcp`.

If any check fails or anything looks wrong, stop and tell the user. Do not
install.

## 4. Ask the user

Ask once, with a recommended default for each:

1. **Deployment.**
   - *Local stdio* for one user: no token, no listening port, runs as the user.
     Stdio carries no caller context, so token scopes do not apply to it; writes
     are still refused or gated (see safety defaults below).
   - *HTTP service in Docker* (`--transport streamable-http`).
   - *HTTP service in a Debian 13 LXC* (the package).

   Recommend HTTP with a read-only token when the user wants the server limited
   to read-only tools, because only HTTP can enforce that.
2. **Where to run it**, and for LXC the VMID, or for stdio the install paths.
3. **Which Junos devices to add** and where their credentials come from. The
   user writes `devices.json` (start from
   [`devices-template.json`](../devices-template.json)), the SSH private key and
   the `known_hosts` file themselves. Prefer `ssh_key` or `password_env` over an
   inline `password`. You may run `scripts/scan-known-hosts.sh` to build
   `known_hosts`, but tell the user to check the fingerprints against a trusted
   source.
4. **Access.** Start with a read-only token: `--tools '*'` grants read-only
   tools only. Name write tools explicitly only if the user asks. Never enable
   `--lab-mode` against production devices.
5. **Whether any device is managed by Mist or Security Director Cloud.** The
   plane guard applies: Mist devices are read-only here, and Security Director
   devices refuse changes to `security`, `applications`, `schedulers` and
   `system services outbound-ssh`.

Safety defaults you must keep and state to the user:

- Two-person change control is the default: the token that proposes a change
  set cannot approve it. Do not pass `--lab-mode`.
- Commits are `commit confirmed` by default and roll back unless confirmed.
- `--allow-direct-commit` is off. Do not add it.
- Never run `upgrade_junos` or any real-device write as part of the install.

## 5. Confirm

Show every command and every file you will write, with secrets as placeholders
(`<token>`, `<password>`), and wait for the user's approval. Then check the
modes of the files the user wrote (`stat -c '%a %n'`); `devices.json`, the SSH
key and `tokens.json` must be `600`. `known_hosts` may be `644`.

## 6. Install and register

Run the user-approved path.

**LXC (Debian 13).** Run on the Proxmox host; the user supplies `<vmid>`. This
creates the service user and units and leaves the service stopped:

```sh
pct push <vmid> "$tarball" /tmp/pkg.tar.gz
pct exec <vmid> -- bash -lc "cd /tmp && tar xzf pkg.tar.gz && cd rust-junosmcp_${version}_amd64 && JMCP_INSTALL_VERIFY_TOOLS=1 ./install.sh"
```

Then follow [`HOW-TO-SETUP-LXC.md`](../docs/HOW-TO-SETUP-LXC.md) to place `devices.json`, the key and `known_hosts` under
`/etc/jmcp`, `chown jmcp:jmcp`, and set the modes.

**Docker.** Create the directories and mounts exactly as in
[`HOW-TO-SETUP-DOCKER.md`](../docs/HOW-TO-SETUP-DOCKER.md), with `$image` from step 2 (by digest). Do not bind-mount `tokens.json`
as a single file. Use the two-person command with no `--lab-mode`.

**Stdio.** Copy the binary from the verified tarball to a user-owned path with
mode 0755. Use the per-user state paths in
[`examples/claude_desktop_config.json`](../examples/claude_desktop_config.json)
and [`examples/vscode-mcp.json`](../examples/vscode-mcp.json). Check the flags
with `rust-junosmcp --help` before registering.

**Mint the read-only token (HTTP).** Define `jmcp` for the install:

```sh
# LXC: run as the service user inside the guest.
jmcp() { pct exec <vmid> -- runuser -u jmcp -- /usr/local/bin/rust-junosmcp "$@"; }

# Docker: run from the directory that holds devices.json and state/.
jmcp() {
  # Same user as the server: whoever owns state/ (you, or 65532).
  docker run --rm --user "$(stat -c %u:%g state)" --entrypoint /usr/local/bin/rust-junosmcp \
    -v "$PWD/devices.json:/etc/jmcp/devices.json:ro" \
    -v "$PWD/state:/var/lib/jmcp" \
    "$image" "$@"
}
```

Redirect stdout to a `0600` file (`umask 077`) so the
secret never enters your context, do not read that file, and tell the user its
path. The user copies the secret into their client's secret store or an
environment variable.

```sh
(umask 077; jmcp token add --tokens-file /var/lib/jmcp/tokens.json -f /etc/jmcp/devices.json \
    --name my-client --devices '*' --tools '*' > ./my-client.token)
```

Reload the server so it sees the token, then start it:

```sh
pct exec <vmid> -- systemctl kill -s HUP rust-junosmcp.service   # LXC, if running
pct exec <vmid> -- systemctl enable --now rust-junosmcp            # LXC, first start
docker kill -s HUP junos-twoperson                                 # Docker, if running
```

**Register with the client**, using an environment-variable reference for the
token (the user exports `JMCP_TOKEN`; you never write its value):

- Claude Code: `.mcp.json` or `claude mcp add`, with
  `"type": "http"`, `"url": "http://127.0.0.1:30030/mcp"` and
  `"headers": {"Authorization": "Bearer ${JMCP_TOKEN}"}`.
- Codex: `~/.codex/config.toml`, section `[mcp_servers.junos]`, with
  `url = "http://127.0.0.1:30030/mcp"` and `bearer_token_env_var = "JMCP_TOKEN"`.
  Do not set `default_tools_approval_mode = "approve"` unless the user asks.
- VS Code / Claude Desktop (stdio, or HTTP with a prompted token): start from
  the files in [`examples/`](../examples/).

Restart or reload the client. The server is on a loopback address; for remote
clients use an SSH tunnel or a TLS reverse proxy, never `--allow-no-auth`.

## 7. Verify and report

- Call the `srxmcp_status` tool. Then list devices (`get_device_list`) and call
  one read-only tool, such as `gather_device_facts`, against **one** target the
  user named.
- Without a client yet, run `curl -s -o /dev/null -w '%{http_code}\n' -X POST
  http://127.0.0.1:30030/mcp -H 'content-type: application/json' -d '{}'` on the
  Docker host, or inside the guest for LXC (`pct exec <vmid> -- curl ...`). It
  should print `401` (up, rejecting unauthenticated callers). `000` means nothing is
  listening and `421` means the allowed-host list is wrong.
- Re-check that `devices.json`, the key and `tokens.json` are mode `600`.
- Report what was installed and where, the version and digest or checksum, the
  token's name and scope (`rust-junosmcp token list ...` shows names and scopes,
  never secrets), the safety mode, and how to uninstall: stop and disable
  `rust-junosmcp`, remove `/usr/local/bin/rust-junosmcp`, the unit,
  `/etc/jmcp` and `/var/lib/jmcp`, and the `jmcp` user (LXC); remove the
  container and its state directory (Docker); or delete the client config entry
  and the binary (stdio).

Never use production devices, real customer configs or real credentials to test
the install.
