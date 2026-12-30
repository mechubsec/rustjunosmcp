<p align="center"><img src="docs/assets/mechub-mark.svg" width="64" alt="mechub mark"></p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/core-axiom.svg">
    <img src="docs/assets/core-axiom-light.svg" width="604" alt="Core axiom: Deterministic decides. The model explains. A human approves.">
  </picture>
</p>

<h1 align="center">rustjunosmcp</h1>

<p align="center">
  <a href="https://github.com/mechubsec/rustjunosmcp/releases"><img alt="rustjunosmcp version" src="https://img.shields.io/github/v/release/mechubsec/rustjunosmcp?label=rustjunosmcp&color=BA3909"></a>
  <a href="https://github.com/mechubsec/rustjunosmcp/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/mechubsec/rustjunosmcp/actions/workflows/ci.yml/badge.svg"></a>
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-393834.svg"></a>
</p>

A [Model Context Protocol](https://modelcontextprotocol.io/) (MCP) server, written in Rust, that lets an AI client read and change Juniper Junos devices, including SRX firewalls and EX switches, over NETCONF. Access is limited per token, and by default configuration changes need a second person’s approval. It is [stable](docs/REFERENCE.md#stability).

## How to install

### Manual

These steps install the signed release as a service. You need a Debian 13 (trixie) amd64 host or container with systemd, root on it, `curl`, [`cosign`](https://github.com/sigstore/cosign), and a Junos device with NETCONF over SSH and a user that accepts your SSH key. For Docker, see [the Docker guide](docs/HOW-TO-SETUP-DOCKER.md).

Download, verify and install. Stop if either check fails:

```bash
version=3.4.0
base="https://github.com/mechubsec/rustjunosmcp/releases/download/v${version}"
tarball="rust-junosmcp_${version}_amd64.tar.gz"
curl -fLO "$base/$tarball" && curl -fLO "$base/$tarball.sha256" && curl -fLO "$base/$tarball.cosign.bundle"
sha256sum -c "$tarball.sha256"
cosign verify-blob \
  --certificate-identity-regexp '^https://github\.com/mechubsec/mecmcp/\.github/workflows/reusable-sign-release-tarball\.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-github-workflow-repository mechubsec/rustjunosmcp \
  --certificate-github-workflow-trigger release \
  --certificate-github-workflow-ref "refs/tags/v${version}" \
  --bundle "$tarball.cosign.bundle" "$tarball"
tar xzf "$tarball"
(cd "rust-junosmcp_${version}_amd64" && JMCP_INSTALL_VERIFY_TOOLS=1 ./install.sh)
```

Write `devices.json` with your device’s address and user. Commands not in `allow` are refused:

```json
{
  "_blocklist_defaults": { "mode": "allowlist", "allow": ["show version", "show interfaces", "show configuration"] },
  "srx1": {
    "ip": "192.0.2.10",
    "port": 22,
    "username": "netconf",
    "auth": { "type": "ssh_key", "private_key_path": "/etc/jmcp/id_ed25519" }
  }
}
```

Put your private key beside it as `id_ed25519`. Record the device’s host key, and compare the printed fingerprint with one you trust:

```bash
ssh-keyscan 192.0.2.10 > known_hosts
ssh-keygen -lf known_hosts
```

Install the three files, create a read-only token and start the service. The token prints once:

```bash
install -o jmcp -g jmcp -m 0600 devices.json id_ed25519 -t /etc/jmcp/
install -o jmcp -g jmcp -m 0644 known_hosts /etc/jmcp/known_hosts
runuser -u jmcp -- /usr/local/bin/rust-junosmcp token add --tokens-file /var/lib/jmcp/tokens.json \
  -f /etc/jmcp/devices.json --name my-client --devices '*' --tools '*'
systemctl enable --now rust-junosmcp
curl -s -o /dev/null -w '%{http_code}\n' -X POST http://127.0.0.1:30030/mcp -H 'content-type: application/json' -d '{}'
```

`401` means the server is running and refuses callers without a token.

### With an AI agent

Paste this into your AI coding agent:

```text
Install rust-junosmcp from https://github.com/mechubsec/rustjunosmcp by following
guides/agent-install.md in its latest release tag. It needs Linux (a Debian 13
amd64 host or container, or Docker), curl and cosign; ask before installing anything.
For Debian 13, do what the README's Manual section on main does: verify the tarball with sha256sum and
cosign verify-blob, run install.sh, write /etc/jmcp/devices.json and known_hosts,
create a read-only token and run "systemctl enable --now rust-junosmcp".
Ask me where to run it, which Junos devices it may reach and what access it gets.
Never ask me to paste a password, token or private key; I will write those files.
Never turn off TLS or host-key checks. Show me every command, and stop for my
approval before you start the service, connect to a device or change anything.
It worked if an unauthenticated POST to http://127.0.0.1:30030/mcp returns 401.
```

## How to use

The service listens on `http://127.0.0.1:30030/mcp`. A client on the same machine can use this `.mcp.json` (Claude Code), with the token in the `JMCP_TOKEN` environment variable:

```json
{
  "mcpServers": {
    "junos": {
      "type": "http",
      "url": "http://127.0.0.1:30030/mcp",
      "headers": { "Authorization": "Bearer ${JMCP_TOKEN}" }
    }
  }
}
```

A client elsewhere needs an SSH tunnel or TLS. For a local stdio server without a service or token, start from [`examples/`](examples/).

There are 50 tools (34 in a build without SRX support). `--tools '*'` grants only the read-only ones, such as `gather_device_facts` and `get_junos_config`; name write tools one by one. A configuration change goes through `create_junos_change_set`, `approve_junos_change_set` (a second person’s token) and `apply_junos_change_set`, then `confirm_junos_change_set` before the device rolls it back. See [choosing a safety mode](docs/REFERENCE.md#choosing-a-safety-mode).

| Flag | What it does |
|------|--------------|
| `-f`, `--device-mapping <file>` | The device list. Default `devices.json` |
| `-t`, `--transport <type>` | `stdio` (default) or `streamable-http` |
| `-H`, `--host` and `-p`, `--port` | Where to listen. Default `127.0.0.1` and `30030` |
| `--tokens-file <file>` | The bearer tokens that may connect over HTTP |
| `--tls-cert` and `--tls-key` | Serve over HTTPS |
| `--allowed-host` and `--allowed-origin` | The host names and web origins to accept off this machine |
| `--lab-mode` | No second approver. For a single-person lab, never production |
| `--allow-direct-commit` | Allows tools that commit in one call, with no approval. Off by default |

The [reference](docs/REFERENCE.md) covers configuration, token scopes, audit records, Docker, Proxmox and the other documents.

## Version history

Versions and the features added in each one are in [CHANGELOG.md](CHANGELOG.md).

---

> **Unofficial / community project.** This is an independent project. It is not affiliated with, endorsed by, sponsored by or supported by Hewlett Packard Enterprise or Juniper Networks. Product names and trademarks belong to their owners and are used only to say what this software works with. For product support and licensing, contact the vendor.

<p align="center"><sub>a mechub project · <a href="https://github.com/mechubsec">github.com/mechubsec</a></sub></p>
