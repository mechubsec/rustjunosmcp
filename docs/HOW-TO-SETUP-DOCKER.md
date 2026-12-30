# How to run rust-junosmcp in Docker

Runs the server as a container in either **lab mode** or **two-person** mode.
Written from a working setup built on 2026-09-07: every command here was run,
and the two failures that occurred are in [Troubleshooting](#troubleshooting)
with their exact error text.

| mode | approvals | use it for |
|---|---|---|
| **lab mode** (`--lab-mode`) | waived on creation, recorded as `approval_waiver=lab-mode` | ordinary tool work, reads, single-operator change sets |
| **two-person** (no flag) | a second principal must approve before apply | anything that must prove the approval gate holds |

The server announces lab mode at startup, as a `WARN`:

```
lab mode enabled: change sets are approved on creation with no second principal.
Records carry approval_waiver=lab-mode. Do not run this against production devices.
```

If you see that line and did not intend it, stop and fix the flag.

On Proxmox VE 9.1+ the same image runs as an OCI application container; see
[HOW-TO-SETUP-PROXMOX-OCI.md](HOW-TO-SETUP-PROXMOX-OCI.md).

## What the image already supplies

The image runs as numeric UID/GID `65532:65532` and its `ENTRYPOINT` already
passes six arguments:

```
-f /etc/jmcp/devices.json
--staging-dir /var/lib/jmcp/staging
--known-hosts-file /var/lib/jmcp/known_hosts
--device-lease-dir /var/lib/jmcp/device-leases
--tokens-file /var/lib/jmcp/tokens.json
--audit-hmac-key-file /var/lib/jmcp/audit-hmac.key
```

So you append only what is left: transport, bind, allow-lists, and
`--lab-mode` when you want it. Do not repeat the six above: passing one again
stops startup with `the argument '--tokens-file <TOKENS_FILE>' cannot be used
multiple times`. Keep the token store in the state directory, which is mounted at
`/var/lib/jmcp`, so the server finds it at `/var/lib/jmcp/tokens.json`. The audit
HMAC key is generated in the state
directory on first start if it is missing.

## 1. Prepare host paths

```bash
mkdir -p junos-docker/keys junos-docker/state/device-leases junos-docker/state/staging
cd junos-docker
```

The server checks host keys strictly, so an empty `state/known_hosts` rejects every
device. Once `devices.json` exists, build the file from a checkout of this
repository (it needs `jq` and `ssh-keyscan`) and check the fingerprints against
a trusted source:

```bash
/path/to/rustjunosmcp/scripts/scan-known-hosts.sh \
    --inventory ./devices.json --known-hosts ./state/known_hosts
```

`devices.json` — note the **`auth.type`** field. It is required, and omitting it
is the first thing that will stop you (see Troubleshooting):

```json
{
    "vsrx-demo": {
        "ip": "192.0.2.20",
        "port": 22,
        "username": "netconf",
        "auth": {
            "type": "ssh_key",
            "private_key_path": "/etc/jmcp/keys/id_ed25519"
        }
    }
}
```

The server defaults to port 22, which reaches NETCONF over the device's
regular SSH service (`set system services ssh`). If you enable the dedicated
NETCONF listener with `set system services netconf ssh` (port 830 by
default) and want to use it, set `port` to 830 explicitly.

**`private_key_path` must be the in-container path**, not the host path. The
file lives at `keys/id_ed25519` on the host and is mounted to `/etc/jmcp/keys`.

Place the NETCONF private key whose public half is installed on the devices:

```bash
cp /path/to/id_ed25519 keys/id_ed25519
```

Mint a bearer token. The binary can do this on the host — no container needed:

```bash
rust-junosmcp token add --tokens-file ./state/tokens.json \
    --name my-client --devices '*' --tools '*' -f ./devices.json
```

Or mint it with the image alone, when the host has no binary. `token add`
creates a missing store, so no seed file is needed. Override the entrypoint (the
image's own carries `--tokens-file` and would conflict) and run as the image's
UID, so the store is owned by `65532`:

```bash
docker run --rm --user 65532:65532 -v "$PWD/state:/var/lib/jmcp" \
    -v "$PWD/devices.json:/etc/jmcp/devices.json:ro" \
    --entrypoint /usr/local/bin/rust-junosmcp "$image" \
    token add --tokens-file /var/lib/jmcp/tokens.json --name my-client \
    --devices '*' --tools '*' -f /etc/jmcp/devices.json
```

The secret prints **once** and is stored hashed. `--tools '*'` resolves to
read-only tools only; write tools must be named explicitly, so a wildcard token
calling `create_junos_change_set` gets `insufficient_scope`. That is deliberate.

Keep `tokens.json` in the mounted `state` directory. **Do not bind-mount it as a
single file.** Token commands replace the file, so a single-file mount keeps the
old copy and a revoked token stays valid after a reload.

Then lock the modes down:

```bash
chmod 0600 devices.json keys/id_ed25519 state/tokens.json
```

## 2. Ownership: two options

The container process is UID 65532 and must read the config and write the state
directory.

**For a real deployment**, give it ownership:

```bash
sudo chown -R 65532:65532 devices.json keys state
sudo chmod 0700 keys state state/device-leases
```

**For local testing without root**, run the container as yourself instead. The
files stay owned by you and nothing needs `sudo`:

```bash
--user "$(id -u):$(id -g)"
```

Both are shown below. The second is what the examples here were verified with.

## 3. Pin the image version

Obtain the immutable digest for the version you want to run. If the image has not
been pulled yet, choose one of the published registries and pull it first:

```bash
image=ghcr.io/mechubsec/rustjunosmcp:3.4.0
# Docker Hub equivalent: image=docker.io/mechub/rustjunosmcp:3.4.0
docker pull "$image"
image=$(docker inspect "$image" \
    --format '{{index .RepoDigests 0}}')
# $image is now <registry>/...@sha256:... — pinned, and printable if you want it recorded
```

The digest should be recorded wherever the deployment is tracked, since it identifies
the exact bytes.

Verify the image signature before you mount an inventory or SSH key into it, and
stop if the check fails. Set `version` to the release you pulled, without the `v`:

```bash
version=3.4.0
cosign verify \
  --certificate-identity-regexp '^https://github\.com/mechubsec/mecmcp/\.github/workflows/reusable-release-image\.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-github-workflow-repository mechubsec/rustjunosmcp \
  --certificate-github-workflow-trigger push \
  --certificate-github-workflow-ref "refs/tags/v$version" \
  "$image"
```

## 4. Run it — two-person mode

```bash
docker run -d --name junos-twoperson \
  --user "$(id -u):$(id -g)" \
  -p 127.0.0.1:30030:30030 \
  -v "$PWD/devices.json:/etc/jmcp/devices.json:ro" \
  -v "$PWD/keys:/etc/jmcp/keys:ro" \
  -v "$PWD/state:/var/lib/jmcp" \
  "$image" \
  --transport streamable-http --host 0.0.0.0 --port 30030 \
  --allow-insecure-bind \
  --allowed-host 127.0.0.1:30030 --allowed-host localhost:30030 \
  --allowed-origin http://127.0.0.1:30030 --allowed-origin http://localhost:30030
```

The `--allowed-origin` values shown work for same-origin browser clients (a page
served from the same scheme, host, and port as the server). A browser client on a
different origin needs to reach the server through a CORS-capable proxy — the
transport emits no CORS headers, so cross-origin requests are blocked by the
browser before authentication runs. The origin allowlist is a restriction on top
of same-origin or proxied access, not a way to enable cross-origin calls directly.

Configuration and keys are mounted read-only; only the state directory is
writable. It holds staged transfers, the destructive-operation leases and
`known_hosts` — do not delete lease files while a server is running.

## 5. Run it — lab mode

Identical but for `--lab-mode`, and a different published port so both can run
side by side:

```bash
docker run -d --name junos-labmode \
  --user "$(id -u):$(id -g)" \
  -p 127.0.0.1:30040:30030 \
  -v "$PWD/devices.json:/etc/jmcp/devices.json:ro" \
  -v "$PWD/keys:/etc/jmcp/keys:ro" \
  -v "$PWD/state:/var/lib/jmcp" \
  "$image" \
  --transport streamable-http --host 0.0.0.0 --port 30030 \
  --allow-insecure-bind \
  --allowed-host 127.0.0.1:30040 --allowed-host localhost:30040 \
  --allowed-origin http://127.0.0.1:30040 --allowed-origin http://localhost:30040 \
  --lab-mode
```

The port publish (`-p 127.0.0.1:...`) binds to loopback only, so the server is
reachable from this host but not from another. Reaching the server from another
host requires TLS rather than a wider publish.

**Note the port asymmetry, because it catches people.** The server always
listens on `30030` *inside* the container; `-p 30040:30030` publishes it as
30040 on the host. But `--allowed-host` and `--allowed-origin` are matched
against the `Host` and `Origin` headers the **client** sends, and the client is
talking to 30040. So those flags carry the *published* port, not the internal
one. Get this wrong and the server starts cleanly and then refuses every request
with `421`.

Give each mode its own state directory if you run them against the same devices;
the destructive-operation leases are shared state, and two servers pointed at one
lease directory are two servers that can disagree about who holds a device.

## TLS for remote access

To reach the server from another host, serve TLS from the container and publish
the port beyond loopback. Put the certificate and key in a host directory and
mount it read-only, next to the other mounts:

```bash
sudo chown 65532:65532 tls/server.crt tls/server.key
sudo chmod 0644 tls/server.crt
sudo chmod 0600 tls/server.key
```

The process is UID 65532, so the key must be readable by it: owned by `65532`
with mode `0600`, certificate `0644`. Mount the directory, not single files, so a
renewed pair is visible in the container.

```bash
docker run -d --name junos-twoperson \
  --user 65532:65532 \
  -p 0.0.0.0:30030:30030 \
  -v "$PWD/devices.json:/etc/jmcp/devices.json:ro" \
  -v "$PWD/keys:/etc/jmcp/keys:ro" \
  -v "$PWD/state:/var/lib/jmcp" \
  -v "$PWD/tls:/etc/jmcp/tls:ro" \
  "$image" \
  --transport streamable-http --host 0.0.0.0 --port 30030 \
  --tls-cert /etc/jmcp/tls/server.crt --tls-key /etc/jmcp/tls/server.key \
  --allowed-host jmcp.example.net \
  --allowed-origin https://jmcp.example.net:30030
```

`--tls-cert` and `--tls-key` are appended after the image name like the other
flags (the image `ENTRYPOINT` does not carry them). With TLS configured,
`--allow-insecure-bind` is not needed.

- `--allowed-host` must be the name or address clients put in the URL, and that
  name must be in the certificate (CN/SAN), or clients fail verification. A
  value without a port matches any port; with a port (`jmcp.example.net:30030`)
  it must match the published port, as explained in section 5.
- `--allowed-origin` is the browser `Origin` form, `https://<name>:<port>`. It
  is required for any non-loopback bind and is irrelevant to clients that send
  no `Origin` (curl, most MCP clients).
- The startup log confirms TLS is active:

  ```
  streamable-http listening (TLS)
  ```

  Plain HTTP logs `streamable-http listening` without the suffix.
- Verify from the client with the CA that signed the certificate:
  `curl --cacert ca.pem -X POST https://jmcp.example.net:30030/mcp -H 'content-type: application/json' -d '{}'`
  should return `401`.

**Renewal needs only a `SIGHUP`.** After replacing the certificate and key in
the mounted directory, run `docker kill --signal HUP junos-twoperson`. New
handshakes get the new pair and open sessions stay up. If the new pair is
unusable the old one keeps serving and an error is logged. The key must still be
mode `0600` and owned by the service user, and symlinked files are refused, so
copy the renewed files in rather than linking to certbot's `live/` directory.

## 6. Verify

```bash
docker ps --filter name=junos- --format '{{.Names}} {{.Status}}'

curl -s -o /dev/null -w '%{http_code}\n' -X POST http://127.0.0.1:30030/mcp \
     -H 'content-type: application/json' -d '{}'    # 401
curl -s -o /dev/null -w '%{http_code}\n' -X POST http://127.0.0.1:30040/mcp \
     -H 'content-type: application/json' -d '{}'    # 401
```

**`401` is the success case**: the transport is up and authentication is being
enforced. `000` means nothing is listening — check `docker logs`. A `421` means
the allow-lists do not match the address the client used.

Confirm the mode is what you intended:

```bash
docker logs junos-labmode 2>&1 | grep -i 'lab mode'
```

## 7. Reloading tokens and inventory

The server reads the token store and `devices.json` at startup. On `SIGHUP` it
reopens the audit log and reloads both, with no restart and no dropped
sessions. Send it after every `token add`, `token revoke` or
`token rotate` and after every `devices.json` edit. Until then a revoked
token still authenticates.

The server is PID 1 in the distroless image and the image has no shell or
`kill`, so signal the container from the host:

```bash
docker kill --signal HUP junos-twoperson
docker compose kill -s HUP junos-twoperson     # compose equivalent (service name)
```

Confirm in the logs:

```bash
docker logs --tail 20 junos-twoperson 2>&1 | grep -E 'SIGHUP|reloaded'
# SIGHUP: reopening audit log and reloading token store/inventory
# token store reloaded path=/var/lib/jmcp/tokens.json
```

A failed reload logs `SIGHUP reload failed; keeping previous store` (or
`inventory reload failed; keeping previous inventory and policy`) and keeps
serving the old data.

`SIGHUP` also reloads the TLS certificate and key (see
[TLS for remote access](#tls-for-remote-access)); a failed TLS reload logs
`listener TLS certificate reload failed; keeping the previous one`.

## 8. Stop

```bash
docker stop junos-twoperson junos-labmode
docker rm junos-twoperson junos-labmode
```

`docker stop` sends SIGTERM and waits, which lets the server finish in-flight
work and flush its state. Avoid a plain `docker kill` (SIGKILL, the default
signal) for anything holding change-set state; `docker kill --signal HUP` is
the reload path in [section 7](#7-reloading-tokens-and-inventory). A process killed mid-write leaves an operation non-terminal, and the next
caller finds the device blocked.

## Troubleshooting

Both of these were hit while writing this document.

**`Error: non-loopback bind '0.0.0.0' requires at least one --allowed-origin (the accepted browser Origin, e.g. https://server.example.org:8443)`**
Binding anything other than loopback demands an explicit origin allow-list. This
is a guard, not an inconvenience: a container published to a host port is
reachable by any browser page that can resolve it, and the origin list is what
stops one driving your firewalls. `--allowed-origin` lists the origins of browser
applications that call this server. Clients sending no Origin header (curl,
non-browser MCP clients) are never matched against it.

**`Error: loading /etc/jmcp/devices.json` / `invalid devices.json: inventory parse failed: canonical envelope: missing field 'type'`**
The `auth` object needs a `type`, either `ssh_key` or `password`. Copy the shape
from `devices-template.json` in the repository rather than writing it from
memory.

**Container exits immediately with no log output** — check `docker logs` on the
stopped container: `docker ps -a --filter name=junos-`. Startup validation
failures print and exit before the transport is up, so the container is gone by
the time you look for it with plain `docker ps`.

**`[code=scp_dependency_unavailable]` at startup** — the runtime cannot execute
an OpenSSH-compatible `scp -O`. The published image includes it; a custom image
that strips it fails this check before the server accepts requests, so a broken
image is never advertised as transfer-ready.

**`Error: initializing audit tracing` / `No such file or directory (os error 2)`**
`--audit-journald` needs the host's journald socket, which a container does not
have. Leave it off and read the audit stream with `docker logs`, or keep it in
the state directory with `--audit-log-file /var/lib/jmcp/audit.jsonl`.

**Permission denied reading the inventory or writing state** — the container
process is UID 65532 and does not own your files. Either `chown -R 65532:65532`
them, or run with `--user "$(id -u):$(id -g)"` as shown above.
