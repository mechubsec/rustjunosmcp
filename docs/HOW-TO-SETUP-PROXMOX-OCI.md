# How to run rust-junosmcp as a Proxmox VE OCI application container

Proxmox VE 9.1+ can create an LXC "application container" straight from an OCI
image, so the published, signed image runs without Debian or `install.sh`.
Written from a trial on PVE 9.3.1 with `ghcr.io/mechubsec/rustjunosmcp:3.2.1`:
TLS, bearer auth, the 32-tool default surface, a live device call, an A/B
upgrade and a rollback all worked. PVE marks OCI support a technology preview.

Placeholders: `<ctid>` (new CT ID), `<node>`, `<storage>` (a volume storage such
as LVM-thin or ZFS), `<tag>` (for example `3.3.0`), `<host>` (the name clients
use). Run `pct`, `pvesh` and `lxc-*` as root on the node that hosts the CT.

## 1. Requirements

- PVE 9.1 or later and an **unprivileged** CT (the image runs as UID/GID
  `65532`, which maps to `165532` on the host).
- A released image tag. Read [HOW-TO-SETUP-DOCKER.md](HOW-TO-SETUP-DOCKER.md)
  first for the flags, `devices.json` shape and the lab/two-person modes; this
  guide covers only what Proxmox changes.

## 2. Pull and verify

PVE pulls by tag only: the API rejects `name@sha256:...`. So verify the tag
yourself and compare digests afterwards.

1. On a host with `cosign`, run the `cosign verify` from
   [REFERENCE.md](REFERENCE.md) for the tag. Record the
   signed **index** digest it reports.
2. Resolve the amd64 manifest digest from that signed index, not from the tag:

   ```bash
   crane manifest ghcr.io/mechubsec/rustjunosmcp@sha256:<signed-index-digest> \
       | jq -r '.manifests[] | select(.platform.architecture=="amd64") | .digest'
   ```

3. Pull on the node:

   ```bash
   pvesh create /nodes/<node>/storage/local/oci-registry-pull \
       --reference ghcr.io/mechubsec/rustjunosmcp:<tag>
   ```

4. Compare the archive with step 2:

   ```bash
   tar -xOf /var/lib/vz/template/cache/rustjunosmcp_<tag>.tar index.json
   ```

   The amd64 digest must match. Why: the tag could have moved between your
   verification and the pull.

## 3. Create the CT

Give the CT its state as storage-backed mount points from the start (see
[section 4](#4-state-volumes)):

```bash
pct create <ctid> local:vztmpl/rustjunosmcp_<tag>.tar --unprivileged 1 \
    --rootfs <storage>:1 \
    --mp0 <storage>:1,mp=/etc/jmcp,backup=1 \
    --mp1 <storage>:2,mp=/var/lib/jmcp,backup=1 \
    --net0 name=eth0,bridge=vmbr0,firewall=1,ip=dhcp
```

`open '/bin/sh' failed` and `Architecture detection failed ... Falling back to
amd64` are harmless: the image is distroless and has no shell.

The image's `ENTRYPOINT` and `CMD` are merged into one `entrypoint:` line in
`/etc/pve/lxc/<ctid>.conf`, including the image's `--host 127.0.0.1`. Rewrite
it to bind the LAN, **keeping the six built-in arguments** (repeating them
elsewhere is an error, see the Docker guide):

```bash
pct set <ctid> --entrypoint "/usr/local/bin/rust-junosmcp \
 -f /etc/jmcp/devices.json --staging-dir /var/lib/jmcp/staging \
 --known-hosts-file /var/lib/jmcp/known_hosts \
 --device-lease-dir /var/lib/jmcp/device-leases \
 --tokens-file /var/lib/jmcp/tokens.json \
 --audit-hmac-key-file /var/lib/jmcp/audit-hmac.key \
 --transport streamable-http --host 0.0.0.0 --port 30030 \
 --tls-cert /etc/jmcp/tls/server.crt --tls-key /etc/jmcp/tls/server.key \
 --allowed-host <host>:30030 --allowed-origin https://<host>:30030 \
 --audit-format json --audit-log-file /var/lib/jmcp/audit.jsonl"
```

Add `--lab-mode` only for a lab. Check the line against the `ENTRYPOINT` of the
image you pulled; the six arguments can change between releases.

## 4. State volumes

The image declares `VOLUME /var/lib/jmcp`, but PVE turns that into a plain
directory on the rootfs. Recreating the CT for an upgrade would lose it, hence
the explicit `mp0` (config and keys) and `mp1` (state) above.

- **Use volume mount points with `backup=1`, not host bind mounts.** A bind
  mount makes `pct snapshot` fail ("snapshot feature is not available"), and
  vzdump skips it ("excluding bind mount point ... (not a volume)"), so the
  backup holds only the image's empty skeleton.
- **Fix ownership.** New volumes belong to CT root. With the CT stopped:

  ```bash
  pct mount <ctid>
  chown -R 165532:165532 /var/lib/lxc/<ctid>/rootfs/etc/jmcp \
      /var/lib/lxc/<ctid>/rootfs/var/lib/jmcp
  rmdir /var/lib/lxc/<ctid>/rootfs/etc/jmcp/lost+found \
      /var/lib/lxc/<ctid>/rootfs/var/lib/jmcp/lost+found
  pct unmount <ctid>
  ```

  Why: the server cannot write state it does not own, and `lost+found` is
  noise in the inventory and state directories.
- rust-junosmcp creates `staging/` at startup (3.2.2+); on older images create
  `staging/` and `device-leases/` yourself while the volume is mounted.

## 5. Configuration files

With the CT running and `mp0` read-write, push files with the right owner:

```bash
pct push <ctid> devices.json /etc/jmcp/devices.json \
    --user 65532 --group 65532 --perms 0600
pct push <ctid> id_ed25519 /etc/jmcp/keys/id_ed25519 \
    --user 65532 --group 65532 --perms 0600
```

`pct push` fails on a read-only (`ro=1`) volume. Edit those with the CT stopped
and `pct mount`. Remember `private_key_path` is the in-container path
(`/etc/jmcp/keys/...`) and `known_hosts` lives under `/var/lib/jmcp`
(see the Docker guide for `scan-known-hosts.sh`).

## 6. Mint the first token

The image has no shell, so mint with the image's own binary, as in
[the Docker guide](HOW-TO-SETUP-DOCKER.md#1-prepare-host-paths) but through
`lxc-attach` on the node, as the image's UID and with a clean environment:

```bash
lxc-attach -n <ctid> --uid 65532 --gid 65532 --clear-env -- \
    /usr/local/bin/rust-junosmcp token add \
    --tokens-file /var/lib/jmcp/tokens.json --name my-client \
    --devices '*' --tools '*' -f /etc/jmcp/devices.json
```

`lxc-attach` needs a running CT, but the server will not start without a token
store. Break the loop by seeding an empty store first (the CT can be stopped):

```bash
pct mount <ctid>
printf '{"version":1,"tokens":[]}\n' > /var/lib/lxc/<ctid>/rootfs/var/lib/jmcp/tokens.json
chown 165532:165532 /var/lib/lxc/<ctid>/rootfs/var/lib/jmcp/tokens.json
chmod 0600 /var/lib/lxc/<ctid>/rootfs/var/lib/jmcp/tokens.json
pct unmount <ctid>
pct start <ctid>
```

The secret prints once.

## 7. Reload

After every `token add/revoke/rotate` and `devices.json` edit, send `SIGHUP` to
the CT's init process from the node:

```bash
kill -HUP "$(lxc-info -n <ctid> -p -H)"
```

`pct exec` cannot help: `sh`, `test` and `runuser` do not exist in a distroless
image. `SIGHUP` also reloads TLS (next section).

## 8. TLS

Put `server.crt` (0644) and `server.key` (0600), both owned by 65532, in
`/etc/jmcp/tls` (on `mp0`) or under `/var/lib/jmcp`, and point `--tls-cert` and
`--tls-key` at them. Push them as in section 5. The name in `--allowed-host`
must be in the certificate; see
[TLS for remote access](HOW-TO-SETUP-DOCKER.md#tls-for-remote-access).
After a renewal, replace the files and send `SIGHUP` as in section 7; no CT
restart is needed and open sessions stay up. The key must still be mode `0600`
and symlinked files are refused.

## 9. Logs

stdout goes to the LXC console and nothing records it, so a startup failure
leaves no trace. Capture it on the node:

```bash
echo "lxc.console.logfile: /var/log/lxc/<ctid>-console.log" >> /etc/pve/lxc/<ctid>.conf
```

That file grows without bound: add a `logrotate` entry for it (use
`copytruncate`). `--audit-journald` is unavailable (no journald in the CT), so
keep the audit stream in a file with `--audit-log-file`, as in the entrypoint
above, and rotate that too.

## 10. Crash recovery

There is no systemd, so nothing restarts the server: after a crash (or SIGKILL)
the CT stays stopped. If that matters, enrol it in PVE HA
(`ha-manager add ct:<ctid>`) or run a watchdog on the node.

## 11. Upgrades and rollback (A/B)

A rootfs cannot be moved between CTs ("Cannot move to/from 'rootfs'"), so an
upgrade is a new CT; the old one is the rollback.

1. Pull and verify the new tag (section 2).
2. Take `vzdump <ctid>` of the old CT as the safety net. Delete any snapshot
   that includes the volumes: it blocks the move ("Cannot move volume used by a
   snapshot to another container").
3. Create `<newctid>` from the new image with the same `--entrypoint` and the
   old CT's `hwaddr` (`pct config <ctid> | grep hwaddr`; pass it as
   `--net0 name=eth0,bridge=vmbr0,hwaddr=<mac>,ip=dhcp`) so the DHCP lease
   follows. Omit `--mp0`/`--mp1` and leave it stopped; the moved volumes
   become its mount points.
4. `pct stop <ctid>`, then:

   ```bash
   pct move-volume <ctid> mp0 --target-vmid <newctid> --target-volume mp0
   pct move-volume <ctid> mp1 --target-vmid <newctid> --target-volume mp1
   pct start <newctid>
   ```

5. Roll back by stopping the new CT and moving both volumes back the same way.

## Troubleshooting

- **Nothing in the logs, CT exits at once:** check the console log from
  section 9.
- **`missing tokens.json`:** seed the store as in section 6.
- **`421` from clients:** `--allowed-host`/`--allowed-origin` do not match the
  name and port clients use.
- **`permission denied` on state:** volume ownership, section 4.
