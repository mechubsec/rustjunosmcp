"""Probe which catalog `show` RPCs a device accepts, read-only, over raw NETCONF.

Run on the MCP host (the key never leaves it):
    python3 -I probe_platform.py <rpc-family.json.gz> <family> <host> <port> <user> <key> <known_hosts> <out-dir>

Writes <out-dir>/csrx-<train>.json, the train read from the device. For every
RPC of <family> in that train whose CLI is a `show` command it
(a) sends the bare RPC element and (b) asks the CLI to translate the catalog
CLI (`<cli> | display xml rpc`), which runs nothing. Each is classified:
  supported   - replied with data and no error (b: translated to the same RPC)
  empty       - (a) replied with no error and no data: unsupported, or nothing to show
  needs_args  - (a) only refused for a missing argument
  refused     - "syntax error", "not valid on", "not supported", unknown element
  maps_to     - (b) translated to a different RPC (e.g. cSRX reads `terse` as an interface name)
  timeout / error - anything else, with the message
Only `show` RPCs are sent, so nothing on the device changes.
"""

import gzip
import html
import json
import re
import select
import subprocess
import sys
import time
from xml.sax.saxutils import escape

EOM = b"]]>]]>"
HELLO = (
    b'<hello xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><capabilities>'
    b"<capability>urn:ietf:params:netconf:base:1.0</capability></capabilities></hello>" + EOM
)
TIMEOUT_S = 30
REFUSED = re.compile(r"syntax error|not valid on|not supported|unknown command|bad-element|unknown-element", re.I)
NEEDS_ARGS = re.compile(r"missing (mandatory )?argument|is required|missing-element|requires", re.I)


class Session:
    """One NETCONF 1.0 session over the OpenSSH `netconf` subsystem."""

    def __init__(self, ssh_args):
        self.ssh_args = ssh_args
        self.proc = None
        self.message_id = 0

    def open(self):
        """Start ssh, swap hellos."""
        self.proc = subprocess.Popen(self.ssh_args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        self.read_message()
        self.proc.stdin.write(HELLO)
        self.proc.stdin.flush()

    def close(self):
        """Kill the session; used after a timeout leaves it mid-reply."""
        if self.proc:
            self.proc.kill()
            self.proc.wait()
            self.proc = None

    def read_message(self):
        """Read up to the end-of-message marker, or raise TimeoutError."""
        buffer = b""
        deadline = time.monotonic() + TIMEOUT_S
        out = self.proc.stdout
        while EOM not in buffer:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([out], [], [], remaining)[0]:
                raise TimeoutError
            chunk = out.read1(65536)
            if not chunk:
                raise ConnectionError("session closed")
            buffer += chunk
        return buffer.split(EOM, 1)[0].decode(errors="replace")

    def call(self, body):
        """Send one RPC body, return the reply text."""
        if self.proc is None:
            self.open()
        self.message_id += 1
        self.proc.stdin.write(f'<rpc message-id="{self.message_id}">{body}</rpc>'.encode() + EOM)
        self.proc.stdin.flush()
        return self.read_message()


def errors(reply):
    """Messages of the error-severity rpc-errors in a reply (warnings ignored)."""
    found = []
    for block in re.findall(r"<rpc-error>(.*?)</rpc-error>", reply, re.S):
        severity = re.search(r"<error-severity>\s*(\w+)", block)
        if severity and severity.group(1) != "error":
            continue
        message = re.search(r"<error-message>(.*?)</error-message>", block, re.S)
        tag = re.search(r"<error-tag>(.*?)</error-tag>", block, re.S)
        found.append(html.unescape(" ".join(((message.group(1) if message else "") + " " + (tag.group(1) if tag else "")).split())))
    return found


def classify(session, body):
    """(status, detail) for one RPC body."""
    try:
        reply = session.call(body)
    except TimeoutError:
        session.close()
        return "timeout", None
    except (ConnectionError, BrokenPipeError, OSError) as error:
        session.close()
        return "error", str(error)
    problems = errors(reply)
    if not problems:
        inner = re.sub(r"^\s*<rpc-reply[^>]*>|</rpc-reply>\s*$", "", reply.strip())
        return ("empty" if re.fullmatch(r"\s*(<ok/>)?\s*", inner) else "supported"), reply
    text = "; ".join(problems)
    if REFUSED.search(text):
        return "refused", text
    if NEEDS_ARGS.search(text):
        return "needs_args", text
    return "error", text


def first_rpc(reply):
    """Name of the RPC element a `display xml rpc` reply contains."""
    inner = reply.split("<rpc", 1)[-1]
    names = [name for name in re.findall(r"<([A-Za-z][\w-]*)", inner) if name not in ("rpc", "rpc-reply", "output")]
    return names[0] if names else None


def show_rpcs(catalog_path, family, train):
    """{rpc: cli} for every RPC of family in train whose CLI starts with `show `."""
    with gzip.open(catalog_path) as handle:
        rpcs = json.load(handle)["families"][family]
    picked = {}
    for name, variants in rpcs.items():
        for variant in variants:
            cli = variant.get("cli") or ""
            if train in variant.get("trains", []) and cli.startswith("show "):
                picked[name] = cli
                break
    return picked


def main():
    catalog_path, family, host, port, user, key, known_hosts, out_dir = sys.argv[1:9]
    ssh_args = [
        "ssh", "-i", key, "-p", port, "-o", "BatchMode=yes", "-o", f"UserKnownHostsFile={known_hosts}",
        "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=10", f"{user}@{host}", "-s", "netconf",
    ]
    session = Session(ssh_args)
    status, reply = classify(session, "<get-software-information/>")
    if status != "supported":
        sys.exit(f"cannot read software information: {status} {reply}")
    version = re.search(r"<junos-version>(.*?)</junos-version>", reply)
    model = re.search(r"<product-model>(.*?)</product-model>", reply)
    train_match = re.match(r"(\d+)\.(\d+)", version.group(1) if version else "")
    if not train_match or not (model and model.group(1).lower().startswith("csrx")):
        sys.exit(f"not a cSRX with a readable release: model={model and model.group(1)} version={version and version.group(1)}")
    train = ".".join(train_match.groups())
    out_path = f"{out_dir}/csrx-{train}.json"
    result = {
        "family": family, "train": train,
        "model": model.group(1) if model else None, "version": version.group(1) if version else None,
        "rpc": {}, "cli": {},
    }
    rpcs = show_rpcs(catalog_path, family, train)
    for index, (name, cli) in enumerate(sorted(rpcs.items()), 1):
        status, detail = classify(session, f"<{name}/>")
        result["rpc"][name] = status if status in ("supported", "empty", "timeout") else [status, detail]
        status, detail = classify(session, f"<command>{escape(cli)} | display xml rpc</command>")
        if status == "supported":
            got = first_rpc(detail)
            result["cli"][name] = "supported" if got == name else ["maps_to", got]
        else:
            result["cli"][name] = status if status in ("empty", "timeout") else [status, detail]
        if index % 100 == 0:
            print(f"{index}/{len(rpcs)}", flush=True)
    session.close()
    with open(out_path, "w") as handle:
        json.dump(result, handle, indent=1, sort_keys=True)
        handle.write("\n")
    counts = {}
    for kind in ("rpc", "cli"):
        for value in result[kind].values():
            label = f"{kind}:{value if isinstance(value, str) else value[0]}"
            counts[label] = counts.get(label, 0) + 1
    print(json.dumps(counts, sort_keys=True))


if __name__ == "__main__":
    main()
