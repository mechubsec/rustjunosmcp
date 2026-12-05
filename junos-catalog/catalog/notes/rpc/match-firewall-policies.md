## Example

`execute_junos_command` with `{"router_name": "<router>", "command": "show security match-policies from-zone trust to-zone untrust source-ip 10.0.0.5 destination-ip 8.8.8.8 protocol tcp destination-port 443"}` (`execute_junos_rpc` cannot run this RPC).

## Reply fields that matter

- Required inputs: `from-zone`, `to-zone`, `source-ip`, `destination-ip`, `protocol`, `destination-port` (plus `source-port`).
- Text reply: `Policy: <name>, action-type: permit`, `Index`, `Sequence number`, `From zone`/`To zone`, `Application`.

## Version gotchas

- `execute_junos_rpc` runs only `get-` RPCs and refuses this name; run the CLI through `execute_junos_command` instead. (SRX345 25.4R1-S2.3, lab-verified 2026-11-30).

## Reference

https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-security-match-policies.html
