## Example

`execute_junos_command` with `{"router_name": "<router>", "command": "show security nat source pool all"}` (`execute_junos_rpc` cannot run this RPC).

## Reply fields that matter

- CLI: `show security nat source pool all` (or a pool name).
- Text reply starts `Total pools: N`; with no pools configured that is the whole reply.

## Version gotchas

- `execute_junos_rpc` runs only `get-` RPCs and refuses this name; run the CLI through `execute_junos_command` instead (`show security nat source pool all`). (SRX345 25.4R1-S2.3, lab-verified 2026-11-30).

## Reference

https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-security-nat-source-pool.html
