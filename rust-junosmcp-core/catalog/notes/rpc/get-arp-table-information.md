## Example

`{"device": "<router>", "rpc": "get-arp-table-information", "args": {"no-resolve": true}}`

## Reply fields that matter

- `arp-table-entry/ip-address`, `mac-address`, `interface-name`, `hostname`.
- `arp-entry-count` (total).

## Version gotchas

- cSRX 26.2R1.7 (lab-verified 2026-11-29): the CLI has no `show arp` command (`syntax error, expecting <command>`) and the RPC is refused (`syntax error`).

## Reference

https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-arp.html
