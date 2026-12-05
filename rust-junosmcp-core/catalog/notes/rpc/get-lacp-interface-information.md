## Example

`{"device": "<router>", "rpc": "get-lacp-interface-information", "args": {"interface-name": "ae0"}}`

## Reply fields that matter

- `lacp-interface-information-list/lacp-interface-information`: `lag-lacp-header/aggregate-name`, then `lag-lacp-protocol` rows with `name`, `lacp-mux-state`, `lacp-receive-state`, `lacp-transmit-state`.
- Names are from the Junos schema; the lab has no LAG, so they were not observed.

## Version gotchas

- With no LACP configured (lab-verified 2026-11-30): EX2300-C-12P 23.4R2-S2.1 and SRX345 25.4R1-S2.3 return a completely empty reply, SRX440 Junos OS Evolved 25.4X300-D40.2-EVO returns an empty `lacp-interface-information-list`.

## Reference

https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-lacp-interfaces.html
