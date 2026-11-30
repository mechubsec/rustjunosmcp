## Example

`{"device": "<router>", "rpc": "get-ipv6-nd-information", "args": {}}`

## Reply fields that matter

- `ipv6-nd-entry`: `ipv6-nd-neighbor-address`, `ipv6-nd-neighbor-l2-address`, `ipv6-nd-state`, `ipv6-nd-expire`, `ipv6-nd-interface-name`.
- Names are from the Junos schema; the lab tables were empty.

## Version gotchas

- No neighbors (lab-verified 2026-11-30; EX2300-C-12P 23.4R2-S2.1, SRX345 25.4R1-S2.3, vSRX): empty `ipv6-nd-information` root. cSRX 26.2R1.7: refused.

## Reference

https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-ipv6-neighbors.html
