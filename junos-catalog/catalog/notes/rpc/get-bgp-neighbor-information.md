## Example

`{"device": "<router>", "rpc": "get-bgp-neighbor-information", "args": {"neighbor-address": "<peer-ip>"}}`

## Reply fields that matter

- `bgp-peer`: `peer-address`, `peer-as`, `peer-state`, `peer-id`, `last-state`, `last-event`, `flap-count`, `bgp-rib` per table.
- Names are from the Junos schema; no BGP runs in the lab.

## Version gotchas

- BGP not configured (lab-verified 2026-11-30; SRX345 25.4R1-S2.3, SRX440 Junos OS Evolved 25.4X300-D40.2-EVO, vSRX): the reply is `<output>BGP is not running</output>`, not an error.
- EX2300-C-12P 23.4R2-S2.1 (lab-verified 2026-11-30): netconf error `command is not valid on the ex2300-c-12p`. cSRX 26.2R1.7: refused.

## Reference

https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-bgp-neighbor.html
