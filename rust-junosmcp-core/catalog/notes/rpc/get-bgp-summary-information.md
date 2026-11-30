## Example

`{"device": "<router>", "rpc": "get-bgp-summary-information", "args": {}}`

## Reply fields that matter

- `bgp-information`: `group-count`, `peer-count`, `down-peer-count`.
- `bgp-peer`: `peer-address`, `peer-as`, `peer-state`, `elapsed-time`, `input-messages`, `output-messages`; `bgp-rib/name`.
- Names are from the Junos schema; no BGP runs in the lab.

## Version gotchas

- BGP not configured (lab-verified 2026-11-30; SRX345 25.4R1-S2.3, SRX440 Junos OS Evolved 25.4X300-D40.2-EVO, vSRX): the reply is `<output>BGP is not running</output>`, not an error.
- EX2300-C-12P 23.4R2-S2.1 (lab-verified 2026-11-30): netconf error `command is not valid on the ex2300-c-12p`, BGP is not available on this model. cSRX 26.2R1.7: refused.

## Reference

https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-bgp-summary.html
