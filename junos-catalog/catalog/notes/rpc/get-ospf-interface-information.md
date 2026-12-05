## Example

`{"device": "<router>", "rpc": "get-ospf-interface-information", "args": {}}`

## Reply fields that matter

- `ospf-interface`: `interface-name`, `ospf-interface-state` (DR/BDR/DRother/PtToPt), `ospf-area`, `neighbor-count`, `dr-id`, `bdr-id`.
- Names are from the Junos schema; no OSPF runs in the lab.

## Version gotchas

- OSPF not configured (lab-verified 2026-11-30; EX2300-C-12P 23.4R2-S2.1, SRX345 25.4R1-S2.3, SRX440 Junos OS Evolved 25.4X300-D40.2-EVO, vSRX): the reply is `<output>OSPF instance is not running</output>`, not an error. cSRX 26.2R1.7: refused.

## Reference

https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-ospf-interface.html
