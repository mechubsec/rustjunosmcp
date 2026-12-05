## Example

`{"device": "<router>", "rpc": "get-poe-interface-information", "args": {}}`

## Reply fields that matter

- `poe/interface-information`: `interface-name`, `interface-enabled`, `interface-status` (OFF/ON), `interface-power-limit`, `interface-power`, `interface-priority`, `interface-class`.

## Version gotchas

- EX2300-C-12P 23.4R2-S2.1 (lab-verified 2026-11-30): `interface-name` is not an accepted argument (validation lists the accepted ones); fetch all ports and filter the reply.
- SRX345 25.4R1-S2.3 and vSRX (lab-verified 2026-11-30): netconf `syntax error`; SRX440 Junos OS Evolved 25.4X300-D40.2-EVO: `the chassis-control subsystem is not running`; cSRX 26.2R1.7: refused.

## Reference

https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-poe-interface.html
