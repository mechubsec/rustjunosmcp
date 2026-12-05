## Example

`{"device": "<router>", "rpc": "get-power-usage-information", "args": {}}`

## Reply fields that matter

- Not observable in the lab; use `get-environment-information` for power-supply status.

## Version gotchas

- EX2300-C-12P 23.4R2-S2.1, SRX345 25.4R1-S2.3, SRX440 Junos OS Evolved 25.4X300-D40.2-EVO and vSRX (lab-verified 2026-11-30): netconf `syntax error`, the command is not available on these models. cSRX 26.2R1.7: refused.

## Reference

https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-chassis-power.html
