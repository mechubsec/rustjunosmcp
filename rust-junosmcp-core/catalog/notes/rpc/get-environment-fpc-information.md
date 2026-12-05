## Example

`{"device": "<router>", "rpc": "get-environment-fpc-information", "args": {}}`

## Reply fields that matter

- `environment-component-item`: `name`, `state`, `temperature-reading/temperature-name`, `temperature-reading/temperature`.

## Version gotchas

- EX2300-C-12P 23.4R2-S2.1 (lab-verified 2026-11-30): answered. SRX345 25.4R1-S2.3 and SRX440 Junos OS Evolved 25.4X300-D40.2-EVO: netconf error `command is not valid on the <model>`; use `get-environment-information` there. cSRX 26.2R1.7: refused.

## Reference

https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-chassis-environment-fpc.html
