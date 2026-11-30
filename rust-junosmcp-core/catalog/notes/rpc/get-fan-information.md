## Example

`{"device": "<router>", "rpc": "get-fan-information", "args": {}}`

## Reply fields that matter

- `fan-information-rpm-item`: `name`, `status`, `rpm`, `comment`.

## Version gotchas

- SRX345 25.4R1-S2.3 (lab-verified 2026-11-30): works (`SRX345 Chassis fan 0`).
- EX2300-C-12P 23.4R2-S2.1 (fanless), SRX440 Junos OS Evolved 25.4X300-D40.2-EVO and vSRX (lab-verified 2026-11-30): netconf error `command is not valid on the <model>`. cSRX 26.2R1.7: refused. Treat the error as no fans, not a fault.

## Reference

https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-chassis-fan.html
