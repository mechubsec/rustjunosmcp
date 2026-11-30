## Example

`{"device": "<router>", "rpc": "get-temperature-threshold-information", "args": {}}`

## Reply fields that matter

- `temperature-threshold`: `name`, `yellow-alarm`, `red-alarm`, `fire-shutdown`, `fan-normal-speed`, `fan-high-speed`, `bad-fan-yellow-alarm`, `bad-fan-red-alarm`.

## Version gotchas

- EX2300-C-12P 23.4R2-S2.1 (lab-verified 2026-11-30): one row per sensor with fan fields `N/A` (fanless); SRX440 Junos OS Evolved 25.4X300-D40.2-EVO: fan fields are `na`; SRX345 25.4R1-S2.3: one `Chassis default` row. cSRX 26.2R1.7: refused.

## Reference

https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-chassis-temperature-thresholds.html
