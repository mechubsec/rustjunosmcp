## Example

`{"device": "<router>", "rpc": "get-environment-information", "args": {}}`

## Reply fields that matter

- `environment-item`: `name`, `class` (Temp, Power, Fans), `status`, `temperature`, `comment`.

## Version gotchas

- vSRX (lab-verified 2026-11-30): the `Routing Engine` Temp item has `status` Testing. EX2300-C-12P 23.4R2-S2.1: first item is `FPC 0 Power Supply 0`.
- SRX440 Junos OS Evolved 25.4X300-D40.2-EVO: sensors named `FPC 0 MAC1` etc. cSRX 26.2R1.7: refused.

## Reference

https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-chassis-environment.html
