## Example

`{"device": "<router>", "rpc": "get-chassis-inventory", "args": {}}`

## Reply fields that matter

- `chassis`: `name`, `serial-number`, `description`, `model-number`.
- `chassis-module` > `chassis-sub-module` > `chassis-sub-sub-module` (optics, `Xcvr n`): `name`, `part-number`, `serial-number`, `description`, `version`.

## Version gotchas

- EX2300-C-12P 23.4R2-S2.1 (lab-verified 2026-11-30): the first module is `Pseudo CB 0`, not a Routing Engine. cSRX and vSRX report a `Midplane` with `PIC 0` (DPDK GE); cSRX 26.2R1.7 serial is the hostname, vSRX serial is a hex id.

## Reference

https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-chassis-hardware.html
