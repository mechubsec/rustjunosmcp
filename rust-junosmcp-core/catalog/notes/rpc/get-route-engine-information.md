## Example

`{"device": "<router>", "rpc": "get-route-engine-information", "args": {}}`

## Reply fields that matter

- `route-engine`: `status`, `temperature`, `cpu-temperature`, `cpu-user`, `cpu-idle`, `up-time`, `last-reboot-reason`, `model`, `load-average-one`, `load-average-five`, `load-average-fifteen`.
- Memory: `memory-dram-size`, `memory-buffer-utilization` (EX), or `memory-system-total-util`, `memory-control-plane-util`, `memory-data-plane-util` (SRX).

## Version gotchas

- SRX345 25.4R1-S2.3 and vSRX (lab-verified 2026-11-30): no `slot` or `mastership-state`, memory is the three `*-util` fields. EX2300-C-12P 23.4R2-S2.1: `mastership-state` is lowercase `master`; SRX440 Junos OS Evolved 25.4X300-D40.2-EVO: `Master`, plus per-core `cpu-user1`... fields.
- vSRX: `status` is `Testing`. cSRX 26.2R1.7: refused.

## Reference

https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-chassis-routing-engine.html
