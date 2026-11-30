## Example

`{"device": "<router>", "rpc": "get-fpc-information", "args": {}}`

## Reply fields that matter

- `fpc`: `slot`, `state` (Online), `temperature`, `cpu-total`, `cpu-1min-avg`, `memory-dram-size`, `memory-heap-utilization`, `memory-buffer-utilization`.

## Version gotchas

- EX2300-C-12P 23.4R2-S2.1 (lab-verified 2026-11-30): full CPU and memory fields. SRX345 25.4R1-S2.3 and vSRX: only `slot`, `state` and the comment `CPU less FPC`; SRX440 Junos OS Evolved 25.4X300-D40.2-EVO: only `slot` and `state`. cSRX 26.2R1.7: refused.

## Reference

https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-chassis-fpc.html
