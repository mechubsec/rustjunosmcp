## Example

`{"device": "<router>", "rpc": "get-spu-monitoring-information", "args": {"fpc-slot": "0"}}`

## Reply fields that matter

- `spu-utilization-statistics`: `fpc-number`, `pic-number`, `spu-cpu-utilization`, `spu-memory-utilization`, `spu-current-flow-session`, `spu-max-flow-session`, `session-cps`.

## Version gotchas

- Needs `fpc-slot` (`missing mandatory argument: fpc-slot`).
- cSRX answers `command is not valid on the csrx`; SRX440 EVO also returns `spu-current-cp-session` and `spu-max-cp-session` (lab-verified 2026-11-30).

## Reference

https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-security-monitoring.html
