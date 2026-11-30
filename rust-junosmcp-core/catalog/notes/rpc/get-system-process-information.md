## Example

`{"device": "<router>", "rpc": "get-system-process-information", "args": {}}`

## Reply fields that matter

- `process-information/process`: `pid`, `terminal-name`, `state`, `cpu-time`, `command`.

## Version gotchas

- EX2300-C-12P 23.4R2-S2.1 and SRX440 Junos OS Evolved 25.4X300-D40.2-EVO (lab-verified 2026-11-30): wrapped in `multi-routing-engine-results/multi-routing-engine-item`; SRX345 25.4R1-S2.3 and vSRX are not.
- SRX440 Junos OS Evolved 25.4X300-D40.2-EVO: `re-name` comes back as the literal `b're0'`, not `re0`. Large reply, filter on `command`. cSRX 26.2R1.7: refused.

## Reference

https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-system-processes.html
