## Example

`{"device": "<router>", "rpc": "get-system-memory-information", "args": {}}`

## Reply fields that matter

- `system-memory-summary-information`: `system-memory-total`, `system-memory-free`, `system-memory-active`, `system-memory-inactive`, `system-memory-wired`, each with a `-percent` twin.

## Version gotchas

- EX2300-C-12P 23.4R2-S2.1 and SRX440 Junos OS Evolved 25.4X300-D40.2-EVO (lab-verified 2026-11-30): wrapped in `multi-routing-engine-results`; SRX345 25.4R1-S2.3 is not.
- SRX440 Junos OS Evolved 25.4X300-D40.2-EVO: `system-memory-used` is 98% and `-free` 1% on a healthy unit; SRX345 25.4R1-S2.3 `-wired` is 90%. Judge memory by `get-route-engine-information` utilisation. cSRX 26.2R1.7: refused.

## Reference

https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-system-memory.html
