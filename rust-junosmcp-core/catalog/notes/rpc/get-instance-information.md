## Example

`{"device": "<router>", "rpc": "get-instance-information", "args": {"instance-name": "master"}}`

## Reply fields that matter

- `instance-core`: `instance-name`, `instance-type` (forwarding, vrf, virtual-router).
- `instance-rib`: `irib-name`, `irib-active-count`, `irib-holddown-count`, `irib-hidden-count`.

## Version gotchas

- EX2300-C-12P 23.4R2-S2.1, SRX345 25.4R1-S2.3, SRX440 Junos OS Evolved 25.4X300-D40.2-EVO and vSRX (lab-verified 2026-11-30): only `master` with `inet.0` unless instances are configured. cSRX 26.2R1.7: refused.

## Reference

https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-route-instance.html
