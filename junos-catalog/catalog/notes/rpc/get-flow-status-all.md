## Example

`{"device": "<router>", "rpc": "get-flow-status-all", "args": {}}`

## Reply fields that matter

- `flow-status-all`: `flow-forwarding-mode-inet`/`-inet6`/`-mpls`/`-iso`, `flow-tap-mode`, `flow-policy-default-profile`, `flow-selective-session-sync`, `flow-trace-status`.
- `flow-session-distribution`/`mode`, `flow-packet-ordering`/`ordering-mode`, `flow-power-mode`/`power-mode-status`.

## Version gotchas

- vSRX 26.2R1.7 adds `flow-enhanced-services-mode`; the SRX345, SRX1600, SRX440 EVO and cSRX replies lack it (lab-verified 2026-11-30).

## Reference

https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-security-flow-status.html
