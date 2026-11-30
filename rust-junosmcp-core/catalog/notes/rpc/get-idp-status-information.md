## Example

`{"device": "<router>", "rpc": "get-idp-status-information", "args": {}}`

## Reply fields that matter

- `idp-status`, `idp-uptime` > `date-time`/`time-length`, `idp-packets-per-second`, `idp-kbits-per-second`, `idp-latency`, `idp-session-count`, `idp-policy-name`.
- Per-protocol flow counts: `current-tcp-flow-count`, `maximum-tcp-flow-count`, and the udp/icmp/other equivalents.

## Version gotchas

- SRX440 EVO and cSRX 26.2R1.7 add `pic-name` to the reply (lab-verified 2026-11-30).

## Reference

https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-security-idp-status.html
