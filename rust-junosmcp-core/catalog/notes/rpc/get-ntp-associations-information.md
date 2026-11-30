## Example

`{"device": "<router>", "rpc": "get-ntp-associations-information", "args": {}}`

## Reply fields that matter

- Plain text in `output`, one line per peer; there are no per-peer elements. `no-resolve` is the only argument.

## Version gotchas

- NTP not configured (lab-verified 2026-11-30; EX2300-C-12P 23.4R2-S2.1, SRX345 25.4R1-S2.3, vSRX): `output` is `localhost: timed out, nothing received`, not an error.
- SRX440 Junos OS Evolved 25.4X300-D40.2-EVO (lab-verified 2026-11-30): netconf error `invalid xml tag (/usr/sbin/ntpq: read: Connection refused)`. cSRX 26.2R1.7: refused.

## Reference

https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-ntp-associations.html
