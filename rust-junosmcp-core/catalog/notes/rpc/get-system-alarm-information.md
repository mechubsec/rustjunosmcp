## Example

`{"device": "<router>", "rpc": "get-system-alarm-information", "args": {}}`

## Reply fields that matter

- `alarm-summary`: `active-alarm-count` or `no-active-alarms`.
- `alarm-detail`: `alarm-time`, `alarm-class` (Minor/Major), `alarm-description`, `alarm-short-description`, `alarm-type`.

## Version gotchas

- Zero alarms (lab-verified 2026-11-30): EX2300-C-12P 23.4R2-S2.1 and SRX345 25.4R1-S2.3 send an empty `no-active-alarms` element, SRX440 Junos OS Evolved 25.4X300-D40.2-EVO sends `active-alarm-count` = 0. Test both forms.
- vSRX (lab-verified 2026-11-30): 3 system alarms (license, `alarm-type` System) while `get-alarm-information` shows none, the two RPCs cover different alarm sets. cSRX 26.2R1.7: refused.

## Reference

https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-system-alarms.html
