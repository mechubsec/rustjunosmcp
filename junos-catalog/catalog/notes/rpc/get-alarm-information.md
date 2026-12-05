## Example

`{"device": "<router>", "rpc": "get-alarm-information", "args": {}}`

## Reply fields that matter

- `alarm-summary`: `active-alarm-count` or `no-active-alarms`; `alarm-detail` rows as in `get-system-alarm-information`.

## Version gotchas

- Zero alarms (lab-verified 2026-11-30): EX2300-C-12P 23.4R2-S2.1, SRX345 25.4R1-S2.3 and vSRX send an empty `no-active-alarms` element, SRX440 Junos OS Evolved 25.4X300-D40.2-EVO sends `active-alarm-count` = 0.
- This is `show chassis alarms`; vSRX (lab-verified 2026-11-30) shows none here while `get-system-alarm-information` shows 3. Call both. cSRX 26.2R1.7: refused.

## Reference

https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-chassis-alarms.html
