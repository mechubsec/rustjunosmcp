## Example

`{"device": "<router>", "rpc": "get-security-alarm-information", "args": {}}`

## Reply fields that matter

- `security-alarms-disabled` when alarms are not enabled; alarm entry shape not observed.

## Version gotchas

- SRX440 EVO answers `command is not valid on the srx440`; cSRX 26.2R1.7 is refused by the tool (lab-verified 2026-11-30).

## Reference

https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-security-alarms.html
