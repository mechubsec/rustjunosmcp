## Example

`{"device": "<router>", "rpc": "get-security-log-information", "args": {}}`

## Reply fields that matter

- `security-logs-disabled` when event-mode logging is off; log entry shape not observed.

## Version gotchas

- `security-logs-disabled` on SRX345 and SRX1600; cSRX 26.2R1.7 is refused by the tool (lab-verified 2026-11-30).

## Reference

https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-security-log.html
