## Example

`{"device": "<router>", "rpc": "get-application-id-status-information", "args": {}}`

## Reply fields that matter

- `appid-module-status` > `status`: repeating `status-name`/`status-value` pairs (Status, session counts, Max TCP session, plugin flags, statistics interval).

## Version gotchas

- SRX440 EVO nests the pairs under an extra `pic` element; SRX345, SRX1600, vSRX and cSRX do not (lab-verified 2026-11-30).

## Reference

https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-services-application-identification-status.html
