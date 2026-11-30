## Example

`{"device": "<router>", "rpc": "get-anti-virus-status", "args": {}}`

## Reply fields that matter

- `anti-virus-status` > `anti-virus-scan-engine-type`; the value is `no-config` when anti-virus is not configured.

## Reference

https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-security-utm-anti-virus-status.html
