## Example

`{"device": "<router>", "rpc": "get-idp-counters-ips", "args": {}}`

## Reply fields that matter

- `idp-counter-statistics`: repeating `name`/`value` pairs (for example `TCP fast path`, `Layer-4 anomalies`). Match on `name`.

## Reference

https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-security-idp-counters-ips.html
