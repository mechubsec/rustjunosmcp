## Example

`{"device": "<router>", "rpc": "get-performance-spu-information", "args": {}}`

## Reply fields that matter

- `performance-spu-statistics`: `fpc-number`, `pic-number`, then `performance-spu-info-sec-colN`/`-usage-colN` pairs (N = 1 to 6).

## Reference

https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-security-monitoring-performance-spu.html
