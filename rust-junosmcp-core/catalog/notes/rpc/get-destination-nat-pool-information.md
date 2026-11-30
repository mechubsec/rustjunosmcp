## Example

`{"device": "<router>", "rpc": "get-destination-nat-pool-information", "args": {"all": true}}`

## Reply fields that matter

- `destination-nat-pool-information`: `total-destination-nat-pool-number`, `total-pools`.

## Version gotchas

- Fails with `missing mandatory argument: <pool-name> or 'all'` unless `pool-name` or `all` is passed (all five lab SRXs, lab-verified 2026-11-30).

## Reference

https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-security-nat-destination-pool.html
