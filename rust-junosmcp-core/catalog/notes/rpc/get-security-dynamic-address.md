## Example

`{"device": "<router>", "rpc": "get-security-dynamic-address", "args": {"instance": "default"}}`

## Reply fields that matter

- `da-inst-name`, `da-total-count`, and `da-ip-entry-foot`. Per-address entries not observed (no feeds configured).
- `instance`: `default`, `geoip` or `advanced-anti-malware`. `category-name`: `IPFilter`, `GeoIP`, `CC`, `JWAS`, `Blacklist`, `Whitelist`, `Infected-Hosts` or `SecProfiling`.

## Version gotchas

- `category-name` `all` fails with `[OperationFailed] invalid value`; omit it to list every category (all five lab SRXs, lab-verified 2026-11-30).

## Reference

https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-security-dynamic-address.html
