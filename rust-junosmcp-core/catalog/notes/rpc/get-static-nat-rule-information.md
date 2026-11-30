## Example

`{"device": "<router>", "rpc": "get-static-nat-rule-information", "args": {"all": true}}`

## Reply fields that matter

- `static-nat-rule-information`: `total-static-nat-rules`, `total-rules`, `total-static-nat-rule-ref-addr-num` (`-v4`/`-v6`).

## Version gotchas

- Fails with `missing mandatory argument: <rule-name> or 'all'` unless `rule-name` or `all` is passed (all five lab SRXs, lab-verified 2026-11-30).

## Reference

https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-security-nat-static-rule.html
