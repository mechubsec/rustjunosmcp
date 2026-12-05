## Example

`{"device": "<router>", "rpc": "get-source-nat-rule-sets-information", "args": {"all": true}}`

## Reply fields that matter

- `total-source-nat-rules`; per `source-nat-rule-entry`: `rule-name`, `rule-set-name`, `rule-from-context-name`, `rule-to-context-name`, `source-nat-rule-action`.
- `source-nat-rule-hits-entry`: `rule-translation-hits`, `succ-hits`, `concurrent-hits`; `persistent-nat-type` when set.

## Version gotchas

- Fails with `missing mandatory argument: <rule-name> or 'all'` unless `rule-name` or `all` is passed (all five lab SRXs, lab-verified 2026-11-30).

## Reference

https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-security-nat-source-rule.html
