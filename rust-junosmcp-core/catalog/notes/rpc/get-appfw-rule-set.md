## Example

`{"device": "<router>", "rpc": "get-appfw-rule-set", "args": {"all": true}}`

## Reply fields that matter

- `application-firewall` > `rule-set-info`; empty when no rule set is configured; entry shape not observed.

## Version gotchas

- Fails with `missing mandatory argument: <rule-set-name> or 'all'` unless `rule-set-name` or `all` is passed (all five lab SRXs, lab-verified 2026-11-30).
