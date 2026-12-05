## Example

`{"device": "<router>", "rpc": "get-zones-information", "args": {"type": "security"}}`

## Reply fields that matter

- `zones-security`: `zones-security-zonename`, `zone-id`, `zones-security-interfaces-bound`, `zones-security-interface-name` (repeats), `zones-security-screen`, `zones-security-policy-configurable`, `zones-security-send-reset`.
- `type` is `functional` or `security`; `level` is `terse` or `detail`.

## Version gotchas

- `zones-security-screen` appears only for zones with a screen applied.

## Reference

https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-security-zones.html
