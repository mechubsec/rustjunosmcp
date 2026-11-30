## Example

`{"device": "<router>", "rpc": "get-global-firewall-policies", "args": {}}`

## Reply fields that matter

- `security-policies` root; empty when no global policy is configured. Populated shape not observed.

## Version gotchas

- Empty `security-policies` root on all five lab SRXs without global policies (lab-verified 2026-11-30).

## Reference

https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-security-policies.html
