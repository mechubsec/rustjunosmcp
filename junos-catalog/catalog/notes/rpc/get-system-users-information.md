## Example

`{"device": "<router>", "rpc": "get-system-users-information", "args": {}}`

## Reply fields that matter

- `uptime-information`: `date-time`, `up-time`, `active-user-count`, `load-average-1`, `load-average-5`, `load-average-15`.
- `user-table/user-entry`: `user`, `tty`, `from`, `login-time`, `idle-time`, `command`.

## Version gotchas

- EX2300-C-12P 23.4R2-S2.1 (lab-verified 2026-11-30): wrapped in `multi-routing-engine-results`.
- SRX440 Junos OS Evolved 25.4X300-D40.2-EVO: `date-time` is 24-hour and the reply adds `web-management-users`. cSRX 26.2R1.7: refused.

## Reference

https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-system-users.html
