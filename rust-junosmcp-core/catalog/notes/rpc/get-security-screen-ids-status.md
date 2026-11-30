## Example

`{"device": "<router>", "rpc": "get-security-screen-ids-status", "args": {"screen-name": "untrust-screen"}}`

## Reply fields that matter

- `show-ids-status`: `ids-description`, header pairs `ids-status-header-name`/`-value`, then `ids-status-name`/`-value` per option.

## Version gotchas

- Needs `screen-name` (`missing mandatory argument: screen-name`); an unknown name returns `screen doesn't exist` (cSRX 26.2R1.7, lab-verified 2026-11-30).

## Reference

https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-security-screen-ids-option.html
