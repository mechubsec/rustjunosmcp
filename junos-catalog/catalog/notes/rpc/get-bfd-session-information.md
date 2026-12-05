## Example

`{"device": "<router>", "rpc": "get-bfd-session-information", "args": {}}`

## Reply fields that matter

- `bfd-session-information`: `sessions`, `clients`, `cumulative-transmission-rate`, `cumulative-reception-rate`; per-session rows are `bfd-session`.

## Version gotchas

- cSRX 26.2R1.7: refused (lab-verified 2026-11-30).

## Reference

https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-bfd-session.html
