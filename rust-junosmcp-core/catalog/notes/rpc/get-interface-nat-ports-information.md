## Example

`{"device": "<router>", "rpc": "get-interface-nat-ports-information", "args": {}}`

## Reply fields that matter

- `interface-nat-ports-entry` per `pool-index`: `total-ports`, `single-ports-allocated`, `single-ports-available`, `twin-ports-allocated`, `twin-ports-available`.

## Version gotchas

- Reply size varies a lot by model: about 11 KB on SRX345 and 22 KB on SRX1600 even when idle (lab-verified 2026-11-30); cap with `max_lines`.

## Reference

https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-security-nat-interface-nat-ports.html
