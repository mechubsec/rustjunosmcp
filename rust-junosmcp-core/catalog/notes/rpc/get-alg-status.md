## Example

`{"device": "<router>", "rpc": "get-alg-status", "args": {}}`

## Reply fields that matter

- `alg-<name>-status` per ALG, value `enabled` or `disabled`: dns, ftp, h323, mgcp, msrpc, pptp, rsh, rtsp, sccp, sip, sql, sunrpc, talk, tftp, ike-esp-nat, twamp.

## Version gotchas

- Defaults on SRX345 25.4R1-S2.3: rsh, sql, ike-esp-nat and twamp are `disabled`, the rest `enabled` (lab-verified 2026-11-30).

## Reference

https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-security-alg-status.html
