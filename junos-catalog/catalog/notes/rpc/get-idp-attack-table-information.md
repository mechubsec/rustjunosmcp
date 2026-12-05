## Example

`{"device": "<router>", "rpc": "get-idp-attack-table-information", "args": {}}`

## Reply fields that matter

- Attack signature entries; not observed (no IDP package on any lab device).

## Version gotchas

- Returned a zero-byte reply on SRX345, SRX1600, SRX440 EVO, vSRX and cSRX with no IDP package installed (lab-verified 2026-11-30).

## Reference

https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-security-idp-attack-table.html
