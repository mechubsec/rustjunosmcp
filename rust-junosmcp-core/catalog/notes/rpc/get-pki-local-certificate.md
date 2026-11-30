## Example

`{"device": "<router>", "rpc": "get-pki-local-certificate", "args": {}}`

## Reply fields that matter

- `pkid-x509-certificate-information`: `identifier`, `issue-info` (`recipient`, `issued-by`), `validity` (`not-before`, `not-after`), `public-key-algorithm`, `public-key-length`.

## Version gotchas

- Dates print as `MM-D-YYYY HH:MM UTC` with a space-padded day, for example `06- 1-2026 00:00 UTC` (SRX345 25.4R1-S2.3, lab-verified 2026-11-30).

## Reference

https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-security-pki-local-certificate.html
