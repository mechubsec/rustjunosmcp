## Example

`{"device": "<router>", "rpc": "get-system-core-dumps", "args": {}}`

## Reply fields that matter

- `directory-list/directory/file-information`: `file-name`, `file-size`, `file-date`, `file-owner`; `total-files`.
- No cores gives `directory-list/output` text instead.

## Version gotchas

- No cores (lab-verified 2026-11-30; EX2300-C-12P 23.4R2-S2.1, SRX345 25.4R1-S2.3, vSRX, cSRX): `directory-list/output` is `/var/crash/*core*: No such file or directory`, not an error.
- SRX440 Junos OS Evolved 25.4X300-D40.2-EVO (lab-verified 2026-11-30): lists `/var/core/re0/...` (two appidd cores on the bench unit), `file-date` is epoch seconds, and the reply is wrapped in `multi-routing-engine-results`.

## Reference

https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-system-core-dumps.html
