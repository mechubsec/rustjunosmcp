## Example

`{"device": "<router>", "rpc": "get-appid-package-version", "args": {}}`

## Reply fields that matter

- `version-detail` (for example `3963 (Minor)`) and `release-date`.

## Version gotchas

- With no signature package installed `version-detail` is `0` and `release-date` is empty (SRX1600, vSRX, cSRX; lab-verified 2026-11-30).

## Reference

https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-services-application-identification-version.html
