## Example

`{"device": "<router>", "rpc": "get-idp-security-package-information", "args": {}}`

## Reply fields that matter

- `security-package-version`, `detector-version`, `policy-template-version`, `security-package-rollback-version`, `security-package-rollback-detector-version`.

## Version gotchas

- With no package installed the fields read `N/A` or `N/A(N/A)` (SRX345 25.4R1-S2.3, lab-verified 2026-11-30).

## Reference

https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-security-idp-security-package-version.html
