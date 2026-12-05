## Example

`{"device": "<router>", "rpc": "get-idp-policy-template-information", "args": {}}`

## Reply fields that matter

- Template list; not observed (no IDP package on any lab device).

## Version gotchas

- Fails with `[OperationFailed] "No policy template is present"` on SRX345, SRX1600, SRX440 EVO, vSRX and cSRX when no package is installed (lab-verified 2026-11-30).

## Reference

https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-security-idp-policy-templates-list.html
