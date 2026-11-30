## Example

`{"device": "<router>", "rpc": "get-aamw-status", "args": {}}`

## Reply fields that matter

- `aamw-errors` > `aamw-error-string` explains why the service is not available; the connected-state shape was not observed.

## Version gotchas

- `No advanced-anti-malware connection url configured.` on all five lab SRXs without ATP Cloud enrolment (lab-verified 2026-11-30).

## Reference

https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-services-advanced-anti-malware-status.html
