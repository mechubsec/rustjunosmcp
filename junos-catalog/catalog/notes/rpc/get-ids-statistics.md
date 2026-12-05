## Example

`{"device": "<router>", "rpc": "get-ids-statistics", "args": {"zone": "untrust"}}`

## Reply fields that matter

- `ids-statistics` children are one counter each: `ids-statistics-icmp-flood`, `-udp-flood`, `-syn-flood`, `-tcp-port-scan`, `-address-sweep`, `-ip-spoofing`, `-land`, `-ping-of-death`, `-tear-drop`.

## Version gotchas

- Needs `zone` or `interface` (`missing mandatory argument`); the cSRX error names only `zone` (lab-verified 2026-11-30).
- SRX440 25.4X300-D40.2-EVO adds `ids-statistics-syn-flood-attk`; SRX345 and SRX1600 do not (lab-verified 2026-11-30).

## Reference

https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-security-screen-statistics.html
