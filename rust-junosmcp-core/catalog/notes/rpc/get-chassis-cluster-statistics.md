## Example

`{"device": "<router>", "rpc": "get-chassis-cluster-statistics", "args": {}}`

## Reply fields that matter

- Not observed: no lab device is clustered.

## Version gotchas

- Unclustered SRX345, SRX1600 and vSRX answer `error: L2HA is not enabled` as a NETCONF error (lab-verified 2026-11-30).
- SRX440 25.4X300-D40.2-EVO answers `command is not valid on the srx440`; cSRX 26.2R1.7 is refused by the tool (lab-verified 2026-11-30).

## Reference

https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-chassis-cluster-statistics.html
