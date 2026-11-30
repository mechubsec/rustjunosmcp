## Example

`{"device": "<router>", "rpc": "get-chassis-cluster-information", "args": {}}`

## Reply fields that matter

- Not observed: no lab device is clustered. Use `get-chassis-cluster-status` for cluster state.

## Version gotchas

- On a device without chassis cluster the reply is an `xnm:error` element (`<message>error: Chassis cluster is not enabled</message>`), not a NETCONF error (SRX345 25.4R1-S2.3, SRX1600 25.4R1.12, vSRX 26.2R1.7; lab-verified 2026-11-30).
- SRX440 25.4X300-D40.2-EVO answers `command is not valid on the srx440`; cSRX 26.2R1.7 is refused by the tool (lab-verified 2026-11-30).

## Reference

https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-chassis-cluster-information.html
