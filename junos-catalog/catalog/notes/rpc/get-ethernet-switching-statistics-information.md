## Example

`{"device": "<router>", "rpc": "get-ethernet-switching-statistics-information", "args": {"vlan-name": "<vlan>"}}`

## Reply fields that matter

- `l2ng-vlan-statistics-information/interface-statistics`: `interface/interface-name`, `l2ng-l2bd-vlan-id`, `num-mac-count`, `mac-limit`, `multicast-packets`, `flooded-packets`.

## Version gotchas

- SRX345 25.4R1-S2.3 (lab-verified 2026-11-30): empty reply. SRX440 Junos OS Evolved 25.4X300-D40.2-EVO: netconf error `the l2-learning subsystem is not running`. cSRX 26.2R1.7: refused.
