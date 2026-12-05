## Example

`{"device": "<router>", "rpc": "get-lldp-information-detail", "args": {}}`

## Reply fields that matter

- Global and per-port LLDP state, not neighbors (use `get-lldp-neighbors-information` for those).
- `lldp-global-status`, `lldp-advertisement-interval`, `lldp-hold-time-interval`, `lldp-med-global-status`.
- `lldp-interface-information`: `lldp-interface-name`, `lldp-interface-status`, `lldp-interface-neighbor-count`; `lldp-exported-vlan-information`: `lldp-vlan-interface-name`, `lldp-vlan-tag`, `lldp-vlan-name`.

## Version gotchas

- SRX345 25.4R1-S2.3 (lab-verified 2026-11-30): LLDP off gives `lldp-global-status` Disabled and no `lldp-interface-information`.
- SRX440 Junos OS Evolved 25.4X300-D40.2-EVO (lab-verified 2026-11-30): netconf error `the l2cpd-service subsystem is not running`.
