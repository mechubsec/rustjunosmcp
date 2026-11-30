## Example

`{"device": "<router>", "rpc": "get-ethernet-switching-interface-details", "args": {"interface-name": "ge-0/0/0"}}`

## Reply fields that matter

- `l2ng-l2ald-iff-interface-entry`: `l2iff-interface-name`, `l2iff-interface-vlan-name`, `l2iff-interface-vlan-id`, `l2iff-interface-vlan-member-tagness`, `l2iff-interface-mac-limit`, `l2iff-interface-vlan-member-stp-state`.

## Version gotchas

- EX2300-C-12P 23.4R2-S2.1 (lab-verified 2026-11-30): entries nest. The outer entry carries `l2iff-interface-rtt-name` (`default-switch`), inner entries are per interface (`l2iff-interface-name` set) or per VLAN (name empty, `l2iff-interface-vlan-name` and `-vlan-id` set); do not assume a flat list.
- SRX345 25.4R1-S2.3 (lab-verified 2026-11-30): empty root element; cSRX 26.2R1.7: refused.
