## Example

`{"device": "<router>", "rpc": "get-stp-interface-information", "args": {"interface-name": "ge-0/0/0"}}`

## Reply fields that matter

- `stp-instance/instance-id`, then `stp-interfaces/stp-interface-entry`: `interface-name`, `port-state` (FWD), `port-role` (DESG), `port-cost`, `port-priority`, `designated-bridge-mac`.

## Version gotchas

- EX2300-C-12P 23.4R2-S2.1 (lab-verified 2026-11-30): `interface-name` has no unit (`ge-0/0/0`, not `ge-0/0/0.0`).
- SRX345 25.4R1-S2.3 (lab-verified 2026-11-30): STP off replies `<output>Spanning-tree is not enabled at global level.</output>`.
