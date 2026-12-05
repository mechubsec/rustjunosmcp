## Example

`{"device": "<router>", "rpc": "get-interface-optics-diagnostics-information", "args": {"interface-name": "ge-0/0/0"}}`

## Reply fields that matter

- `physical-interface/name` with an `optics-diagnostics` child per port that has DOM.

## Version gotchas

- EX2300-C-12P 23.4R2-S2.1 (ge-0/0/0, ge-0/0/12), SRX345 25.4R1-S2.3 (ge-0/0/8, SFP-T) and vSRX (lab-verified 2026-11-30): empty `interface-information` for copper or non-DOM ports, not an error.
- SRX440 Junos OS Evolved 25.4X300-D40.2-EVO (lab-verified 2026-11-30): every port returns `optics-diagnostics/optic-diagnostics-not-available` = `Not supported`. cSRX 26.2R1.7: refused.

## Reference

https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-interfaces-diagnostics-optics.html
