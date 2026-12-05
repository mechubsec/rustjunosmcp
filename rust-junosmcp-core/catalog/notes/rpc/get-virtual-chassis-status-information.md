## Example

`{"device": "<router>", "rpc": "get-virtual-chassis-status-information", "args": {}}`

## Reply fields that matter

- `virtual-chassis-id-information`: `virtual-chassis-id`, `virtual-chassis-mode`.
- `member-list/member`: `member-id`, `member-status` (Prsnt), `member-role`, `member-model`, `member-serial-number`, `member-priority`, `neighbor-list`.

## Version gotchas

- EX2300-C-12P 23.4R2-S2.1 (lab-verified 2026-11-30): a standalone switch still replies `virtual-chassis-mode` Enabled with one member (id 0), so do not read the reply as proof of a stack. `member-role` is `Master*` with a trailing asterisk; strip it before comparing.
- SRX (SRX345 25.4R1-S2.3, SRX440 Junos OS Evolved 25.4X300-D40.2-EVO, vSRX, cSRX): not in the junos-es catalog, the call is rejected.

## Reference

https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-virtual-chassis.html
