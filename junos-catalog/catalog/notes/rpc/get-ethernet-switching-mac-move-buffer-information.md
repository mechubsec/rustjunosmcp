## Example

`{"device": "<router>", "rpc": "get-ethernet-switching-mac-move-buffer-information", "args": {}}`

## Reply fields that matter

- `l2ald-mac-move-buffer` holds one entry per recorded MAC move; element names were not observed.

## Version gotchas

- EX2300-C-12P 23.4R2-S2.1 (lab-verified 2026-11-30): with no moves the reply is an empty `l2ald-mac-move-buffer` element.
- SRX (SRX345 25.4R1-S2.3, SRX440 Junos OS Evolved 25.4X300-D40.2-EVO, vSRX, cSRX): not in the junos-es catalog, the call is rejected.
