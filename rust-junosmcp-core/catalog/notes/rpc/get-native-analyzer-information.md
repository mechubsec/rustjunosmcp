## Example

`{"device": "<router>", "rpc": "get-native-analyzer-information", "args": {"analyzer-name": "<analyzer>"}}`

## Reply fields that matter

- Port-mirroring analyzers (`set forwarding-options analyzer`); element names were not observed, read the reply.

## Version gotchas

- EX2300-C-12P 23.4R2-S2.1 (lab-verified 2026-11-30): with no analyzer configured the reply is empty text, not an error.
- SRX (SRX345 25.4R1-S2.3, SRX440 Junos OS Evolved 25.4X300-D40.2-EVO, vSRX, cSRX): not in the junos-es catalog, the call is rejected.

## Reference

https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-analyzer.html
