## Example

`{"device": "<router>", "rpc": "get-lldp-statistics-information", "args": {}}`

## Reply fields that matter

- `lldp-interface-statistics`: `lldp-statistics-interface-name`, `lldp-receive-packet-count`, `lldp-transmit-packet-count`, `lldp-receive-packet-error-count`, `lldp-receive-tlv-discard-count`.

## Version gotchas

- SRX345 25.4R1-S2.3 (lab-verified 2026-11-30): empty `lldp-statistics` when LLDP is disabled.
- SRX440 Junos OS Evolved 25.4X300-D40.2-EVO (lab-verified 2026-11-30): netconf error `the l2cpd-service subsystem is not running`. cSRX 26.2R1.7: refused.

## Reference

https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-lldp-statistics.html
