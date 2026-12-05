## Example

`{"device": "<router>", "rpc": "get-vrrp-information", "args": {}}`

## Reply fields that matter

- No VRRP groups were configured in the lab, so element names were not observed; read the reply.

## Version gotchas

- No VRRP (lab-verified 2026-11-30; EX2300-C-12P 23.4R2-S2.1, SRX345 25.4R1-S2.3, SRX440 Junos OS Evolved 25.4X300-D40.2-EVO): completely empty reply, not an error. cSRX 26.2R1.7: refused.

## Reference

https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-vrrp.html
