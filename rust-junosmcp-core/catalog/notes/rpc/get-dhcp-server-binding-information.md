## Example

`{"device": "<router>", "rpc": "get-dhcp-server-binding-information", "args": {}}`

## Reply fields that matter

- `dhcp-binding`: `ip-address`, `mac-address`, `binding-state`, `lease-expires`; names are from the Junos schema, the lab has no bindings.

## Version gotchas

- No bindings (lab-verified 2026-11-30): EX2300-C-12P 23.4R2-S2.1 returns an empty `dhcp-server-binding-information`; SRX345 25.4R1-S2.3, SRX440 Junos OS Evolved 25.4X300-D40.2-EVO and vSRX return a completely empty reply. cSRX 26.2R1.7: refused.

## Reference

https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-system-services-dhcp-binding.html
