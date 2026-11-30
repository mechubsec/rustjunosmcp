## Example

`{"device": "<router>", "rpc": "get-ike-security-associations-information", "args": {"level": "detail"}}`

## Reply fields that matter

- Brief (SRX345/1600/440): `ike-sa-index`, `ike-sa-state`, `ike-sa-remote-address`, `ike-sa-exchange-type`, `ike-sa-initiator-cookie`.
- Detail adds `ike-gw-name`, `ike-sa-role`, `ike-sa-local-address`, `ike-sa-lifetime`, `ike-sa-algorithms`, `ike-sa-traffic-statistics`, `ike-sa-phase2-information`.

## Version gotchas

- Detail on SRX1600 25.4R1.12 and SRX440 EVO adds `ike-sa-local-gateway-interface`, `ike-sa-routing-instance`, `ike-ppk-profile`, `ike-ipsec-sa-tunnel-ids`, `ikev2-ipsec-sa-rekey-stats`; SRX345 25.4R1-S2.3 lacks them (lab-verified 2026-11-30).
- With no SAs the reply is an empty root element.

## Reference

https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-security-ike-security-associations.html
