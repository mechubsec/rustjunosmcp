## Example

`{"device": "<router>", "rpc": "get-route-summary-information", "args": {"table": "inet.0"}}`

## Reply fields that matter

- `router-id`, then per `route-table`: `table-name`, `destination-count`, `total-route-count`, `active-route-count`, `holddown-route-count`, `hidden-route-count`.
- `protocols`: `protocol-name`, `protocol-route-count`, `active-route-count`.

## Version gotchas

- cSRX 26.2R1.7 (lab-verified 2026-11-30): refused (`is refused by cSRX`), the thin CLI has no such command. Same on `get-route-information`.
- SRX440 Junos OS Evolved 25.4X300-D40.2-EVO (lab-verified 2026-11-30): answered from the junos-es catalog with the same shape (warning only).

## Reference

https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-route-summary.html
