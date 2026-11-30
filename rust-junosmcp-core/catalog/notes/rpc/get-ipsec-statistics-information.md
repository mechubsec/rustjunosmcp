## Example

`{"device": "<router>", "rpc": "get-ipsec-statistics-information", "args": {}}`

## Reply fields that matter

- `esp-statistics`: `esp-encrypted-bytes`, `esp-decrypted-bytes`, `esp-encrypted-packets`, `esp-decrypted-packets`; `ah-statistics`.
- `error-statistics`: `replay-errors`, `esp-authentication-failures`, `esp-decryption-failures`, `bad-headers`, `bad-trailers`.

## Version gotchas

- SRX1600 25.4R1.12, SRX440 EVO and cSRX 26.2R1.7 also report `invalid-spi-errors`, `ts-check-fail-errors`, `exceeds-tunnel-mtu`, `discard-errors`; SRX345 25.4R1-S2.3 and vSRX 26.2R1.7 do not (lab-verified 2026-11-30).

## Reference

https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-security-ipsec-statistics.html
