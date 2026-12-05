## Example

`{"device": "<router>", "rpc": "get-system-information", "args": {}}`

## Reply fields that matter

- `system-information`: `host-name`, `hardware-model`, `os-name`, `os-version`, `serial-number`, `configured-host-name`.

## Version gotchas

- SRX440 Junos OS Evolved 25.4X300-D40.2-EVO (lab-verified 2026-11-30): `os-name` is `junos-es` and `os-version` `25.4X300-D40.2-EVO`; the `-EVO` suffix is the only Evolved marker.
- cSRX 26.2R1.7: accepted, adds `flavor` (`large`), `hardware-model` `csrx`; EX2300-C-12P 23.4R2-S2.1 `os-name` is `junos`.

## Reference

https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-system-information.html
