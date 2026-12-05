## Example

`{"device": "<router>", "rpc": "get-system-storage", "args": {}}`

## Reply fields that matter

- `system-storage-information/filesystem`: `filesystem-name`, `total-blocks`, `used-blocks`, `available-blocks`, `used-percent`, `mounted-on`.

## Version gotchas

- EX2300-C-12P 23.4R2-S2.1 and SRX440 Junos OS Evolved 25.4X300-D40.2-EVO (lab-verified 2026-11-30): wrapped in `multi-routing-engine-results/multi-routing-engine-item` (`re-name`); SRX345 25.4R1-S2.3, vSRX and cSRX are not.
- SRX440 Junos OS Evolved 25.4X300-D40.2-EVO: first filesystem is `/dev/root` on `/run/initramfs` at 100% used, is the initramfs; check the other filesystems before alerting. cSRX 26.2R1.7: accepted (`overlay`).

## Reference

https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-system-storage.html
