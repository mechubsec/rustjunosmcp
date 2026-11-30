## Example

`{"device": "<router>", "rpc": "get-log", "args": {"filename": "messages"}}`

## Reply fields that matter

- With `filename`: `file-content` (plain log text, whole file, can be large).
- Without it: `output` is an `ls -l` of `/var/log` to discover file names.

## Version gotchas

- EX2300-C-12P 23.4R2-S2.1, SRX440 Junos OS Evolved 25.4X300-D40.2-EVO and cSRX 26.2R1.7 (lab-verified 2026-11-30): all accept `filename` = `messages` and return `file-content`; there is no line-count or match argument, filter the text.

## Reference

https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-log.html
