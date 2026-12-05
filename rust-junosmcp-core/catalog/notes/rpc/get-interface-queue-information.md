## Example

`{"device": "<router>", "rpc": "get-interface-queue-information", "args": {"interface-name": "ge-0/0/0"}}`

## Reply fields that matter

- `physical-interface`: `name`, `oper-status`, `queue-counters/interface-cos-summary` (`intf-cos-num-queues-in-use`) and one `queue` per queue with `queue-number`.
- Per-queue packet and drop counters sit in `queue`; read them from the reply.

## Version gotchas

- EX2300-C-12P 23.4R2-S2.1, SRX345 25.4R1-S2.3 and SRX440 Junos OS Evolved 25.4X300-D40.2-EVO (lab-verified 2026-11-30): answered; pass `interface-name` to keep the reply small. cSRX 26.2R1.7: refused.

## Reference

https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-interfaces-queue.html
