## Example

`{"device": "<router>", "rpc": "get-stp-bridge-information", "args": {}}`

## Reply fields that matter

- `stp-bridge`: `protocol` (RSTP), `routing-instance-name`, `cist-bridge-parameters`.
- `root-bridge/bridge-priority`, `root-bridge/bridge-mac`, `this-bridge/bridge-mac`, `topology-change-count`, `time-since-last-tc`, `hello-time-learned`, `max-age-learned`.

## Version gotchas

- SRX345 25.4R1-S2.3 (lab-verified 2026-11-30): when STP is not configured the reply is a bare `<output>Spanning-tree is not enabled at global level.</output>`, not an error.
- SRX440 Junos OS Evolved 25.4X300-D40.2-EVO (lab-verified 2026-11-30): netconf error `the l2cpd-service subsystem is not running`.
