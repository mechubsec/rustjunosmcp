## Example

`{"device": "<router>", "rpc": "get-flow-statistics-all", "args": {}}`

## Reply fields that matter

- `flow-statistics-all`: `flow-session-count-valid`, `flow-pkt-count-rx`, `-tx`, `-fwd`, `-copy`, `-drop`, `flow-frag-count-fwd`, `tunnel-frag-gen-pre`/`-post`.

## Reference

https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-security-flow-statistics.html
