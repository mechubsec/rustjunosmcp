## Example

`{"device": "<router>", "rpc": "get-web-filtering-status", "args": {}}`

## Reply fields that matter

- `utmd-web-filtering-status`: `web-filtering-type` (`no-config` when unset), `web-filtering-parser-status`, `web-filtering-dynapp-status`.

## Reference

https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-security-utm-web-filtering-status.html
