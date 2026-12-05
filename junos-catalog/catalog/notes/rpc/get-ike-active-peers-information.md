## Example

`{"device": "<router>", "rpc": "get-ike-active-peers-information", "args": {}}`

## Reply fields that matter

- `ike-active-peers`: `ike-sa-remote-address`, `ike-sa-remote-port`, `ike-ike-id`, `ike-xauth-username`, `ike-xauth-user-assigned-ip`.

## Reference

https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-security-ike-active-peer.html
