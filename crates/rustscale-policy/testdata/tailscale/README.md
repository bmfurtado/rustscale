# Captures from Tailscale's hosted control plane

Each file records a policy submitted to Tailscale, whether Tailscale
accepted it, and for an accepted policy the packet filter and peer list
every device of a fixed eight-device tailnet was then sent. They are the
reference the policy engine is tested against
(`tests/tailscale_captures.rs`).

The captures were made by the [Headscale](https://github.com/juanfont/headscale)
project and are published in its repository under
`hscontrol/policy/v2/testdata/`, BSD-3-Clause; its license is in
[`LICENSE.headscale`](LICENSE.headscale). These files come from Headscale
v0.29.8. Headscale's main branch has since added captures that the engine
does not match yet (#24).

They are a reduced form of the originals, which hold each device's whole
netmap (46 MB for the ACL set). Each `.jsonl.zst` file is zstd-compressed
text with one capture per line, as JSON. To read one:

```sh
zstd -dc acl.jsonl.zst | jq -s '.[] | select(.test_id == "acl-a01")'
```

Do not edit them. They are written by the command below, which produces
the same bytes every time for the same Headscale checkout, so anyone can
confirm a file is what it claims to be:

```sh
cargo xtask import-captures <headscale>/hscontrol/policy/v2/testdata
```

| File | Source directory | What |
| --- | --- | --- |
| `acl.jsonl.zst` | `acl_results/` | 215 policies using `acls`: 199 accepted, 16 rejected with an error message |

Fields of a capture:

- `test_id`, `captured_at`: Headscale's name for the capture and when it
  was taken.
- `policy`: the policy text as submitted.
- `accepted`, `error`: Tailscale's answer; `error` is its message for a
  rejected policy.
- `users`, `nodes`: the tailnet. A node's `approved_routes` is taken from
  what the control plane served for it, because the capture tool's own
  record of approvals is sometimes written before auto-approval settles.
- `devices.<name>.packet_filter_rules`: the filter sent to that device.
- `devices.<name>.peers`: the devices in its netmap.
