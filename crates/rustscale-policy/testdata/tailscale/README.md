# Captures from Tailscale's hosted control plane

Each file records a policy submitted to Tailscale, whether Tailscale
accepted it, and for an accepted policy what every device of a fixed
tailnet was then sent: the packet filter and peer list, or the SSH rules. They are the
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
| `ssh.jsonl.zst` | `ssh_results/` | 108 policies using `ssh`: 80 accepted, 28 rejected |
| `ssh-forwarding.jsonl.zst` | `ssh_results/forwarding/` | 8 newer policies using `ssh`: 2 accepted, 6 rejected for a field that does not exist |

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
- `devices.<name>.ssh_rules`: in the `ssh` files, in place of the two
  above, the SSH rules sent to that device. The address a `check` rule
  tells the device to ask is a placeholder.
