# Captures from Tailscale's hosted control plane

Each file records a policy submitted to Tailscale, whether Tailscale
accepted it, and for an accepted policy what every device of the tailnet
was then sent: the packet filter and peer list, or the SSH rules. The ACL
and SSH captures share one eight-device tailnet; the grant captures bring
their own, of up to fifteen devices. They are the
reference the policy engine is tested against
(`tests/tailscale_captures.rs`).

The captures were made by the [Headscale](https://github.com/juanfont/headscale)
project and are published in its repository under
`hscontrol/policy/v2/testdata/`, BSD-3-Clause; its license is in
[`LICENSE.headscale`](LICENSE.headscale). These files come from Headscale's
main branch at commit `69349bdc` (after v0.30.0-beta.1).

They are a reduced form of the originals, which hold each device's whole
netmap (50 MB for the ACL set, 188 MB for the grants). Each `.jsonl.zst` file is zstd-compressed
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
| `acl.jsonl.zst` | `acl_results/` | 231 policies using `acls`: 207 accepted, 24 rejected with an error message |
| `grant.jsonl.zst` | `grant_results/` | 340 policies using `grants`, 94 of them with `via`: 291 accepted, 49 rejected with an error message |
| `nodeattrs.jsonl.zst` | `nodeattrs_results/` | 101 policies: 66 using `nodeAttrs` or `randomizeClientPort` (62 accepted, 4 rejected) and 35 using `derpMap` (19 accepted, 16 rejected) |
| `policytest.jsonl.zst` | `policytest_results/` | 72 policies with a `tests` section: 13 accepted, 59 refused over their tests |
| `routes.jsonl.zst` | `routes_results/` | 153 policies on tailnets with subnet routers and exit nodes, most with `autoApprovers` |
| `sshtest.jsonl.zst` | `sshtest_results/` | 53 policies with an `sshTests` section: 23 accepted, 18 refused over their tests, 12 refused as written |
| `ssh.jsonl.zst` | `ssh_results/` | 147 policies using `ssh`: 89 accepted, 58 rejected with an error message |
| `ssh-forwarding.jsonl.zst` | `ssh_results/forwarding/` | 8 policies trying port-forwarding fields in `ssh`: 2 accepted, 6 rejected for a field that does not exist |

Fields of a capture:

- `test_id`, `captured_at`: Headscale's name for the capture and when it
  was taken.
- `policy`: the policy text as submitted.
- `accepted`, `error`: Tailscale's answer; `error` is its message for a
  rejected policy.
- `users`, `nodes`: the tailnet. A node's `approved_routes` is taken from
  what the control plane served for it, because the capture tool's own
  record of approvals is sometimes written before auto-approval settles.
- `failures`: for a policy refused over its `tests` or `sshTests`, the
  entries that failed (`user` is the entry's `src`) and what Tailscale
  said of each. The addresses in a line about `sshTests` are stand-ins
  Tailscale makes up, not those of any device.
- `devices.<name>.packet_filter_rules`: the filter sent to that device.
- `devices.<name>.peers`: the devices in its netmap.
- `devices.<name>.ssh_rules`: in the `ssh` files, in place of the two
  above, the SSH rules sent to that device. The few in `sshtest.jsonl.zst`
  were recorded in May 2026, before Tailscale began to spell out the
  login name `0`, and are not compared. The address a `check` rule
  tells the device to ask is a placeholder.

The `nodeAttrs` captures record something else about each device, and
leave the filter and peers out:

- `devices.<name>.capabilities`: the names in the device's own capability
  map. That holds the attributes the policy gave it, among others that
  Tailscale gives every device or derives from the tailnet's settings.
- `devices.<name>.addresses`: the device's own addresses, which lack the
  IPv4 one under the `disable-ipv4` attribute.

The `derpMap` captures, filed with the `nodeAttrs` ones, also record the
relays each device was sent, for the five whose netmaps were captured:

- `devices.<name>.relays.region_ids`: the ids of the relay regions sent.
- `devices.<name>.relays.added`: the regions among them with an id from
  900 to 999, the range a policy can add in, as Tailscale sent them.
  Tailscale's own regions are left out: they are its servers and change
  over time.
- `devices.<name>.relays.home_params`: whether the map came with
  `HomeParams`.
