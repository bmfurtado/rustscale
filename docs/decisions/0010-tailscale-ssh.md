# 0010: Tailscale SSH rules

Status: accepted (2026-12-30). The maintainer agreed to the choices below.

## Decision

The policy file's `ssh` section is enforced: each device is sent the
rules that say who may open a Tailscale SSH session to it and as which
local user, and the device's own SSH server applies them.

- **The reference is Tailscale's output**, as for ACLs (`0004`). The 155
  SSH captures Headscale publishes are tests: same rules, same order,
  same error for a rejected policy. The rule shapes follow Headscale's
  compiler, which worked them out.
- **SSH access comes from rules only.** With no policy, or a policy
  without `ssh`, a device is sent an empty rule list and lets nobody in,
  whatever `[policy] default` says about the network. The list is always
  sent, because a client that is sent none keeps the rules it had.
- **Every node may turn its SSH server on.** Clients refuse to unless
  the control server says the tailnet allows it, so the capability is
  always sent, as Headscale does. There is no switch to turn Tailscale
  SSH off for a whole server; a policy without `ssh` rules has that
  effect.
- **The network rules still apply.** An SSH rule does not open port 22.
  As on Tailscale, a session needs an ACL that lets the source reach the
  destination and an SSH rule that lets it log in.
- **`localpart:*@<domain>` trusts the address on record.** It lets a
  user log in under the local part of their e-mail address. That address
  only exists for users who logged in through an identity provider, and
  only when the provider's word for it is accepted (`0005`). Users
  created by the administrator have none and get no login from it.
  Tailscale accepts only a domain it has on record for the tailnet;
  rustscale keeps no such record and accepts any domain, as Headscale
  does. Naming a domain whose addresses the provider does not vouch for
  is the operator's mistake to avoid. An address is kept from making someone
  root by the names a server can know of: only a local part that is
  plainly a user name (a letter or `_`, then letters, digits, `_`, `.`,
  `-`) and is not `root` or `toor`, in any case of their letters, gives
  a login. Any other, such as `0` or `+0`, which a device may read as
  root's user id, or `Root`, which macOS reads as root, gives none
  unless the rule also names that user outright. The server cannot see
  a device's accounts: one with user id zero under another name is not
  covered. And an address two users hold gives
  neither a login, as it names neither elsewhere in a policy. Headscale has no such
  guard, and the captures hold no such address.
- **`user:*@<domain>` as a source accepts any domain**, for the same
  missing record, and as the same alias does in `acls` and `grants`: it
  stands for every user whose address on record is in that domain.
- **The login name `0` is refused unless a rule names it**, next to
  `root`, as on Tailscale, since some systems read `0` as root's user id.
  Only that exact name is covered, as on Tailscale: under
  `autogroup:nonroot` every other name is passed to the device as
  written, and the device decides. Tailscale's Linux client turns away
  `00`, `000` and `+0` itself, which a test with real clients checks.
  What a name such as `toor` on a BSD or `Root` on macOS comes to under
  `autogroup:nonroot` is likewise the device's answer, there as on
  Tailscale: the user map has no way to refuse a kind of name, only
  names one by one. A tailnet with such devices should name the logins
  it wants instead of using `autogroup:nonroot` for them.
- **A user's own devices open only to that user.** A user as a
  destination needs sources that come down to that one user, by name
  or as the only member of a group, and `autogroup:member` is not a
  destination at all; both as Tailscale refuses them. Tailscale accepts
  `autogroup:tagged` among the sources of a rule for a user's devices
  or `autogroup:self` and then sends no device anything for that rule,
  its other destinations included. The engine does the same, so that a
  policy Tailscale takes is taken here; Headscale refuses such a rule.
- **`check` rules are refused for now** (#49), like every part of a
  policy that would not be enforced as written. The engine already works
  out their rules and matches the captures; what is missing is the
  server's answer when a device asks whether to let a session in.
  `sshTests` is refused too (#50).

## Changes to the plugin traits

`PolicyEngine` gains `ssh_rules_for`, next to `filter_for`. It has no
default: an engine has to say that it lets nobody in. `SshRule` and
`SshAction` in `rustscale-types` are what an engine returns; the server
turns them into the wire form, so an engine never deals in URLs.

## Not decided here

- How a person proves who they are for a `check` rule on a server
  without a login provider (#49).
- A record of the domains a tailnet owns, which Tailscale's stricter
  reading of `user:*@<domain>` and `localpart:` needs.
