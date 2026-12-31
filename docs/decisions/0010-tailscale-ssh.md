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
  `00`, `000` and `+0` itself since 1.104, which a test with real clients
  checks. **An older one lets such a login in as root**, under any server.
  Until every device with an SSH server runs 1.104 or later, name the
  logins you want instead of using `autogroup:nonroot`.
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
- **`check` rules** are covered under [Check rules](#check-rules).

## Changes to the plugin traits

`PolicyEngine` gains `ssh_rules_for`, next to `filter_for`. It has no
default: an engine has to say that it lets nobody in. `SshRule` and
`SshAction` in `rustscale-types` are what an engine returns; the server
turns them into the wire form, so an engine never deals in URLs.
`SshRule` carries the period a `check` rule names, so that the server
can answer a device from the rules it sent it, without a second
question to the engine that could disagree with them.

`Store` gains `put_ssh_check_proof`, `ssh_check_proofs` and
`delete_ssh_check_proofs_before`, and the type `SshCheckProof`, for the
proofs that check rules ask for (see below). They have no defaults: a
store that dropped proofs would have people asked again for no reason
they could see. Deleting a node deletes the proofs from it and to it.

## Check rules

Status of this section: accepted (2026-12-30). The maintainer decided
who vouches for a person (the login provider where there is one, an
administrator otherwise), that a proof under a rule without a period
counts for every device as on Tailscale, and that proofs are kept across
restarts, and agreed to the rest.

A `check` rule has the device hold a connection and ask the server
whether the person behind it has proved who they are lately.

Which logins are held, let in after an approval, let in unasked within
the period and refused after a rejection is compared with Headscale by a
test with real clients. rustscale differs from Headscale on purpose in
four places, each explained below: a proof under a rule without a
`checkPeriod` counts for every device, not for one pair; a proof is
stored, and so outlasts a restart; the device also tells the server the
login name asked for; and an approval is tied to the node as it was
when the connection was held.

- **How long a proof counts is Tailscale's documented behaviour.** Under
  a rule that names no `checkPeriod`, a proof counts for twelve hours
  and for every device: having proved themselves for one, the person
  reaches the others unasked. Under a rule that names a period, a proof
  counts for that device only and for that long; `always` asks on every
  connection. Headscale counts every proof per pair of devices.
- **A proof reaches no further than whoever gave it was shown.** Only a
  proof given under a rule without a period opens other devices, and
  only under such rules. One given under a rule with a period, or under
  `always`, stays with its device even where another rule names no
  period, and so does one asked for under such a rule and given after
  the policy changed. On its own device a proof counts for as long as
  it was given for, and under a rule that names a shorter period for
  that long: an approval under `always` lets in that one connection,
  whatever other check rules there are for the same two devices, and
  one given for an hour is not good for twelve under another rule. A
  shorter proof does not cut short a longer one given before it.
  `ssh-checks list` and the page the person is sent to say what an
  approval covers.
- **A proof belongs to the node it was given from.** It stops counting
  when that node goes to another user, logs in again or has its key
  expired, so that expiring a node's key also ends what its user
  vouched for from it.
- **A user of the login provider signs in again**, as on Tailscale. The
  link sends their browser to the provider and back to a page that
  shows the connection: from which device, to which, as which local
  user. Only there, with a button, do they let it in or refuse it.
  Signing in alone decides nothing, for the reason a device that asks
  to join is confirmed (`0005`): the link may come from someone who got
  hold of one of their devices and hopes for exactly that sign-in. Only
  the user the connecting node belongs to can decide; anyone else who
  signs in is told that the connection is not theirs and is shown
  nothing about it. The provider's own rules on who may log in apply as
  for any login.
- **The provider is asked for a new sign-in** (the maintainer chose
  this over accepting a session, 2026-12-30).
  A check asks whether the person is at the keyboard now, and a session
  the provider still has with their browser does not say so: whoever
  holds the unlocked device would come back from the provider without
  typing anything. So a login for a check asks the provider to have the
  person sign in again (`prompt=login` and `max_age=0`, OpenID Connect
  Core 3.1.2.1), whatever prompt the configuration asks for otherwise,
  and the provider has to say when the person signed in (`auth_time`,
  which `max_age` obliges it to send): a login is refused when that was
  before it started, or when the provider does not say. Some providers
  never say (Dex is one); for those the administrator sets
  `require_auth_time = false` under `[oidc]`, and the provider is then
  taken at its word. A device joining is not held to any of this.
  Tailscale's documentation says the person signs in again and does
  not say whether a session they already have is enough. Headscale
  sends the same request as for a device joining
  (`hscontrol/oidc.go` at `69349bdc`: the configured `extra_params`
  only, and `auth_time` is not read), so there a session is enough. The
  cost of asking: one more password entry per check period, and a
  setting to get right for providers without `auth_time`, whose users
  are otherwise refused and left to an administrator's approval. This
  needs `InteractiveAuth::begin` to be told what a login is for
  (`LoginPurpose`).
- **An administrator vouches for everyone else.** `rustscale ssh-checks
  list`, `approve` and `deny` decide the connections that wait. A user
  the administrator created has no provider to sign in at; their link
  leads to a page that says which command to ask for. By approving, the
  administrator says that the user the connecting node belongs to is
  the person at its keyboard, which they have to find out some other
  way. The commands work for provider users too.
- **Proofs are kept in the store**, so that a restart does not make
  everyone prove themselves again. Tailscale's service remembers a
  person's sign-in in the same way; Headscale keeps proofs in memory. A
  stored proof says what the node was when it was given (user, node
  key, key expiry) and when, by the time of day: it counts for nothing
  once the node is no longer that, or if it claims to be from the
  future, and it goes with either of its nodes. Proofs older than the
  longest period a rule can name, a week, are cleared out when a new
  one is written.
- **Waiting connections are kept in memory.** A connection held across
  a restart is given a new link; nothing a person has done is lost by
  that.
- **One approval lets one connection in.** Every held connection has its
  own link, good for fifteen minutes. Two connections waiting side by
  side need two approvals, so that under `always` nobody slips in beside
  a person who is being vouched for. Where the proof counts for a
  period, the second can simply be opened again.
- **An approval is for the node as it was when the connection was
  held.** If the node has logged in again or changed hands by the time
  the approval arrives, the connection is not let in and no proof is
  recorded; the device is given a new link, the old one is no longer
  listed, and an administrator who still approves it is told that
  nothing is waiting under it.
- **Waiting connections are limited**, so that one device cannot shut
  others out: four from one device to another, sixteen from one device
  in all, 64 to one device. A fifth to the same device replaces the
  oldest there, as when a person gives up and tries again; a device
  still waiting on the one replaced is told so, and is not given a new
  one. A seventeenth replaces the oldest to the device that holds the
  most: it is the destinations that ask, and a few of them must not be
  able to use up a source's share and keep it out of all the others.
- **The server works out the rule again when a device asks.** It is told
  the login name asked for and the local user, finds the first rule the
  device would have used, and refuses when that is not a `check` rule
  giving that local user. A device acting on rules it should no longer
  have gets nothing. Tailscale's URL carries only the local user;
  rustscale's also carries the login name, to find the same rule the
  device found.
- **The device is given this server's own URL to ask at**, where
  Tailscale sends a placeholder host. A client keeps its control
  connections by host, so a placeholder makes it open a second one,
  which right after the first it only tries on port 443. A server
  reached over plain HTTP on another port, as in a test setup, never
  hears the question.
- **Every answer a device is to act on is a `200`**, a refusal included,
  as in Headscale: a client asks again for half an hour after any other
  status.

## Not decided here

- A record of the domains a tailnet owns, which Tailscale's stricter
  reading of `user:*@<domain>` and `localpart:` needs.
