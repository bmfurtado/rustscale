# 0004: Tailscale policy files, checked against Tailscale's own output

Status: accepted. The maintainer agreed on 2026-12-24 to the
vendored captures, the policy in the store, the configurable default and
refusing policies that cannot be enforced in full, on 2026-12-30 to
Tailscale's reading of a policy with neither `acls` nor `grants` and to
listing a user's own devices to each other, and on 2027-01-02 to the rest
as built. How the core asks the engine was replaced by
[0030](0030-one-policy-answer.md), and what a policy means is specified
in [0044](0044-policy-specification.md).

## Decision

`rustscale-policy` reads Tailscale's policy file format and decides the
packet filter and peer list of every node. `Policy` in that crate is pure
(no I/O, clock or async); `AclPolicyEngine` wraps it as the server's
`PolicyEngine` plugin.

- **The reference is Tailscale, not Headscale.** Headscale publishes
  captures from Tailscale's hosted control plane: a policy, a tailnet, and
  what each device was sent. A reduced copy lives in
  `crates/rustscale-policy/testdata/tailscale/` and every capture is a
  test: the filter must match rule for rule, the peer list must match, and
  a rejected policy must be rejected with Tailscale's message. Captures
  that do not match are listed by name with a reason in `KNOWN_GAPS`, and
  the test fails when a listed one starts matching. All 231 ACL captures
  match.
- **Reduced, compressed fixtures.** The original ACL captures are 46 MB
  because they hold whole netmaps. `cargo xtask import-captures` keeps the
  policy, the answer, the tailnet, each filter and each peer list, one
  capture per line, and compresses the file with zstd: 88 KB. As text it
  would be 0.8 MB, which is more than GitHub will show as a diff and more
  than a reviewer, human or model, can use. The price is a binary file in
  the repository. The import is deterministic, so the file can be
  reproduced from a Headscale checkout and compared.
- **The policy lives in the store**, as the text that was submitted, and
  is changed with `rustscale policy set --file`. The API v2 and the web UI
  will need to write it, which a file the server only reads cannot offer.
  There is no mode that reads it from a file: setups that keep the policy
  in git push it through the API v2 (#8), for example with an OpenTofu
  module.
- **No policy means the configured default, which is allow all.**
  `[policy] default` in the config is `allow-all` or `deny-all`. Left
  alone, a server that has never been given a policy lets every node
  reach every other, as Headscale does and as Tailscale's default policy
  does; with `deny-all` nodes reach nothing and see no peers until a
  policy is set. The option only fills the gap before the first policy.
  Once a policy is set, only what it accepts is allowed, whatever the
  option says. A policy with neither `acls` nor `grants` stands for
  Tailscale's default rule, everything in the tailnet may reach
  everything, as on Tailscale and Headscale (maintainer, 2026-12-30);
  with either section present, even empty, only what it lists is allowed.
  A policy stored by an earlier version without both sections allowed
  nothing and allows everything after the upgrade: add `"acls": []` to
  keep it closed.
- **A policy that cannot be enforced in full is refused.** The engine
  handles `acls`, `grants`, `groups`, `hosts`, `tagOwners`, `tests`,
  `ssh` (see `0010-tailscale-ssh.md`), `nodeAttrs` and
  `randomizeClientPort`. A policy with a non-empty `postures` or similar
  section is rejected by name, because ignoring a section would leave the
  operator with rules that silently do nothing. `autoApprovers` is the
  exception: it is validated and stored but approves nothing until nodes
  can advertise routes (#19), which cannot widen access.
- **Field names are taken in any letter case.** `ACLs` and `TagOwners`
  mean `acls` and `tagOwners`, as on Tailscale, whose Terraform provider
  is tested with such files, and on Headscale. An ACL's `users` and
  `ports` and a test's `user` and `allow`, the older names of `src`,
  `dst`, `src` and `accept`, are taken too, as on Tailscale; Headscale
  refuses them. Names of groups, tags, hosts and capabilities are the
  policy's own and stay as written.
- **A field given under two names is refused.** (Accepted by the
  maintainer as built, 2027-01-02.) A file with
  both `ACLs` and `acls`, or an ACL with both `src` and `users`, is an
  error, as on Headscale 0.29.8. The other choice is to let the last one
  count, as Go's JSON decoder does. Tailscale's own behaviour was not
  verified. Refusing costs the author one edit; picking one could give
  access that the author thinks the other rule set replaced. A stored
  `derpMap` with such a field, which was accepted before, keeps loading
  with the last one counting, and a warning.
- **A key given twice in one object is refused.** (Done for #175 at the
  maintainer's request, 2026-12-31.) Two `acls`
  sections, one tag twice in `tagOwners` or `dst` twice in one rule are an error
  that names the key, at any depth, and so is one `autoApprovers` route
  in two spellings (`fd00::/8` and `fd00:0::/8`). The reason is that of
  the point above: JSON parsers keep the last one and say nothing, so
  access could stay open that the author closed. What Tailscale does
  with such a file is not documented; Headscale's development branch
  refuses a repeated key. A stored policy with one keeps
  loading with the meaning it had, and a warning: the last one counts,
  or for a route in two spellings the one that sorts last as text.
- **An owner that can never match is refused.** In `tagOwners` and
  `autoApprovers` a policy names users, groups, tags,
  `autogroup:member`, `autogroup:tagged` and the autogroups of roles, as
  Tailscale's documentation has it. Anything else, such as
  `autogroup:admins`, `autogroup:self` or `user:*@example.com`, is an
  error that names it: nobody would own the tag or get the route
  approved, and nothing would say why. This holds for a stored policy
  too: nobody runs a server yet whose policy would stop loading
  (maintainer, 2027-01-01).
- **Node attributes go to the client as written, except those that
  cannot work here.** (Accepted by the maintainer, 2026-12-30.) An
  attribute in `nodeAttrs` is a name the client interprets, such as
  `drive:share`; Tailscale hands out any name, including ones it does not
  know, and so does this engine, as Headscale does. Refused, by the rule
  above, are the ones that need a part of the server that does not exist:
  `funnel` (Tailscale's ingress relays) and `ipPool` (address pools).
  `https` is accepted and changes nothing: whether a node is told it can
  get a certificate is decided by 0018, not by the attribute. Refused too are
  names under
  `https://tailscale.com/cap/`: those capabilities, such as file sharing,
  are the server's to give by its own rules, and the core drops them from
  any engine's answer. `disable-ipv4` is acted on by the core, which
  leaves the IPv4 address out of what the node and its peers are told,
  and so are the `nextdns:` attributes, which change the NextDNS
  nameservers a node is sent (see the MagicDNS note).
  The alternative, a fixed list of allowed names, would have to follow
  every client release.
- **Fail closed at startup.** If the stored policy is not one this version
  can enforce, the server does not start. Some forms
  that an earlier version accepted and this one refuses only because
  Tailscale does (`0.0.0.0/0` as a destination, an `autoApprovers` route
  with host bits set, `user:*@domain` as a group member) are still read
  from the stored policy, with the meaning they had and a warning in the
  log, and are refused by `policy set` and `policy check`. That is no
  promise for every new refusal: while nobody runs a server, a form
  refused from now on may be refused in a stored policy too
  (maintainer, 2027-01-01). It never falls back to the default,
  not even a `deny-all` one: the operator set rules, and starting with
  different ones would hide that they are gone. The way out
  (maintainer, 2027-01-01) is
  `rustscale policy set --offline`, which checks a policy as the running
  server would and stores it in the database of a server that is
  stopped; `policy get --offline` shows the one it refuses. Both refuse
  to work beside a running server, whose clients would go on with the old
  policy. Starting the server with only its admin socket until the
  policy is mended was the alternative: one more way for a server to
  look up while no device can connect.
- **A tag has to be defined to be handed out.** With a policy in force,
  a pre-auth key can only carry tags that `tagOwners` defines. This is
  checked when the key is created and again when it registers a node, so
  a key outlived by its tag registers nothing. The refused attempt does
  not use up a single-use key: it works again if the tag comes back. A
  registration is one transaction (see `0007-transactions.md`), so this
  holds whenever the refusal comes. Whoever creates the key must also
  own the tag (see `0011-user-roles.md`). Without a policy nothing
  defines tags and none is refused.
- **An administrator can tag a node; the next login decides again.**
  The maintainer decided on 2026-12-30 that this works as on
  Tailscale's own service. `nodes tag` replaces a node's tags with a
  set the policy defines. It cannot leave the node without tags, as the
  admin console cannot. A login that renews the node afterwards (see
  note 0015 for which node of a machine a login renews) makes it what
  that login says: its user logging in without tags makes it the
  user's node again, which is how tags are taken off. A device that
  only comes back under the key it has is not logging in and keeps its
  tags. Tagging does not touch the node's key expiry; that too is
  settled at the next login. Until then the node still holds the login
  it had, so logging out on the device ends it as before, whereas a
  node that logged in with tags has no login to end. The node's
  approved routes are judged anew, as at a login that changes its
  tags: it keeps only those the policy approves for the new tags. A
  machine has one tagged node at most, so a second node of the same
  machine is not tagged.
- **Users are named as in Headscale.** An alias containing `@` is a user:
  `alice@example.com` matches a user with that name, and `alice@local`,
  or `alice@` for short (see `0024-local-users.md`), matches
  the user `alice`. A name that fits no user, or more than one, matches no
  devices. An e-mail address is looked at only when no user has the alias
  as their name, and only an address an identity provider gave: one an
  administrator notes on a local user with `users create --email` is for
  people to read and names nobody, in user aliases and in the SSH
  logins made from a user's address alike. The maintainer decided this
  on 2026-12-30. It keeps what was true before that option existed,
  that a local user is named by their name alone, and is stricter than
  Headscale, which also matches such an address. Tailscale's own
  service has no users without an identity provider to compare with.
- **Ported where Tailscale's behaviour had to be discovered.** The engine
  is written against the captures, but the order rules are emitted in, how
  sources are written, what subnet routers and exit nodes receive and who
  is told about whom follow Headscale's `hscontrol/policy/v2`, which
  worked them out. The files that do say so in their header.
- **A user's own devices are listed to each other whatever the rules
  say**, as on Tailscale, so that a client can send a file to the user's
  other device (maintainer, 2026-12-30). Being listed opens nothing: what
  they may send each other is still only what the policy accepts. Tagged
  devices belong to their tags and are not part of this. An operator who
  wants the devices of a shared account kept from seeing each other tags
  them. With no policy set and `[policy] default = "deny-all"` nobody is
  listed to anybody, own devices included.
- **Peer lists are not always mutual.** Normally two devices see each
  other when either may send to the other. Tailscale also tells a device
  about some that are not told about it, for example the devices of a
  user whose router carries another user's address, so
  `TailnetPolicy::visible_peers` is asked per device and its answers are
  not assumed symmetric.

## Grants

- **One compiler for both.** An ACL is compiled as the grants it is short
  for, one per destination, so the two cannot drift apart. Grants come
  first in a device's filter, whatever order the file has the sections
  in, as on Tailscale.
- **Capabilities ride in the packet filter.** A grant's `app` reaches the
  destination as a rule with `CapGrant` instead of ports, which is how
  Tailscale delivers it: the node enforces nothing, an application on it
  asks its client what a peer holds. `FilterRule` in `rustscale-types`
  gains `cap_grant` for this. Granting Taildrive or peer-relay access
  also sends the reversed rule with the paired capability
  (`drive-sharer`, `relay-target`), which the client needs to offer the
  service; a policy cannot name the paired ones itself.
- **Only capabilities a policy is meant to grant.** Names in
  `tailscale.com/` are refused except the ones Tailscale lets a policy
  hand out. Everything else under that domain is the control plane's to
  give.
- **`via` goes through the routers it names and no other.** The
  routers a grant names get the rules for the destinations their
  approved routes cover and see the grant's sources, and a source is
  told of the route on those routers alone, even where another router
  was chosen to serve the same subnet for everyone else. How the router
  is picked is in `0009-routes.md`.
- **`user:*@domain`** names every user whose e-mail address is in that
  domain, as a source or destination. It is refused as a group member,
  as on Tailscale.

## The policy's own tests

- **A policy that fails its `tests` is refused**, by `policy set` and
  `policy check`, with one line for every expectation that does not hold,
  in Tailscale's words. All 72 of Headscale's captures of Tailscale's
  answers are replayed.
- **Decided as Headscale decides them**: on the rules every device is
  offered, so `autogroup:self` and `via` access cannot be tested. An
  `accept` needs every source device to reach every destination device.
  A `deny` holds unless the whole source gets through. One departure: a
  test without `proto` is about TCP only, the protocol Tailscale names in
  its answer, where Headscale lets UDP or ICMP access satisfy it too.
- **Run when a policy is submitted, not afterwards.** The tests are
  judged against the users and devices of that moment. A stored policy is
  not tested again at startup or when devices come and go: a server that
  stopped enforcing or starting because a device was removed would be
  worse than a stale test.
- **`policy check` needs no server**, so there it runs the tests in a
  made-up tailnet with one device for every user and tag the policy
  names, as Headscale does. The devices get addresses outside the ranges
  the policy names, so that a `deny` is not failed by a rule for a range
  they happen to be in. Ranges that take in the whole tailnet do not
  count, since every device is in those. It can pass a test that the real tailnet
  fails; `policy set` is the judgement that counts.
- `PolicyEngine::check` takes the tailnet (`Option<TailnetView>`, `None`
  away from a server) for this.
- **`sshTests` is judged the same way and at the same moments**, on the
  SSH rules each destination device would be sent: an `accept` needs
  every source device to get in on every device a destination names, a
  `deny` none of them on any, and a `check` every one through a rule
  that asks for a check. All 53 of Headscale's captures of Tailscale's
  answers are replayed; a failure names the same entries, users and
  destinations in Tailscale's words, without the addresses Tailscale
  puts in each line, which are stand-ins of its own. Three points no
  capture settles: an autogroup is refused as a test's source, as
  `tests` refuses it; a user without devices logs in nowhere, so an
  `accept` for them fails; and an entry with the same user under
  `accept` and `deny`, which Tailscale refuses without saying why, is
  refused saying so.

## Changes to the plugin traits

- `PolicyEngine` gains `check(text)` and `set_policy(Option<text>)`. The
  core owns where the policy text is kept and when it changes; the engine
  only interprets it. Before, an engine was expected to load its own
  policy, which left no way to replace it at runtime.
- `Store` gains `policy()` and `set_policy()`, a single slot of text, with
  a case in the shared store suite.
- `FilterRule` in `rustscale-types` now holds what goes on the wire:
  source strings (an address, a prefix, a `first-last` range or `*`),
  destinations with ports, and protocol numbers. Tailscale sends ranges
  and `*`, which the previous prefix-only type could not express.

## Performance

`AclPolicyEngine` evaluates the policy for the whole tailnet at once, and
the core builds every node's netmap from that one answer (see
`0030-one-policy-answer.md`). The engine also keeps its last result, for
the changes to the tailnet that mean nothing to a policy, such as a
node's new endpoint. One evaluation is quadratic in the
number of nodes for peer visibility; revisit when tailnets of thousands of
nodes are a target.

## Tags a client asks for

Agreed by the maintainer on 2026-12-30.

A client can ask for tags itself (`tailscale up --advertise-tags`). It
gets them when the user who logs it in, or the user an administrator
approves it for, owns every one of them under `tagOwners`; otherwise the
registration is refused with Headscale's message and nothing is stored.
The node is then a tagged node like one joined with a tagged key: it
keeps the user as the one who tagged it and its key does not expire.

- Who owns a tag is the rule of decision 0011, the one that holds for
  the creator of a pre-auth key: the tag's owners name the user, a group
  they are in, `autogroup:member` or a role they hold, or their role
  applies any tag. Owning a tag does not give the tags that tag owns.
- Without a policy, or without a policy engine, nobody owns a tag. This
  is so even where no policy means everyone reaches everyone: giving a
  tag is a privilege a policy grants, not a default.
- A pre-auth key says which tags its nodes get. A client that asks
  beside a key for tags the key gives anyway gets what the key gives,
  which is what clients joining with an OAuth-made key always do. One
  that asks for any other tag gets the tags it asked for in place of the
  key's, when the key may give every one of them, and is refused
  otherwise. A key with tags may give those tags and the tags whose
  owners name one of them or `autogroup:tagged`, one step and no further;
  what its user owns does not count. A key without tags may give the tags
  its user owns; one that another user made gives only the tags that user
  owns too.
  Tags a user's key gives this way are the user's choice, as at a
  login: they never take over a tagged node someone else put on the
  machine.
  This is what Tailscale and Headscale's development branch do;
  Headscale's releases refuse every request for tags beside a key.
- A request is granted whole or refused. One that names more tags than
  the server keeps (32, of 128 characters) is refused whoever approves
  it, so that nobody confirms tags other than those asked for.
- The login and approval pages show the tags a device asks for, since
  confirming gives them. A device that asks again with other tags
  starts a new registration with a new login URL, and the earlier one is
  gone: a confirmation gives the tags that were on the page or nothing.
- A login that asks for tags never touches another user's node on the
  same machine (decision 0015). It renews the tagged node this user put
  there, or tags this user's own node, or makes a new one. Where someone
  else put the machine's tagged node there, it is refused: only a key an
  administrator made takes over a node whoever it belongs to.

The check is `PolicyEngine::check_tags`, asked on behalf of that user. It
runs inside the registration's transaction, against the users of that
transaction. A tag the policy does not define is refused to a user in the
same words as one they do not own.

## Not decided here

- Policy self-tests (#20), SSH rules (#21), subnet routes, exit nodes and
  auto-approval (#19).
