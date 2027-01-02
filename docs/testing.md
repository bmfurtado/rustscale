# Testing strategy

Conformance means no official Tailscale client or tool can tell rustscale
apart from Headscale, or from Tailscale's own API where Headscale has no
equivalent. Five layers check this.

1. **Real-client scenarios.** Official `tailscaled` containers, across a
   version matrix, against our server. Assert only on what users observe.
   `crates/rustscale-harness`. Scenarios get ported from Headscale's
   `integration/` suite.
2. **Differential testing against Headscale.** The harness runs a pinned
   Headscale (`headscale_two_nodes_register_and_ping` proves the harness
   against it). `oidc_login_looks_the_same_to_a_client_as_on_headscale`
   logs the same Dex user in on both servers and compares what each client
   reports; `logout_and_nodes_expire_keep_the_node_as_headscale_does` and
   `forcing_a_new_login_goes_through_the_login_page_as_on_headscale` run
   one scenario on both and compare what was observed.
   `clients_hold_the_same_network_map_as_under_headscale` compares
   everything at once: see below. `policies_mean_the_same_as_on_headscale`
   compares the policy engines alone, on random policies.
3. **API v2 contracts.** `crates/rustscale-server/tests/api_v2.rs` calls
   the API through Tailscale's own Go client
   (`tailscale.com/client/tailscale/v2`, the library its Kubernetes
   operator uses; a small Go program in
   `crates/rustscale-harness/apiclient`, so these tests need Go), and
   official clients join with the keys it creates.
   `crates/rustscale-server/tests/k8s_operator.rs` installs Tailscale's
   Kubernetes operator from its Helm chart into a kind cluster, with
   rustscale as its control server, and reaches a Service it exposes
   from a client on the tailnet (needs `kind`, `kubectl` and `helm`).
   `crates/rustscale-server/src/api/contract.rs` holds what the key and
   device endpoints, the settings and the policy file take and give
   against the OpenAPI schema Tailscale publishes, downloaded when the tests run (or read from the file
   `RUSTSCALE_OPENAPI_SCHEMA` names) and read strictly: a field the
   schema does not name fails. `api_v2.rs` also runs acceptance tests of
   Tailscale's Terraform provider, as released, for managing the policy
   file and the DNS settings, and for reading, approving and tagging
   devices; they download Terraform and an older release of the
   provider. The provider's other acceptance tests need parts of the API
   that are not served, or a person's API key.
4. **Coverage manifest.** `conformance/manifest.toml` lists every feature,
   CLI command, config key and endpoint, each with a status:
   - `implemented`: every behaviour its description names is proven by
     the tests it lists, through an official client where a client can
     observe it and at the level of a trait or a command otherwise, and
     nothing is known to be missing. What was left out on purpose is in
     the description, with the decision note where there is one. A bug
     is an issue, not a status.
   - `partial`: part of it works and is tested. `missing` says what does
     not, and names the issue that tracks it.
   - `planned`: nothing is built. `missing` names the issue.

   `cargo xtask conformance` fails if a feature marked `partial` or
   `implemented` has no test or names one that doesn't exist, if a
   `partial` or `planned` one has no `missing` with an issue in it, and
   if an `implemented` one has a `missing`. So the entries that are not
   `implemented` are the list of what does not work yet. CI publishes the
   table in the job summary. To move an entry to `implemented`, close
   what its `missing` names and add the tests that prove it.
5. **Test quality.** [`cargo-mutants`](https://mutants.rs) breaks the core
   and policy crates in one small way at a time and runs the tests, so
   that tests written alongside the code are shown to check behaviour.
   `.github/workflows/mutants.yml` does this every Sunday for all of
   both crates, and for what a pull request changes when it has the label
   `mutants`. The run's summary lists the changes no test noticed. They
   do not fail the run: some change nothing that can be observed, and the
   rest say where a test is missing. For one file, run
   `cargo mutants -p rustscale-policy -f crates/rustscale-policy/src/checks.rs`;
   for the core add `--test-package rustscale-core,rustscale-server`,
   since much of it is tested through the server.

The policy engine has a stronger reference than Headscale: captures from
Tailscale's hosted control plane, in
`crates/rustscale-policy/testdata/tailscale/` (see the README there).
`tests/tailscale_captures.rs` runs every one and requires the same packet
filter, the same peer list, the same SSH rules in the same order, and for
a rejected policy the same error message. A capture that does not match
has to be listed in `KNOWN_GAPS` (or its SSH counterparts) with the
reason, and the test fails once a listed capture matches, so the lists
only ever shrink. Behaviour the captures do not reach is unit-tested
next to the code and says so. Three more lists in that file name what a
capture cannot be held against us for, with the reasons:

- `PEERS_NOT_COMPARED`: the peer lists and routes of 31 pairs of a
  capture and a device. Those routers were sent every device as a peer
  whatever the policy says. The test fails once a listed peer list
  matches.
- `APPROVED_BY_HAND`: three captures whose routes the capture tool
  approved itself, so they do not show what `autoApprovers` does, also
  where the two agree. The test fails if one of them is gone.
- `NOT_FROM_NODE_ATTRS`: capabilities Tailscale gives devices for other
  reasons than `nodeAttrs`, such as the role of their owner. They are
  left out on both sides, so these captures do not say whether rustscale
  sends them. Nothing notices when an entry is no longer needed.

Captures only cover the policies somebody thought of.
`policies_mean_the_same_as_on_headscale`
(`crates/rustscale-policy/tests/headscale_fuzz.rs`) makes up 5,000
policies with `acls` and `grants` and a tailnet for each, and asks
Headscale's engine about them too, through a small Go program in
`crates/rustscale-policy/policyoracle` whose `go.mod` pins the version
(0.30 beta, which follows the same captures). Both have to accept or
refuse the policy, and give every device the same filter rules, in the
same order, and the same peers. A case that differs is cut down to the
smallest one that still does. Every run tries the same policies;
`RUSTSCALE_FUZZ_SEED=7 RUSTSCALE_FUZZ_CASES=50000` tries others. Left
out is where the two are meant to differ: autogroups of roles, which
Headscale does not have, and `0.0.0.0/0` as a destination, which
Tailscale refuses and Headscale does not. Routes offered to peers, SSH
rules and the policy's own tests are not compared there.

What a policy means is also specified, in Lean, in `spec/policy`: start
at `PolicySpec/Meaning.lean`, whose `allows` says which packets a device
lets in. `PolicySpec/Properties.lean` proves what holds for every policy.
`crates/rustscale-policy/tests/spec.rs` holds the specification against
the filters Tailscale sent in the captures, and the engine's filters for
random policies against the specification. Both look for a packet that is
treated differently, so they say nothing of how a filter is written, and
compare which peers, and which of their routes, each device is told
about, which capabilities and attributes it is told of, which of its
routes are approved, who may open an SSH session and who may give a tag.
`PolicySpec/Placement.lean` says which names may stand where. It finds
fault with no captured policy Tailscale accepted, and with each one it
refused, except for the reasons `REFUSED_FOR_ELSE` in the test lists,
which the specification does not describe. Random policies with names out
of place are refused by the engine exactly when it finds fault with them.
See [decision 0044](decisions/0044-policy-specification.md).

The network map a client holds (`tailscale debug netmap`) is everything
its control server told it: itself, its peers, the packet filter, DNS
settings, relays and user profiles.
`clients_hold_the_same_network_map_as_under_headscale`
(`crates/rustscale-server/tests/netmaps.rs`) builds the same tailnet on
rustscale and on Headscale, with two users, tagged devices, a policy, a
subnet router that is also an exit node, and DNS settings, and compares
the map of every client on one with its twin's on the other: after
joining, after routes are approved, after a device disconnects, after it
returns and after it is deleted. `rustscale_harness::netmap` makes two
maps comparable by replacing what differs between any two tailnets
(keys, addresses, ids, times) with stand-ins that say whose they are.
Every difference left has to be listed in the test's `KNOWN` with its
reason, an issue or a decision note; an unlisted difference fails the
test, and so does a listed one that no longer shows, so the list only
shrinks. The one difference that list cannot express, the `@local` in a
local user's login name, is taken off those fields alone and has to be
there. A change to what clients are sent that Headscale does not make
shows up here first. It is also the check on how maps are sent: an open
stream is only sent what changed, so the map a client holds at each step
is the first map with every change applied, and has to come out the same
as under Headscale. To see every difference of a run, set
`RUSTSCALE_SHOW_NETMAP_DIFFERENCES=1` and pass `--nocapture`: the test
then runs to the end and prints them all before it fails for the
unlisted ones.

That comparison needs a client of version 1.100 or newer. Older ones
print the last whole map they were sent, without what changed about peers
since, so with them the test returns early and passes: the CI job with
the oldest supported client compares no maps. What that client does with
its map is covered by the other scenarios, which run with it too.

Plugins of the same kind are held to one behaviour by shared suites in
`rustscale_plugin_api::testing`. A plugin crate runs the suite of its
trait with one line in its tests, such as
`rustscale_plugin_api::store_tests!(Arc::new(MyStore::new()));`, which
makes one test per case under the case's own name. A case added to a
suite reaches every plugin that way, also those kept elsewhere. Add new
store behaviour there, not to one backend's tests.
Besides stores there are suites for policy engines, for DNS providers, for
looking at the public DNS, for sources of relays, for logins with a
credential and for logins in the browser; where the trait does not say how
to look at the outcome, the module of the suite has a small trait for the
plugin's tests to implement. The DNS plugins of this repository run theirs
against BIND
(`crates/rustscale-server/tests/dns_plugins.rs`).
`cargo xtask conformance` knows these tests, so the manifest can name
them.

Tests that run clients against rustscale turn on its own relay and
STUN server (`EmbeddedRelay` in the harness), so the relay is exercised
by official clients in every scenario. In a build without the
`derp-server` feature the same tests run with a separate relay
(`DerpRelay`, below), which `start_relay!` sees to; only the tests of the
relay itself, and the Kubernetes operator's, are left out. CI lints that
build but runs the clients with the default features only.
`nodes_reach_each_other_through_the_embedded_relay_as_under_headscale`
runs clients that are forbidden any direct path and compares what they
report with the same clients under Headscale's embedded relay. A relay
that is not rustscale's (`DerpRelay`, the embedded relay of a Headscale
container that no client registers with) stands in for other people's
relays. Tests never use Tailscale's public relays or fetch their list:
test configs set `[derp] urls = []`, and fetching is tested against a
map the test serves itself (`DerpRelay::serve_map`). The same holds for
Tailscale's list of its newest clients: the harness turns
`auto_update.check_client_versions` off, and the test of it reads a
list it serves itself. Relays in tests
speak plain HTTP, which clients accept with `TS_DEBUG_USE_DERP_HTTP`;
`clients_use_the_embedded_relay_through_a_reverse_proxy` runs clients
without it against a server reached over HTTPS.

Browser logins are tested against a real identity provider:
[Dex](https://dexidp.io) in a container (`Dex`, image from
`RUSTSCALE_DEX_IMAGE`) with fixed test users, driven by `Browser`, a
scripted HTTP client that keeps cookies, follows redirects and submits
forms as a person would. Clients are logged in with `tailscale up`
without a key; the test reads the login URL from the client's status.

Tailscale SSH is tested by logging in: `TailscaleNode::start_with_ssh`
runs the client in an image that also has OpenSSH and a Debian userland,
built on first use from the client image and `buildpack-deps`, and
`TailscaleNode::ssh` runs `tailscale ssh`. One scenario changes the
rules under running clients; another runs the same policy and logins
against Headscale and requires the same outcome.

Nameservers clients are told to use are real ones too:
[CoreDNS](https://coredns.io) in a container (`Nameserver`, image from
`RUSTSCALE_COREDNS_IMAGE`) answering a list of names the test chooses,
so that the answer a client gets shows which nameserver it asked.

Whether a client uploads its logs to Tailscale is tested with `LogSink`,
which stands in for Tailscale's log server: a client started with
`LogSink::client_env` sends its uploads there, and the test counts them.
It does not count those of the first 10 seconds after the client has
joined: what the client logged before its first map, which is what tells
it to stop, may still be on its way. Uploads from before that map are not
ours to prevent.

HTTPS is tested with a certificate authority made for the test
(`TestCa`). `RustscaleProcess::start_behind_https` puts an nginx with a
certificate from it in front of the server, set up as
[install.md](install.md#reverse-proxy) tells people to, and clients started with `TailscaleNode::start_trusting` have that
authority as their only root, so they check the certificate as they would
a public one.

Certificates for nodes are tested with the real parts on every side: an
official client runs `tailscale cert` and `tailscale serve`, rustscale
publishes the record in a [BIND](https://www.isc.org/bind/) that takes
signed updates (`UpdatableZone`), and
[Pebble](https://github.com/letsencrypt/pebble), Let's Encrypt's own
test certificate authority (`AcmeServer`), looks the record up there
before it signs. Clients are pointed at Pebble with
`TS_DEBUG_ACME_DIRECTORY_URL` (`TailscaleNode::start_with_acme`), and
another node fetches the served page with `curl`, trusting Pebble's root
alone. Pebble sits behind an nginx that adds the `Location` header Let's
Encrypt sends with a finalize answer and Pebble leaves out, without
which a client fails whenever its certificate is not ready at once.
`a_node_gets_the_same_certificate_as_on_headscale` has a client of each
server get one and compares what it was offered and given, reading the
certificates with the host's `openssl` command. That Headscale is the 0.30 beta, the first version with the feature; every
other comparison keeps to the pinned release.

The admin console is tested in Chromium. The scripts in `web/e2e` drive
it with Playwright against a `RustscaleProcess` behind HTTPS, started
by the `console` test of `rustscale-server`. Locally the test is skipped
with a message where the built console, `web/node_modules` or Node is
missing; CI sets `RUSTSCALE_REQUIRE_CONSOLE`, which makes that a
failure.

Integration tests are `#[ignore]`d so `cargo test` stays fast and
Docker-free; CI runs them with `--ignored`. Where Docker is not
reachable they are skipped with a message, which cargo reports as passed;
CI sets `RUSTSCALE_REQUIRE_DOCKER`, which makes that a failure.

On a pull request, CI checks the last commit pushed: a push cancels the
jobs of the commit before it, whose `CI passed` then fails.
