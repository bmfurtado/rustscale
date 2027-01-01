//! The network maps official clients hold under rustscale, compared with
//! the maps the same clients hold under the reference Headscale.
//!
//! Run with: cargo test -p rustscale-server --test netmaps -- --ignored

use std::collections::BTreeSet;
use std::path::Path;
use std::time::{Duration, Instant};

use rustscale_harness::netmap::{Difference, comparable, differences};
use rustscale_harness::{
    DerpRelay, Headscale, HeadscaleSetup, Network, RustscaleProcess, TailscaleNode, eventually,
    require_docker, tailscale_is_at_least,
};
use serde_json::{Value, json};

/// Two users, a group, two tags, a subnet behind a router, and rules
/// that give every device another view of the rest.
const POLICY: &str = r#"{
    "groups": {"group:eng": ["alice@"]},
    "tagOwners": {"tag:server": ["alice@"], "tag:router": ["group:eng"]},
    "hosts": {"lab": "10.33.0.0/16"},
    "acls": [
        {"action": "accept", "src": ["group:eng"], "dst": ["tag:server:22,443", "lab:*"]},
        {"action": "accept", "src": ["bob@"], "dst": ["tag:server:80"]},
        {"action": "accept", "src": ["alice@"], "dst": ["alice@:*", "autogroup:internet:*"]},
        {"action": "accept", "src": ["tag:router"], "dst": ["tag:server:9100"], "proto": "tcp"},
    ],
}"#;

/// The same DNS settings, in each server's own configuration format.
const OUR_DNS: &str = r#"
    [dns]
    base_domain = "ts.test"
    override_local_dns = true
    search_domains = ["corp.test"]
    extra_records = [
        { name = "grafana.ts.test", type = "A", value = "100.64.0.9" },
    ]
    [dns.nameservers]
    global = ["192.0.2.53", "https://dns.example.test/dns-query"]
    [dns.nameservers.split]
    "corp.test" = ["192.0.2.54"]
"#;
const THEIR_DNS: &str = r#"  override_local_dns: true
  nameservers:
    global: [192.0.2.53, "https://dns.example.test/dns-query"]
    split:
      corp.test: [192.0.2.54]
  search_domains: [corp.test]
  extra_records:
    - { name: grafana.ts.test, type: A, value: 100.64.0.9 }
"#;

/// The harness relay, announced under the names Headscale gives its own
/// built-in relay, so that the relay maps can be compared too.
const OUR_RELAY: &str = r#"
    [derp]
    urls = []
    [[derp.regions]]
    id = 999
    code = "hs"
    name = "Embedded"
    [[derp.regions.nodes]]
    name = "999"
    host_name = "derp"
    derp_port = 8080
    stun_port = 3478
"#;

/// The devices of the scenario: name, user, and the tag its key gives.
const DEVICES: [(&str, &str, Option<&str>); 4] = [
    ("laptop", "alice", None),
    ("phone", "bob", None),
    ("server", "alice", Some("tag:server")),
    ("router", "alice", Some("tag:router")),
];

/// A place where the maps are known to differ, and why. `viewer` is the
/// device whose map it is, or `*` for every device; `place` is as for
/// [`Difference::is_at`], so a difference inside a listed place is not
/// covered by it.
struct Known {
    viewer: &'static str,
    place: &'static [&'static str],
    why: &'static str,
}

const fn known(viewer: &'static str, place: &'static [&'static str], why: &'static str) -> Known {
    Known { viewer, place, why }
}

const FILE_SHARING: &str = "https://tailscale.com/cap/file-sharing";
const ADMIN: &str = "https://tailscale.com/cap/is-admin";
const NO_FILES: &str = "Headscale lets tagged nodes send each other files with Taildrop; \
                        rustscale, as Tailscale's own service, only a user's own devices \
                        (docs/decisions/0013-tagged-node-ownership.md).";
const NO_ADMIN: &str = "Headscale 0.29 calls every node an administrator's; rustscale, as \
                        Tailscale's own service and Headscale from 0.30, never a tagged one, which \
                        has no user to hold a role.";
const EXIT_ROUTES: &str = "Headscale offers an exit node to every peer of it; rustscale, as \
                           Tailscale's own service, only to devices a rule lets send to the \
                           internet (docs/decisions/0009-routes.md).";
const OWN_SUBNET: &str = "Headscale leaves a router's own subnet out of what it tells the router \
                          when no rule lets the router send there; rustscale always tells a \
                          router what it serves (docs/decisions/0009-routes.md).";

/// Every difference the comparison is allowed to find. One that is not
/// listed fails the test, and so does a listed one that no longer shows,
/// so this list only shrinks.
const KNOWN: &[Known] = &[
    known(
        "*",
        &["Domain"],
        "Headscale names the tailnet after the host in its own URL, rustscale after the base \
         domain. Clients only show it.",
    ),
    known(
        "*",
        &["DNS", "ExitNodeFilteredSet", ".ts.test"],
        "The Headscale release compared with does not yet tell exit nodes to refuse the \
         tailnet's names. Tailscale's service and Headscale's development branch do, as \
         rustscale does.",
    ),
    // The capabilities of the node itself, as the server sent them
    // (`CapMap`) and as the client lists them (`AllCaps`).
    known("server", &["SelfNode", "CapMap", FILE_SHARING], NO_FILES),
    known("server", &["AllCaps", FILE_SHARING], NO_FILES),
    known("router", &["SelfNode", "CapMap", FILE_SHARING], NO_FILES),
    known("router", &["AllCaps", FILE_SHARING], NO_FILES),
    known("server", &["SelfNode", "CapMap", ADMIN], NO_ADMIN),
    known("server", &["AllCaps", ADMIN], NO_ADMIN),
    known("router", &["SelfNode", "CapMap", ADMIN], NO_ADMIN),
    known("router", &["AllCaps", ADMIN], NO_ADMIN),
    known(
        "server",
        &["Peers", "router", "AllowedIPs", "0.0.0.0/0"],
        EXIT_ROUTES,
    ),
    known(
        "server",
        &["Peers", "router", "AllowedIPs", "::/0"],
        EXIT_ROUTES,
    ),
    known(
        "server",
        &["Peers", "router", "CapMap", "suggest-exit-node"],
        EXIT_ROUTES,
    ),
    known(
        "router",
        &["SelfNode", "AllowedIPs", "10.33.0.0/16"],
        OWN_SUBNET,
    ),
    known(
        "router",
        &["SelfNode", "PrimaryRoutes", "10.33.0.0/16"],
        OWN_SUBNET,
    ),
    known(
        "server",
        &["Peers", "phone", "LastSeen"],
        "The Headscale release compared with does not say when, in the update that says a \
         peer went offline. Tailscale's service and Headscale's development branch do, as \
         rustscale does.",
    ),
];

/// The login name both servers give the owner of tagged nodes.
const TAGGED: &str = "tagged-devices";

/// A difference the comparison found: at which step, and in whose map.
struct Seen {
    step: String,
    viewer: String,
    difference: Difference,
}

/// One tailnet of the scenario: its clients, in the order of [`DEVICES`].
struct Side {
    clients: Vec<TailscaleNode>,
}

impl Side {
    fn client(&self, name: &str) -> &TailscaleNode {
        let found = self.clients.iter().find(|c| c.hostname() == name);
        found.unwrap_or_else(|| panic!("no client {name}"))
    }

    /// The comparable map `viewer` holds.
    fn map(&self, viewer: &str) -> Value {
        comparable(&self.client(viewer).netmap().unwrap())
    }
}

/// Put every local user in `map`, held under rustscale, under the login
/// name Headscale shows: `alice` for `alice@local`. That the name is
/// given in full is the one thing about users the two differ in (see
/// docs/decisions/0024-local-users.md), and [`KNOWN`] can only say that
/// a whole value differs, not how. As an entry there has to, this fails
/// once it is not needed: a user sent without `@local` gets a name that
/// matches nothing.
fn named_as_on_headscale(mut map: Value) -> Value {
    let theirs = |login: &str| match login.strip_suffix("@local") {
        Some(bare) => bare.to_owned(),
        None if login == TAGGED => login.to_owned(),
        None => format!("{login}, not known as a local user"),
    };
    let rename = |login: &mut Value| {
        if let Value::String(text) = login {
            *text = theirs(text);
        }
    };
    rename(&mut map["SelfNode"]["User"]);
    for peer in map["Peers"].as_object_mut().unwrap().values_mut() {
        rename(&mut peer["User"]);
    }
    let profiles = map["UserProfiles"].as_object_mut().unwrap();
    *profiles = std::mem::take(profiles)
        .into_iter()
        .map(|(login, mut profile)| {
            rename(&mut profile["ID"]);
            rename(&mut profile["LoginName"]);
            (theirs(&login), profile)
        })
        .collect();
    map
}

/// Wait until `arrived` holds for the maps on both sides, which shows
/// that the change of this step reached the clients, then until the
/// maps of `viewers` differ only where [`KNOWN`] says, and return the
/// differences that remain.
fn compare_once_settled(
    step: &str,
    (ours, theirs): (&Side, &Side),
    viewers: &[&str],
    arrived: impl Fn(&Side) -> bool,
    logs: &dyn Fn() -> String,
) -> Vec<Seen> {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let (here, there) = (arrived(ours), arrived(theirs));
        let both_arrived = here && there;
        let found: Vec<Seen> = viewers
            .iter()
            .flat_map(|viewer| {
                differences(
                    &named_as_on_headscale(ours.map(viewer)),
                    &theirs.map(viewer),
                )
                .into_iter()
                .map(move |difference| Seen {
                    step: step.to_owned(),
                    viewer: (*viewer).to_owned(),
                    difference,
                })
            })
            .collect();
        let unexplained: Vec<String> = found
            .iter()
            .filter(|seen| explanation(seen).is_none())
            .map(|seen| format!("{}'s map, {}", seen.viewer, seen.difference))
            .collect();
        if both_arrived && unexplained.is_empty() {
            return found;
        }
        // For finding out what differs: go on to the end, which prints
        // everything and then fails for what is not listed, instead of
        // stopping at the first surprise.
        if both_arrived && show_all() && Instant::now() + Duration::from_secs(50) > deadline {
            return found;
        }
        if Instant::now() > deadline {
            panic!(
                "{step}: the change arrived under rustscale: {here}, under Headscale: {there}; \
                 unexplained differences:\n{}\n{}",
                unexplained.join("\n"),
                logs()
            );
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// Whether the test was asked to print every difference it finds, by
/// setting `RUSTSCALE_SHOW_NETMAP_DIFFERENCES`.
fn show_all() -> bool {
    std::env::var_os("RUSTSCALE_SHOW_NETMAP_DIFFERENCES").is_some()
}

/// The index in [`KNOWN`] of the entry covering `difference`.
fn explanation(seen: &Seen) -> Option<usize> {
    KNOWN.iter().position(|known| {
        (known.viewer == "*" || known.viewer == seen.viewer) && seen.difference.is_at(known.place)
    })
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn clients_hold_the_same_network_map_as_under_headscale() {
    require_docker!();
    // Before 1.100 `tailscale debug netmap` prints the last whole map
    // and leaves out what changed about peers since, so what it prints
    // is not the map the client holds.
    if !tailscale_is_at_least(100) {
        eprintln!("skipping: this client does not print the map it holds");
        return;
    }
    let net = Network::create().unwrap();
    let _relay = DerpRelay::start(&net).unwrap();
    let bin = Path::new(env!("CARGO_BIN_EXE_rustscale"));
    let server = RustscaleProcess::start(bin, &format!("{OUR_DNS}\n{OUR_RELAY}")).unwrap();
    server.set_policy(POLICY).unwrap();
    // Headscale's nodes do not expire unless told to; rustscale's logins
    // last 180 days.
    let headscale = Headscale::start_with(
        &net,
        &HeadscaleSetup {
            dns: Some(THEIR_DNS),
            policy: Some(POLICY),
            node_expiry: Some("180d"),
            ..HeadscaleSetup::default()
        },
    )
    .unwrap();
    let logs = || {
        format!(
            "rustscale log:\n{}\nHeadscale log:\n{}",
            server.logs(),
            headscale.logs()
        )
    };

    // The same devices join both, in the same order.
    let mut ours = Side { clients: vec![] };
    let mut theirs = Side { clients: vec![] };
    for user in ["alice", "bob"] {
        server.create_user(user).unwrap();
        // Headscale has no roles and counts every user an administrator.
        server.admin(&["users", "set-role", user, "admin"]).unwrap();
    }
    let their_users = [
        ("alice", headscale.create_user("alice").unwrap()),
        ("bob", headscale.create_user("bob").unwrap()),
    ];
    for (name, user, tag) in DEVICES {
        let flags: Vec<&str> = tag.into_iter().flat_map(|tag| ["--tag", tag]).collect();
        let key = server.create_auth_key(user, &flags).unwrap();
        let node = TailscaleNode::start(&net, name).unwrap();
        let up = node.up(&server.login_server(), &key, Duration::from_secs(60));
        let up = up.unwrap();
        assert!(up.success, "{}\n{}", up.output, logs());
        ours.clients.push(node);

        let user = their_users
            .iter()
            .find(|(name, _)| *name == user)
            .unwrap()
            .1;
        let tags: Vec<&str> = tag.into_iter().collect();
        let key = headscale.create_tagged_auth_key(user, &tags).unwrap();
        let node = TailscaleNode::start(&net, name).unwrap();
        let up = node.up(&headscale.login_server(), &key, Duration::from_secs(60));
        let up = up.unwrap();
        assert!(up.success, "{}\n{}", up.output, logs());
        theirs.clients.push(node);
    }
    let joined = Instant::now();
    let sides = (&ours, &theirs);
    let everyone = ["laptop", "phone", "server", "router"];
    let peers = |side: &Side, viewer: &str| -> BTreeSet<String> {
        let map = side.map(viewer);
        map["Peers"].as_object().unwrap().keys().cloned().collect()
    };
    let names =
        |names: &[&str]| -> BTreeSet<String> { names.iter().map(|n| (*n).into()).collect() };
    let mut seen = Vec::new();

    // Everyone has joined: each device is told of the peers the policy
    // gives it, and of nobody else.
    seen.extend(compare_once_settled(
        "after joining",
        sides,
        &everyone,
        |side| {
            peers(side, "laptop") == names(&["server"])
                && peers(side, "phone") == names(&["server"])
                && peers(side, "server") == names(&["laptop", "phone", "router"])
                && peers(side, "router") == names(&["server"])
        },
        &logs,
    ));
    // The comparison was of maps with something in them.
    let map = ours.map("server");
    assert_eq!(
        map["DNS"]["Resolvers"].as_array().unwrap().len(),
        2,
        "{map:#}"
    );
    assert_eq!(map["PacketFilter"].as_array().unwrap().len(), 3, "{map:#}");
    assert_eq!(map["SelfNode"]["Tags"], json!(["tag:server"]));
    assert_eq!(map["DERPMap"]["Regions"]["999"]["RegionCode"], "hs");

    // The router offers a subnet and to be an exit node, and an
    // administrator approves both.
    let routes = ["10.33.0.0/16", "0.0.0.0/0", "::/0"];
    for side in [&ours, &theirs] {
        let router = side.client("router");
        router
            .set(&["--advertise-routes=10.33.0.0/16", "--advertise-exit-node"])
            .unwrap();
    }
    let node_id = |name: &str| {
        let nodes = server.nodes().unwrap();
        let node = nodes.iter().find(|n| n["hostname"] == name).unwrap();
        node["id"].as_u64().unwrap()
    };
    let advertised = |nodes: Vec<Value>, field: &str| {
        nodes
            .iter()
            .any(|n| n[field].as_array().is_some_and(|r| r.len() == 3))
    };
    eventually(Duration::from_secs(30), logs, || {
        (advertised(server.nodes().unwrap(), "advertised_routes")
            && advertised(headscale.nodes().unwrap(), "available_routes"))
        .then_some(())
        .ok_or("routes not advertised".to_owned())
    });
    server.approve_routes(node_id("router"), &routes).unwrap();
    let their_router = headscale.node_id("router").unwrap();
    headscale.approve_routes(their_router, &routes).unwrap();
    seen.extend(compare_once_settled(
        "after approving routes",
        sides,
        &everyone,
        |side| {
            let router = &side.map("laptop")["Peers"]["router"];
            router["PrimaryRoutes"] == json!(["10.33.0.0/16"])
                && router["AllowedIPs"]
                    .as_array()
                    .is_some_and(|ips| ips.len() == 5)
        },
        &logs,
    ));

    // A device disconnects: its peers are told it is offline. A client
    // that redials within two minutes of its last dial insists on HTTPS
    // on port 443, which these plain-HTTP test servers do not offer, so
    // that window passes first.
    std::thread::sleep(Duration::from_secs(125).saturating_sub(joined.elapsed()));
    let connected = ["laptop", "server", "router"];
    for side in [&ours, &theirs] {
        side.client("phone").down().unwrap();
    }
    seen.extend(compare_once_settled(
        "after a device disconnects",
        sides,
        &connected,
        |side| side.map("server")["Peers"]["phone"]["Online"] == false,
        &logs,
    ));

    // It comes back.
    ours.client("phone")
        .reconnect(&server.login_server())
        .unwrap();
    theirs
        .client("phone")
        .reconnect(&headscale.login_server())
        .unwrap();
    seen.extend(compare_once_settled(
        "after the device reconnects",
        sides,
        &everyone,
        |side| side.map("server")["Peers"]["phone"]["Online"] == true,
        &logs,
    ));

    // An administrator deletes it: its peers forget it.
    server.delete_node(node_id("phone")).unwrap();
    let their_phone = headscale.node_id("phone").unwrap();
    headscale.delete_node(their_phone).unwrap();
    seen.extend(compare_once_settled(
        "after a device is deleted",
        sides,
        &connected,
        |side| peers(side, "server") == names(&["laptop", "router"]),
        &logs,
    ));

    if show_all() {
        let mut lines: Vec<String> = seen
            .iter()
            .map(|seen| format!("{}, {}: {}", seen.step, seen.viewer, seen.difference))
            .collect();
        lines.sort();
        lines.dedup();
        eprintln!("{}", lines.join("\n"));
    }
    let unexplained: Vec<String> = seen
        .iter()
        .filter(|seen| explanation(seen).is_none())
        .map(|seen| format!("{}, {}'s map, {}", seen.step, seen.viewer, seen.difference))
        .collect();
    assert!(
        unexplained.is_empty(),
        "unexplained differences:\n{}",
        unexplained.join("\n")
    );
    // Every listed difference still shows; one that no longer does has
    // to be taken off the list.
    let used: BTreeSet<usize> = seen.iter().filter_map(explanation).collect();
    let stale: Vec<String> = KNOWN
        .iter()
        .enumerate()
        .filter(|(at, _)| !used.contains(at))
        .map(|(_, known)| {
            let place = known.place.join("/");
            format!("{place} in {}'s map ({})", known.viewer, known.why)
        })
        .collect();
    assert!(
        stale.is_empty(),
        "listed as differing, but the same now: {stale:?}"
    );
}
