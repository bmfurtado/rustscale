//! Policies and tailnets made up at random.

// Each test that uses this module needs another part of it.
#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use ipnet::IpNet;
use proptest::prelude::*;
use proptest::sample::{select, subsequence};
use rustscale_policy::{PolicyNode, PolicyUser, Router};
use rustscale_types::Role;
use serde_json::{Value, json};

/// Login names of the tailnet's users; their ids count from 1.
const USERS: &[&str] = &["alice@example.com", "bob@example.com", "carol@example.org"];
const TAGS: &[&str] = &["tag:a", "tag:b", "tag:c"];
const GROUPS: &[&str] = &["group:x", "group:y"];
/// Only we have these, so they are left out where Headscale is asked.
const ZONES: &[&str] = &["zone:lisbon", "zone:porto"];
/// A zone as a destination, by name or as the source's own.
const ZONES_TO: &[&str] = &["zone:lisbon", "zone:porto", "autogroup:self-zone"];
/// Names in `hosts`: a device's address, an address of no device, a
/// subnet and a part of it.
const HOSTS: &[(&str, &str)] = &[
    ("first", "100.64.0.1"),
    ("printer", "10.33.0.7"),
    ("office", "10.33.0.0/16"),
    ("desk", "10.33.1.0/24"),
];
/// Written as they are, as a source or a destination.
const ADDRESSES: &[&str] = &[
    "100.64.0.2",
    "fd7a:115c:a1e0::3",
    "100.64.0.0/30",
    "10.33.1.9",
    "10.32.0.0/15",
    "172.16.0.0/12",
    "fd00:33::/64",
];
/// What a router can serve; the exit routes come as a pair.
const ROUTES: &[&[&str]] = &[
    &["10.33.0.0/16"],
    &["10.33.1.0/24"],
    &["fd00:33::/64"],
    // The address of the first device, whose traffic it then carries.
    &["100.64.0.1/32"],
    &["0.0.0.0/0", "::/0"],
];

/// Prefixes the policy says who has routes approved for.
const APPROVED: &[&str] = &["0.0.0.0/0", "10.33.0.0/16", "10.33.1.0/25", "fd00::/16"];

/// A policy and the tailnet it is for.
#[derive(Clone)]
pub struct Case {
    pub policy: Value,
    /// One for each of [`USERS`].
    roles: Vec<Role>,
    /// Which of [`USERS`] exist on this server only.
    local: Vec<bool>,
    nodes: Vec<Node>,
}

/// A device. Its id and addresses follow from its place in the list.
#[derive(Debug, Clone)]
pub struct Node {
    /// An index into [`USERS`], of the owner if it has no tags.
    user: usize,
    tags: Vec<&'static str>,
    /// As the policy names it, one of [`ZONES`].
    zone: Option<&'static str>,
    routes: Vec<IpNet>,
}

/// One of the names in `names`.
fn one_of(names: &[&'static str]) -> BoxedStrategy<String> {
    select(names.to_vec()).prop_map(str::to_owned).boxed()
}

/// Some of the names in `names`, none of them too.
fn some_of(names: &[&'static str]) -> impl Strategy<Value = Vec<&'static str>> + use<> {
    subsequence(names.to_vec(), 0..=names.len())
}

fn host() -> BoxedStrategy<String> {
    select(HOSTS).prop_map(|(name, _)| name.to_owned()).boxed()
}

/// The DNS zones of the tailnet, by their names alone.
pub fn zones() -> BTreeSet<String> {
    let names = ZONES.iter().map(|zone| zone["zone:".len()..].to_owned());
    names.collect()
}

/// How often a zone is named, next to the weights of the other names.
fn of_zones(zones: bool) -> u32 {
    if zones { 3 } else { 0 }
}

fn source(zones: bool) -> impl Strategy<Value = String> {
    prop_oneof![
        3 => one_of(USERS),
        3 => one_of(TAGS),
        2 => one_of(GROUPS),
        2 => one_of(&["autogroup:member", "autogroup:tagged"]),
        1 => one_of(&["*", "user:*@example.com", "autogroup:danger-all"]),
        1 => one_of(ADDRESSES),
        1 => host(),
        of_zones(zones) => one_of(ZONES),
    ]
}

fn destination(zones: bool) -> impl Strategy<Value = String> {
    prop_oneof![
        2 => one_of(USERS),
        3 => one_of(TAGS),
        1 => one_of(GROUPS),
        1 => one_of(&["autogroup:member", "autogroup:tagged"]),
        1 => one_of(&["*", "user:*@example.com", "autogroup:internet"]),
        3 => one_of(ADDRESSES),
        3 => host(),
        of_zones(zones) => one_of(ZONES_TO),
    ]
}

fn sources(zones: bool) -> impl Strategy<Value = Vec<String>> {
    prop::collection::vec(source(zones), 1..4)
}

/// `autogroup:self` takes only people and `*` as sources.
fn people() -> impl Strategy<Value = Vec<String>> {
    let person = prop_oneof![
        one_of(USERS),
        one_of(GROUPS),
        one_of(&["autogroup:member", "*"])
    ];
    prop::collection::vec(person, 1..4)
}

/// The sources and destinations of a rule.
fn ends(zones: bool) -> impl Strategy<Value = (Vec<String>, Vec<String>)> {
    let destinations = || prop::collection::vec(destination(zones), 1..4);
    prop_oneof![
        8 => (sources(zones), destinations()),
        1 => (people(), destinations()).prop_map(|(from, mut to)| {
            to.push("autogroup:self".to_owned());
            (from, to)
        }),
    ]
}

/// An entry of `acls`.
fn acl(zones: bool) -> impl Strategy<Value = Value> {
    let ports = prop_oneof![
        3 => one_of(&["*"]),
        3 => one_of(&["22", "80,443", "8000-8100", "53,8000-8100"]),
    ];
    let proto = prop_oneof![
        4 => Just(None),
        2 => one_of(&["tcp", "udp", "6"]).prop_map(Some),
        1 => one_of(&["icmp", "sctp", "gre", "47"]).prop_map(Some),
    ];
    (ends(zones), ports, proto).prop_map(|((src, dst), ports, proto)| {
        let dst: Vec<String> = dst.iter().map(|dst| format!("{dst}:{ports}")).collect();
        let mut acl = json!({"action": "accept", "src": src, "dst": dst});
        if let Some(proto) = proto {
            acl["proto"] = proto.into();
        }
        acl
    })
}

/// An entry of `grants`.
fn grant(zones: bool) -> impl Strategy<Value = Value> {
    let ip = prop::collection::vec(
        one_of(&[
            "*", "22", "80-443", "tcp:443", "udp:53", "tcp:*", "icmp:*", "sctp:*",
        ]),
        1..4,
    );
    let app = one_of(&[
        "example.com/cap/print",
        "tailscale.com/cap/drive",
        "tailscale.com/cap/relay",
    ])
    .prop_map(|name| json!({name: [{"level": 1}]}));
    let what = prop_oneof![
        4 => ip.clone().prop_map(|ip| (Some(ip), None)),
        1 => app.clone().prop_map(|app| (None, Some(app))),
        1 => (ip, app).prop_map(|(ip, app)| (Some(ip), Some(app))),
    ];
    let via = prop_oneof![
        6 => Just(vec![]),
        1 => subsequence(TAGS.to_vec(), 1..=2),
    ];
    (ends(zones), what, via).prop_map(|((src, dst), (ip, app), via)| {
        let mut grant = json!({"src": src, "dst": dst});
        if let Some(ip) = ip {
            grant["ip"] = ip.into();
        }
        if let Some(app) = app {
            grant["app"] = app;
        }
        if !via.is_empty() {
            grant["via"] = via.into();
        }
        grant
    })
}

/// An entry of `ssh`.
fn ssh(zones: bool) -> impl Strategy<Value = Value> {
    let devices = || {
        prop_oneof![
            3 => one_of(&["tag:a", "tag:b", "autogroup:tagged"]),
            of_zones(zones) => one_of(ZONES_TO),
        ]
    };
    let accept = (
        Just("accept"),
        prop_oneof![
            3 => (
                prop::collection::vec(
                    prop_oneof![
                        3 => one_of(USERS),
                        3 => one_of(GROUPS),
                        3 => one_of(TAGS),
                        3 => one_of(&["autogroup:member", "autogroup:tagged", "user:*@example.com"]),
                        of_zones(zones) => one_of(ZONES),
                    ],
                    1..3,
                ),
                prop::collection::vec(devices(), 1..3),
            ),
            1 => to_own(&["autogroup:member", "autogroup:tagged", "group:x"]),
        ],
    );
    let check = (
        Just("check"),
        prop_oneof![
            3 => (
                people_by_name(zones),
                prop::collection::vec(devices(), 1..3),
            ),
            1 => to_own(&["autogroup:member", "group:x"]),
        ],
    );
    let users = prop::collection::vec(
        one_of(&[
            "root",
            "0",
            "ubuntu",
            "alice",
            "autogroup:nonroot",
            "localpart:*@example.com",
        ]),
        1..3,
    );
    (prop_oneof![accept, check], users).prop_map(|((action, (src, dst)), users)| {
        json!({"action": action, "src": src, "dst": dst, "users": users})
    })
}

/// What a check can be for: people, without `*`.
fn people_by_name(zones: bool) -> impl Strategy<Value = Vec<String>> {
    let person = prop_oneof![3 => one_of(USERS), 3 => one_of(GROUPS), 3 => one_of(&["autogroup:member"]), of_zones(zones) => one_of(ZONES)];
    prop::collection::vec(person, 1..3)
}

/// An SSH rule to people's own devices, from one of `sources` to
/// `autogroup:self` or from a user to that user.
fn to_own(sources: &[&'static str]) -> impl Strategy<Value = (Vec<String>, Vec<String>)> + use<> {
    let myself = one_of(sources).prop_map(|from| (vec![from], vec!["autogroup:self".to_owned()]));
    prop_oneof![
        myself,
        one_of(USERS).prop_map(|user| (vec![user.clone()], vec![user]))
    ]
}

/// Who may be given something for the devices they have.
fn owners() -> impl Strategy<Value = Vec<String>> {
    let owner = prop_oneof![
        one_of(USERS),
        one_of(GROUPS),
        one_of(TAGS),
        one_of(&[
            "autogroup:member",
            "autogroup:tagged",
            "autogroup:admin",
            "autogroup:it-admin",
        ]),
    ];
    prop::collection::vec(owner, 0..3)
}

/// What a policy gives besides access.
#[derive(Debug)]
struct Given {
    attributes: Vec<Value>,
    /// For each of [`APPROVED`].
    route_approvers: Vec<Vec<String>>,
    exit_approvers: Vec<String>,
    /// For each of [`TAGS`].
    tag_owners: Vec<Vec<String>>,
}

fn given(zones: bool) -> impl Strategy<Value = Given> {
    let target = prop_oneof![
        1 => Just(vec!["*".to_owned()]),
        3 => owners(),
        1 => one_of(ADDRESSES).prop_map(|address| vec![address]),
        of_zones(zones) => one_of(ZONES).prop_map(|zone| vec![zone]),
    ];
    let attributes = some_of(&["example-one", "example-two"]);
    let entry =
        (target, attributes).prop_map(|(target, attr)| json!({"target": target, "attr": attr}));
    (
        prop::collection::vec(entry, 0..3),
        prop::collection::vec(owners(), APPROVED.len()),
        owners(),
        prop::collection::vec(owners(), TAGS.len()),
    )
        .prop_map(
            |(attributes, route_approvers, exit_approvers, tag_owners)| Given {
                attributes,
                route_approvers,
                exit_approvers,
                tag_owners,
            },
        )
}

fn policy(zones: bool) -> impl Strategy<Value = Value> {
    let members = || prop::collection::vec(one_of(USERS), 0..3);
    let rules = (
        prop::option::weighted(0.8, prop::collection::vec(acl(zones), 0..5)),
        prop::option::weighted(0.5, prop::collection::vec(grant(zones), 0..4)),
        prop::collection::vec(ssh(zones), 0..4),
    );
    (members(), members(), rules, given(zones)).prop_map(|(x, y, (acls, grants, ssh), given)| {
        let owners: BTreeMap<_, _> = TAGS.iter().zip(given.tag_owners).collect();
        let approvers: BTreeMap<_, _> = APPROVED.iter().zip(given.route_approvers).collect();
        let hosts: BTreeMap<_, _> = HOSTS.iter().copied().collect();
        let mut policy = json!({
            "groups": {GROUPS[0]: x, GROUPS[1]: y},
            "hosts": hosts,
            "tagOwners": owners,
            "ssh": ssh,
            "nodeAttrs": given.attributes,
            "autoApprovers": {"routes": approvers, "exitNode": given.exit_approvers},
        });
        if let Some(acls) = acls {
            policy["acls"] = acls.into();
        }
        if let Some(grants) = grants {
            policy["grants"] = grants.into();
        }
        policy
    })
}

fn node(zones: bool) -> impl Strategy<Value = Node> {
    let tags = prop_oneof![Just(vec![]), some_of(TAGS)];
    let routes = prop_oneof![
        2 => Just(vec![]),
        1 => subsequence(ROUTES.to_vec(), 1..=2),
    ];
    let zone = if zones {
        prop::option::of(select(ZONES)).boxed()
    } else {
        Just(None).boxed()
    };
    let parts = (0..USERS.len(), tags, routes, zone);
    parts.prop_map(|(user, tags, routes, zone)| Node {
        user,
        tags,
        zone,
        routes: routes
            .concat()
            .iter()
            .map(|route| route.parse().unwrap())
            .collect(),
    })
}

pub fn case() -> impl Strategy<Value = Case> {
    any_case(false)
}

/// With DNS zones if `zones`.
fn any_case(zones: bool) -> impl Strategy<Value = Case> {
    let roles = prop::collection::vec(select(Role::ALL.to_vec()), USERS.len());
    let nodes = prop::collection::vec(node(zones), 1..7);
    (policy(zones), roles, nodes).prop_map(|(policy, roles, nodes)| Case {
        policy,
        roles,
        local: vec![false; USERS.len()],
        nodes,
    })
}

/// The same with what Headscale has no like for: users of this server,
/// DNS zones, and sources and destinations that go by role.
pub fn case_with_own_users() -> impl Strategy<Value = Case> {
    let local = prop::collection::vec(prop::bool::weighted(0.3), USERS.len());
    let role = one_of(&[
        "autogroup:owner",
        "autogroup:admin",
        "autogroup:it-admin",
        "autogroup:auditor",
    ]);
    let domain = one_of(&["user:*@example.com", "user:*@local"]);
    (any_case(true), local, prop::option::of(role), domain).prop_map(
        |(case, local, role, domain)| {
            let sections = case.policy.as_object().unwrap();
            let policy = sections.iter().map(|(section, value)| {
                let mut text = value.to_string().replace("user:*@example.com", &domain);
                if let Some(role) = role.as_ref().filter(|_| section != "groups") {
                    // In the place of one of the users.
                    text = text.replace("carol@example.org", role);
                }
                for (email, _) in USERS.iter().zip(&local).filter(|(_, local)| **local) {
                    let name = email.split('@').next().unwrap();
                    text = text.replace(email, &format!("{name}@local"));
                }
                (section.clone(), serde_json::from_str(&text).unwrap())
            });
            Case {
                policy: Value::Object(policy.collect()),
                local,
                ..case
            }
        },
    )
}

/// Everything a policy can name, some of it defined nowhere.
const NAMES: &[&str] = &[
    "alice@example.com",
    "bob@example.com",
    "user:*@example.com",
    "group:x",
    "group:undefined",
    "tag:a",
    "tag:undefined",
    "zone:lisbon",
    "zone:undefined",
    "office",
    "first",
    "undefined",
    "*",
    "10.33.0.0/16",
    "100.64.0.2",
    "fd7a:115c:a1e0:b1a::/96",
    "0.0.0.0/0",
    "::/0",
    "autogroup:member",
    "autogroup:tagged",
    "autogroup:admin",
    "autogroup:self",
    "autogroup:self-zone",
    "autogroup:internet",
    "autogroup:danger-all",
];

/// The same with some names in `policy` replaced by others, whether or not
/// those may stand there, and now and then a grant that gives nothing.
pub fn misplaced() -> impl Strategy<Value = Case> {
    let change = (any::<prop::sample::Index>(), one_of(NAMES));
    let changes = prop::collection::vec(change, 0..3);
    let empty = prop::bool::weighted(0.05);
    (case_with_own_users(), changes, empty).prop_map(|(mut case, changes, empty)| {
        for (index, name) in changes {
            let mut places = Vec::new();
            for (section, value) in case.policy.as_object_mut().unwrap() {
                places_of_names(section, value, &mut places);
            }
            if places.is_empty() {
                continue;
            }
            let (ports, place) = places.swap_remove(index.index(places.len()));
            let old = place.as_str().unwrap();
            *place = match old.rsplit_once(':').filter(|_| ports) {
                Some((_, ports)) => format!("{name}:{ports}").into(),
                None => name.into(),
            };
        }
        if empty && let Some(Value::Array(grants)) = case.policy.get_mut("grants") {
            for grant in grants {
                grant.as_object_mut().unwrap().remove("ip");
            }
        }
        case
    })
}

/// Where in `value` names stand, and whether ports follow them there.
fn places_of_names<'a>(field: &str, value: &'a mut Value, into: &mut Vec<(bool, &'a mut Value)>) {
    match value {
        Value::String(_) => into.push((field == "dst:", value)),
        Value::Array(list) => {
            for entry in list {
                let Value::Object(rule) = entry else {
                    places_of_names(field, entry, into);
                    continue;
                };
                for (key, value) in rule {
                    match key.as_str() {
                        "dst" if field == "acls" => places_of_names("dst:", value, into),
                        "src" | "dst" | "via" | "target" => places_of_names(key, value, into),
                        _ => {}
                    }
                }
            }
        }
        // `groups`, `tagOwners` and `autoApprovers`.
        Value::Object(entries) if field != "hosts" => {
            for (key, value) in entries {
                places_of_names(key, value, into);
            }
        }
        _ => {}
    }
}

impl Case {
    pub fn users(&self) -> Vec<PolicyUser> {
        let user = |(index, email): (usize, &&str)| PolicyUser {
            id: index as u64 + 1,
            name: email.split('@').next().unwrap().to_owned(),
            local: self.local[index],
            email: (!self.local[index]).then(|| (*email).to_owned()),
            role: self.roles[index],
        };
        USERS.iter().enumerate().map(user).collect()
    }

    /// Every route a device might advertise.
    pub fn routes() -> Vec<IpNet> {
        let routes = ROUTES.iter().copied().flatten();
        routes.map(|route| route.parse().unwrap()).collect()
    }

    /// Tags someone may ask for, one of them in no policy.
    pub fn tags() -> Vec<&'static str> {
        TAGS.iter().copied().chain(["tag:undefined"]).collect()
    }

    pub fn nodes(&self) -> Vec<PolicyNode> {
        let node = |(index, node): (usize, &Node)| {
            let id = index as u64 + 1;
            let ips = [format!("100.64.0.{id}"), format!("fd7a:115c:a1e0::{id:x}")];
            PolicyNode {
                id,
                user: node.tags.is_empty().then_some(node.user as u64 + 1),
                tags: node.tags.iter().map(|tag| (*tag).to_owned()).collect(),
                ips: ips.iter().map(|ip| ip.parse::<IpAddr>().unwrap()).collect(),
                approved_routes: node.routes.clone(),
                zone: node.zone.map(|zone| zone["zone:".len()..].to_owned()),
            }
        };
        self.nodes.iter().enumerate().map(node).collect()
    }
}

impl Case {
    /// What the routers hand out: each subnet by the last that has it,
    /// so that the one serving it is not simply the first.
    pub fn routers(&self) -> Vec<Router> {
        let nodes = self.nodes();
        let serves = |id, route: &IpNet| {
            let last = nodes.iter().rfind(|n| n.approved_routes.contains(route));
            route.prefix_len() == 0 || last.is_some_and(|last| last.id == id)
        };
        nodes
            .iter()
            .map(|node| {
                let routes = node.approved_routes.iter().copied();
                let (serving, standby) = routes.partition(|route| serves(node.id, route));
                Router {
                    id: node.id,
                    serving,
                    standby,
                }
            })
            .collect()
    }
}

/// Short enough to read in a failure: `hosts` is always the same.
impl std::fmt::Debug for Case {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (section, value) in self.policy.as_object().into_iter().flatten() {
            if section != "hosts" {
                write!(f, "\n  {section}: {value}")?;
            }
        }
        write!(f, "\n  roles {:?}, local {:?}", self.roles, self.local)?;
        for node in self.nodes() {
            let routes: Vec<String> = node
                .approved_routes
                .iter()
                .map(ToString::to_string)
                .collect();
            write!(
                f,
                "\n  node {}: user {:?}, {:?}, zone {:?}, routes {routes:?}",
                node.id, node.user, node.tags, node.zone
            )?;
        }
        Ok(())
    }
}
