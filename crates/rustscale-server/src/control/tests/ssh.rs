//! Tailscale SSH: its rules, and connections held for a check.

use super::*;

#[tokio::test]
async fn ssh_rules_reach_the_device_they_open_and_leave_with_the_policy() {
    let server = server().await;
    let key = server.auth_key("alice", Default::default()).await;
    let web_key = server
        .auth_key(
            "alice",
            rustscale_auth_preauth::KeyOptions {
                tags: ["tag:web".to_owned()].into(),
                ..Default::default()
            },
        )
        .await;
    let mut a = server.connect(1).await;
    a.register(1, "laptop", Some(&key)).await;
    let mut stream_a = a.map_stream(1, "").await;
    let mut b = server.connect(2).await;
    b.register(2, "web", Some(&web_key)).await;
    let mut stream_b = b.map_stream(2, "").await;

    let policy = r#"{
        "tagOwners": {"tag:web": ["alice@"]},
        "acls": [{"action": "accept", "src": ["alice@"], "dst": ["tag:web:22"]}],
        "ssh": [{
            "action": "accept",
            "src": ["alice@"],
            "dst": ["tag:web"],
            "users": ["autogroup:nonroot", "deploy"],
            "acceptEnv": ["LANG"],
        }],
    }"#;
    server
        .state
        .tailnet
        .set_policy(Actor::Admin, policy)
        .await
        .unwrap();

    // The web server is told to let alice's laptop in, as anyone but
    // root.
    let on_web = stream_b
        .until("an ssh rule", |m| m["SSHPolicy"]["rules"][0].is_object())
        .await;
    assert_eq!(
        on_web["SSHPolicy"],
        json!({"rules": [{
            "principals": [{"nodeIP": "100.64.0.1"}, {"nodeIP": "fd7a:115c:a1e0::1"}],
            "sshUsers": {"*": "=", "0": "", "deploy": "deploy", "root": ""},
            "action": {
                "accept": true,
                "allowAgentForwarding": true,
                "allowLocalPortForwarding": true,
                "allowRemotePortForwarding": true,
            },
            "acceptEnv": ["LANG"],
        }]})
    );
    // The laptop is the source of the rule and opens nothing itself.
    let on_laptop = stream_a
        .until("the filter of the new policy", |m| {
            m["PacketFilter"] == json!([])
        })
        .await;
    assert_eq!(on_laptop["SSHPolicy"], json!({"rules": []}));

    // Taking the rule out of the policy takes it off the device.
    server
        .state
        .tailnet
        .set_policy(
            Actor::Admin,
            r#"{"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]}"#,
        )
        .await
        .unwrap();
    stream_b
        .until("no ssh rules", |m| m["SSHPolicy"] == json!({"rules": []}))
        .await;
}

#[test]
fn a_device_is_asked_to_use_the_name_it_already_knows_this_server_by() {
    use crate::control::{query_value, ssh_action_url};
    for (server_url, asked_at) in [
        (
            "https://control.example.com",
            "https://control.example.com/machine/ssh/action",
        ),
        (
            "https://control.example.com:8443/",
            "https://control.example.com:8443/machine/ssh/action",
        ),
        // A device writes `https` for `http` and keeps the port.
        (
            "http://192.0.2.1:8080",
            "https://192.0.2.1:8080/machine/ssh/action",
        ),
    ] {
        assert_eq!(ssh_action_url(server_url), asked_at);
    }
    // Nothing of a login name is left for the device to expand or to
    // read as another parameter.
    assert_eq!(
        query_value("a b&c=$LOCAL_USER/é"),
        "a%20b%26c%3D%24LOCAL_USER%2F%C3%A9"
    );
    assert_eq!(query_value("deploy-1.x_y~"), "deploy-1.x_y~");
}

/// The sign-in a device was told to wait for, and the path it asks under
/// while it waits.
fn sign_in(action: &Value) -> (rustscale_plugin_api::RegistrationId, String) {
    let url = action["holdAndDelegate"]
        .as_str()
        .unwrap_or_else(|| panic!("not a held action: {action}"));
    let path = url
        .strip_prefix("https://localhost")
        .expect("this server by the name its clients use");
    let (_, id) = path.rsplit_once("auth_id=").expect("a sign-in id");
    let id = rustscale_plugin_api::RegistrationId::parse(id).expect("a well-formed id");
    (id, path.to_owned())
}

#[tokio::test]
async fn a_check_rule_holds_a_connection_until_someone_vouches_for_it() {
    let server = server().await;
    let key = server.auth_key("alice", Default::default()).await;
    let web_key = server
        .auth_key(
            "alice",
            rustscale_auth_preauth::KeyOptions {
                tags: ["tag:web".to_owned()].into(),
                ..Default::default()
            },
        )
        .await;
    let mut laptop = server.connect(1).await;
    laptop.register(1, "laptop", Some(&key)).await;
    let mut web = server.connect(2).await;
    web.register(2, "web", Some(&web_key)).await;
    let mut stream = web.map_stream(2, "").await;
    let tailnet = &server.state.tailnet;

    let policy = |period: &str| {
        format!(
            r#"{{
                "tagOwners": {{"tag:web": ["alice@"]}},
                "ssh": [
                    {{"action": "check", "src": ["alice@"], "dst": ["tag:web"],
                      "users": ["root"]{period}}},
                    {{"action": "accept", "src": ["alice@"], "dst": ["tag:web"],
                      "users": ["deploy"]}},
                ],
            }}"#
        )
    };
    tailnet.set_policy(Actor::Admin, &policy("")).await.unwrap();

    // The device is told to hold a connection as root and ask.
    let map = stream
        .until("the ssh rules", |m| m["SSHPolicy"]["rules"][0].is_object())
        .await;
    assert_eq!(
        map["SSHPolicy"]["rules"][0]["action"],
        json!({
            "holdAndDelegate": "https://localhost/machine/ssh/action/$SRC_NODE_ID/to/$DST_NODE_ID\
                                ?ssh_user=$SSH_USER&local_user=$LOCAL_USER",
        })
    );
    assert_eq!(map["SSHPolicy"]["rules"][1]["action"]["accept"], true);

    // Only the device that holds the connection may ask about it.
    let ask = "/machine/ssh/action/1/to/2?ssh_user=root&local_user=root";
    assert_eq!(laptop.get(ask).await.0, 401);
    assert_eq!(
        web.get("/machine/ssh/action/1/to/9?ssh_user=root&local_user=root")
            .await
            .0,
        401
    );

    // Nobody has vouched for alice yet: the device is to keep holding
    // the connection, show her where to go, and ask again.
    let (status, held) = web.get(ask).await;
    assert_eq!(status, 200);
    let (id, wait) = sign_in(&held);
    assert_eq!(
        wait,
        format!("/machine/ssh/action/1/to/2?ssh_user=root&local_user=root&auth_id={id}")
    );
    assert_eq!(
        held["message"],
        format!(
            "# This connection needs you to confirm that it is you.\n\
             # To continue, open: {}/ssh/check/{id}\n",
            server.state.server_url
        )
    );
    assert_eq!(held.as_object().unwrap().len(), 2, "{held}");
    let pending = tailnet.pending_ssh_check(&id).await.unwrap().unwrap();
    assert_eq!(
        (
            pending.source.given_name.as_str(),
            pending.user.name.as_str(),
            pending.destination.given_name.as_str(),
            pending.local_user.as_str()
        ),
        ("laptop", "alice", "web", "root")
    );

    // The sign-in is for that connection: asked about under another
    // login name, it decides nothing.
    let other =
        format!("/machine/ssh/action/1/to/2?ssh_user=deploy&local_user=deploy&auth_id={id}");
    let (_, action) = web.get(&other).await;
    assert_eq!(action["reject"], true, "{action}");

    // The device waits until an administrator vouches for her.
    let mut waiting = web.another();
    let asked = wait.clone();
    let answer = tokio::spawn(async move { waiting.get(&asked).await });
    web.taken().await;
    assert!(!answer.is_finished());
    // Not for someone who may not change the policy that holds her
    // back: alice herself is a member.
    let by = Actor::User(pending.user.id);
    let refused = tailnet.decide_ssh_check(by, &id, true).await;
    assert!(
        matches!(refused, Err(rustscale_core::CoreError::NotAllowed)),
        "{refused:?}"
    );
    assert!(!answer.is_finished());
    assert!(
        tailnet
            .decide_ssh_check(Actor::Admin, &id, true)
            .await
            .unwrap()
    );
    assert_eq!(
        answer.await.unwrap(),
        (
            200,
            json!({
                "accept": true,
                "allowAgentForwarding": true,
                "allowLocalPortForwarding": true,
                "allowRemotePortForwarding": true,
            })
        )
    );
    // A sign-in lets one connection in: it cannot be decided or used
    // again.
    assert!(
        !tailnet
            .decide_ssh_check(Actor::Admin, &id, true)
            .await
            .unwrap()
    );
    assert!(tailnet.pending_ssh_check(&id).await.unwrap().is_none());

    // For the rule's period, her laptop is let in to that device
    // without being asked again, also when the device asks under the
    // spent sign-in.
    assert_eq!(web.get(ask).await.1["accept"], true);
    assert_eq!(web.get(&wait).await.1["accept"], true);

    // A rule that asks every time does.
    tailnet
        .set_policy(Actor::Admin, &policy(r#", "checkPeriod": "always""#))
        .await
        .unwrap();
    let (_, held) = web.get(ask).await;
    let (id, wait) = sign_in(&held);
    // Turned away by the administrator, the connection is refused.
    assert!(
        tailnet
            .decide_ssh_check(Actor::Admin, &id, false)
            .await
            .unwrap()
    );
    let (status, action) = web.get(&wait).await;
    assert_eq!(status, 200);
    assert_eq!(
        action,
        json!({"reject": true, "message": "# The connection was not approved.\n"})
    );

    // A sign-in that is completed after the policy dropped the rule
    // lets nothing in.
    let (_, held) = web.get(ask).await;
    let (id, wait) = sign_in(&held);
    tailnet
        .set_policy(
            Actor::Admin,
            r#"{"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]}"#,
        )
        .await
        .unwrap();
    assert!(
        tailnet
            .decide_ssh_check(Actor::Admin, &id, true)
            .await
            .unwrap()
    );
    let (_, action) = web.get(&wait).await;
    assert_eq!(action["reject"], true, "{action}");
    assert_eq!(action["accept"], Value::Null);
    // Nor does the device get anything for a rule it should not have.
    let (status, action) = web.get(ask).await;
    assert_eq!((status, &action["reject"]), (200, &json!(true)));
}

/// A server with alice's laptop (node 1, machine 1) and `web` tagged
/// devices (nodes 2.., machines 2..), each of which holds root logins
/// from any member's device for a check, as `period` says.
async fn check_rule_setup(web: u8, period: &str) -> (Server, NoiseClient, Vec<NoiseClient>) {
    let server = server().await;
    let key = server.auth_key("alice", Default::default()).await;
    let mut laptop = server.connect(1).await;
    laptop.register(1, "laptop", Some(&key)).await;
    let mut devices = Vec::new();
    for n in 2..2 + web {
        let key = server
            .auth_key(
                "alice",
                rustscale_auth_preauth::KeyOptions {
                    tags: ["tag:web".to_owned()].into(),
                    ..Default::default()
                },
            )
            .await;
        let mut device = server.connect(n).await;
        device.register(n, &format!("web{n}"), Some(&key)).await;
        devices.push(device);
    }
    let policy = format!(
        r#"{{
            "tagOwners": {{"tag:web": ["alice@"]}},
            "ssh": [{{"action": "check", "src": ["autogroup:member"], "dst": ["tag:web"],
                      "users": ["root"], "checkPeriod": "{period}"}}],
        }}"#
    );
    server
        .state
        .tailnet
        .set_policy(Actor::Admin, &policy)
        .await
        .unwrap();
    (server, laptop, devices)
}

fn root_login(source: u8, destination: u8) -> String {
    format!("/machine/ssh/action/{source}/to/{destination}?ssh_user=root&local_user=root")
}

/// A check lets in whoever can sign in, so a device must not get one for
/// a connection its rules do not cover.
#[tokio::test]
async fn only_a_connection_the_rules_cover_is_held_for_a_check() {
    let (server, _laptop, mut devices) = check_rule_setup(1, "12h").await;
    let web = &mut devices[0];
    let key = server.auth_key("bob", Default::default()).await;
    let mut other = server.connect(3).await;
    other.register(3, "other", Some(&key)).await;
    server
        .state
        .tailnet
        .set_policy(
            Actor::Admin,
            r#"{
                "tagOwners": {"tag:web": ["alice@"]},
                "ssh": [{"action": "check", "src": ["alice@"], "dst": ["tag:web"],
                         "users": ["autogroup:nonroot"]}],
            }"#,
        )
        .await
        .unwrap();
    let login = |source: u8, ssh_user: &str, local_user: &str| {
        format!("/machine/ssh/action/{source}/to/2?ssh_user={ssh_user}&local_user={local_user}")
    };

    sign_in(&web.get(&login(1, "deploy", "deploy")).await.1);
    // The longest a login name may be.
    let longest = "a".repeat(255);
    sign_in(&web.get(&login(1, &longest, &longest)).await.1);

    let longer = "a".repeat(256);
    for refused in [
        // Another user's device.
        login(3, "deploy", "deploy"),
        // A login the rule does not allow, or not as that local user.
        login(1, "root", "root"),
        login(1, "deploy", "root"),
        login(1, &longer, &longer),
    ] {
        let (_, action) = web.get(&refused).await;
        assert_eq!(action["reject"], true, "{refused}: {action}");
    }
}

#[tokio::test]
async fn an_approval_counts_only_for_the_node_as_it_was_when_the_connection_was_held() {
    let (server, mut laptop, mut devices) = check_rule_setup(1, "12h").await;
    let tailnet = &server.state.tailnet;
    let web = &mut devices[0];
    let ask = root_login(1, 2);

    // The administrator is shown a connection from alice's laptop.
    let (id, wait) = sign_in(&web.get(&ask).await.1);
    let shown = tailnet.pending_ssh_check(&id).await.unwrap().unwrap();
    assert_eq!(shown.user.name, "alice");

    // Before they answer, the laptop logs in again, under a new node
    // key. Whoever is behind it now is not who the administrator was
    // asked about: the connection is no longer listed.
    let key = server.auth_key("alice", Default::default()).await;
    laptop.register(9, "laptop", Some(&key)).await;
    let node = tailnet.plugins().store.get_node(NodeId(1)).await.unwrap();
    assert_eq!(
        node.unwrap().node_key.to_string(),
        node_key(9),
        "the node logged in again"
    );
    assert!(tailnet.pending_ssh_check(&id).await.unwrap().is_none());
    assert_eq!(tailnet.pending_ssh_checks().await.unwrap(), []);

    // An approval of the id they were shown is turned down, so that
    // the administrator is not told they let someone in. It lets nothing
    // in and proves nothing: the device is told to hold on for a new
    // check.
    assert!(
        !tailnet
            .decide_ssh_check(Actor::Admin, &id, true)
            .await
            .unwrap()
    );
    let (_, action) = web.get(&wait).await;
    assert_eq!(action["accept"], Value::Null, "{action}");
    let (again, wait) = sign_in(&action);
    assert_ne!(again, id);
    assert!(tailnet.pending_ssh_check(&again).await.unwrap().is_some());
    assert!(web.get(&ask).await.1["holdAndDelegate"].is_string());

    // The same goes for a node that is given a new expiry. This time the
    // device is already waiting for the answer, as a real one is: it is
    // not left waiting for an answer nobody can give any more.
    let later = SystemTime::now() + Duration::from_secs(3600);
    let mut same = web.another();
    let ((_, action), ()) = tokio::join!(web.get(&wait), async {
        same.taken().await;
        tailnet
            .set_node_expiry(Actor::Admin, NodeId(1), Some(later))
            .await
            .unwrap();
    });
    assert!(tailnet.pending_ssh_check(&again).await.unwrap().is_none());
    assert!(
        !tailnet
            .decide_ssh_check(Actor::Admin, &again, true)
            .await
            .unwrap()
    );
    assert_eq!(action["accept"], Value::Null, "{action}");
    assert!(action["holdAndDelegate"].is_string(), "{action}");

    // And for an approval that was given in time, when the node changes
    // before the device hears of it.
    let (third, wait) = sign_in(&action);
    assert!(
        tailnet
            .decide_ssh_check(Actor::Admin, &third, true)
            .await
            .unwrap()
    );
    let later = SystemTime::now() + Duration::from_secs(7200);
    tailnet
        .set_node_expiry(Actor::Admin, NodeId(1), Some(later))
        .await
        .unwrap();
    let (_, action) = web.get(&wait).await;
    assert_eq!(action["accept"], Value::Null, "{action}");
    assert!(action["holdAndDelegate"].is_string(), "{action}");
    assert!(web.get(&ask).await.1["holdAndDelegate"].is_string());
}

#[tokio::test]
async fn one_source_cannot_use_up_the_checks_of_a_device_or_of_the_server() {
    let (server, _laptop, mut devices) = check_rule_setup(5, "always").await;
    let tailnet = &server.state.tailnet;
    // A second device of alice's: node 7.
    let key = server.auth_key("alice", Default::default()).await;
    let mut phone = server.connect(7).await;
    phone.register(7, "phone", Some(&key)).await;

    // The laptop opens connection after connection to one device. Only
    // the four newest wait; an older one is dropped for each new one.
    let mut opened = Vec::new();
    for _ in 0..4 {
        opened.push(sign_in(&devices[0].get(&root_login(1, 2)).await.1));
    }
    // The device is waiting on the oldest when that happens. It is told
    // why at once, and is not given a new one, which would push out the
    // next in turn.
    let mut waiting = server.connect(2).await;
    let oldest = opened[0].1.clone();
    let mut same = waiting.another();
    let (dropped, ()) = tokio::join!(waiting.get(&oldest), async {
        same.taken().await;
        for _ in 0..2 {
            opened.push(sign_in(&devices[0].get(&root_login(1, 2)).await.1));
        }
    });
    assert_eq!(
        dropped.1,
        json!({
            "reject": true,
            "message": "# This connection gave way to a newer one from the same device. Try again.\n"
        })
    );
    let waiting = tailnet.pending_ssh_checks().await.unwrap();
    assert_eq!(waiting.len(), 4);
    for (id, _) in &opened[..2] {
        assert!(tailnet.pending_ssh_check(id).await.unwrap().is_none());
        assert!(
            !tailnet
                .decide_ssh_check(Actor::Admin, id, true)
                .await
                .unwrap()
        );
    }
    // The phone's connection to that device is held like any other.
    assert!(devices[0].get(&root_login(7, 2)).await.1["holdAndDelegate"].is_string());

    // Nor can the laptop take the server's slots by spreading out: it
    // has sixteen in all.
    for (n, device) in devices.iter_mut().enumerate().skip(1).take(3) {
        for _ in 0..4 {
            let (_, action) = device.get(&root_login(1, 2 + n as u8)).await;
            assert!(action["holdAndDelegate"].is_string(), "{action}");
        }
    }
    let from_laptop = async |to: Option<u64>| {
        let waiting = tailnet.pending_ssh_checks().await.unwrap();
        waiting
            .iter()
            .filter(|check| check.source.id == NodeId(1))
            .filter(|check| to.is_none_or(|to| check.destination.id == NodeId(to)))
            .count()
    };
    assert_eq!(from_laptop(None).await, 16);

    // A connection to one more device is still held. It takes the place
    // of the oldest to a device that holds the most of the laptop's.
    let (_, held) = devices[4].get(&root_login(1, 6)).await;
    let (to_sixth, _) = sign_in(&held);
    assert_eq!(from_laptop(None).await, 16);
    assert_eq!(from_laptop(Some(6)).await, 1);
    assert_eq!(from_laptop(Some(2)).await, 3);

    // It is the devices that ask, so four of them could try to use up
    // the laptop's share and shut it out of every other device. However
    // often they ask, each only replaces its own, and the connection to
    // the sixth keeps waiting.
    for _ in 0..3 {
        for (n, device) in devices.iter_mut().enumerate().take(4) {
            let (_, action) = device.get(&root_login(1, 2 + n as u8)).await;
            assert!(action["holdAndDelegate"].is_string(), "{action}");
        }
    }
    assert_eq!(from_laptop(None).await, 16);
    assert!(
        tailnet
            .pending_ssh_check(&to_sixth)
            .await
            .unwrap()
            .is_some()
    );
    // Everyone else is still asked.
    let (_, action) = devices[4].get(&root_login(7, 6)).await;
    assert!(action["holdAndDelegate"].is_string(), "{action}");
}

#[tokio::test]
async fn a_proof_for_an_ssh_check_runs_out_with_the_period_and_with_the_login() {
    pause_clock();
    let server = server().await;
    let key = server.auth_key("alice", Default::default()).await;
    let mut laptop = server.connect(1).await;
    laptop.register(1, "laptop", Some(&key)).await;
    let mut desk = server.connect(2).await;
    let desk_key = server.auth_key("alice", Default::default()).await;
    desk.register(2, "desk", Some(&desk_key)).await;
    let mut tower = server.connect(3).await;
    let tower_key = server.auth_key("alice", Default::default()).await;
    tower.register(3, "tower", Some(&tower_key)).await;
    let mut cellar = server.connect(4).await;
    let cellar_key = server.auth_key("alice", Default::default()).await;
    cellar.register(4, "cellar", Some(&cellar_key)).await;
    let mut attic = server.connect(5).await;
    let attic_key = server.auth_key("alice", Default::default()).await;
    attic.register(5, "attic", Some(&attic_key)).await;
    let tailnet = &server.state.tailnet;
    let policy = |period: &str| {
        format!(
            r#"{{"ssh": [{{"action": "check", "src": ["alice@"], "dst": ["autogroup:self"],
                           "users": ["autogroup:nonroot"]{period}}}]}}"#
        )
    };
    let hourly = policy(r#", "checkPeriod": "1h""#);
    tailnet.set_policy(Actor::Admin, &hourly).await.unwrap();

    let ask = "/machine/ssh/action/1/to/2?ssh_user=alice&local_user=alice";
    let vouch = async |desk: &mut NoiseClient| {
        let (_, held) = desk.get(ask).await;
        let (id, wait) = sign_in(&held);
        assert!(
            tailnet
                .decide_ssh_check(Actor::Admin, &id, true)
                .await
                .unwrap()
        );
        assert_eq!(desk.get(&wait).await.1["accept"], true);
    };
    vouch(&mut desk).await;
    assert_eq!(desk.get(ask).await.1["accept"], true);
    // Under a rule that names a period the proof is for that device, as
    // on Tailscale, and whoever vouched was told so: it opens no other
    // device, whatever the rule says later.
    let to_tower = "/machine/ssh/action/1/to/3?ssh_user=alice&local_user=alice";
    let (under_period, wait) = sign_in(&tower.get(to_tower).await.1);
    let shown = tailnet.pending_ssh_check(&under_period).await.unwrap();
    assert_eq!(shown.unwrap().period, Some(Duration::from_secs(3600)));
    tailnet.set_policy(Actor::Admin, &policy("")).await.unwrap();
    assert!(tower.get(to_tower).await.1["holdAndDelegate"].is_string());
    // Nor does an approval asked for while the rule named a period,
    // although the rule names none by the time it is given.
    assert!(
        tailnet
            .decide_ssh_check(Actor::Admin, &under_period, true)
            .await
            .unwrap()
    );
    assert_eq!(tower.get(&wait).await.1["accept"], true);
    let to_cellar = "/machine/ssh/action/1/to/4?ssh_user=alice&local_user=alice";
    let (id, wait) = sign_in(&cellar.get(to_cellar).await.1);
    // Under a rule that names none, a proof given for one device counts
    // for the others too, and whoever vouches is shown that.
    let shown = tailnet.pending_ssh_check(&id).await.unwrap();
    assert_eq!(shown.unwrap().period, None);
    assert!(
        tailnet
            .decide_ssh_check(Actor::Admin, &id, true)
            .await
            .unwrap()
    );
    assert_eq!(cellar.get(&wait).await.1["accept"], true);
    let to_attic = "/machine/ssh/action/1/to/5?ssh_user=alice&local_user=alice";
    assert_eq!(attic.get(to_attic).await.1["accept"], true);
    tailnet.set_policy(Actor::Admin, &hourly).await.unwrap();
    // The proof was for connections from the laptop to the desk, not
    // the other way round, and not as root, which the rule refuses.
    let back = "/machine/ssh/action/2/to/1?ssh_user=alice&local_user=alice";
    assert!(laptop.get(back).await.1["holdAndDelegate"].is_string());
    let root = "/machine/ssh/action/1/to/2?ssh_user=root&local_user=root";
    assert_eq!(desk.get(root).await.1["reject"], true);
    // What the device says the rule made of the login name is checked.
    let forged = "/machine/ssh/action/1/to/2?ssh_user=alice&local_user=root";
    assert_eq!(desk.get(forged).await.1["reject"], true);

    // After the period she is asked again. Proofs are stored with the
    // time of day they were given at, so time passes for them by moving
    // them back.
    let pass = async |time: Duration| {
        let store = &tailnet.plugins().store;
        for mut proof in store.ssh_check_proofs(NodeId(1)).await.unwrap() {
            proof.at -= time;
            proof.for_every_device = proof.for_every_device.map(|at| at - time);
            store.put_ssh_check_proof(proof).await.unwrap();
        }
        tokio::time::advance(time).await;
        // The client answers the ping that was due meanwhile.
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    pass(Duration::from_secs(3601)).await;
    assert!(desk.get(ask).await.1["holdAndDelegate"].is_string());
    // A rule without a period gives a proof twelve hours.
    tailnet.set_policy(Actor::Admin, &policy("")).await.unwrap();
    assert_eq!(desk.get(ask).await.1["accept"], true);
    pass(Duration::from_secs(11 * 3600)).await;
    assert!(desk.get(ask).await.1["holdAndDelegate"].is_string());
    // A proof that says it is from the future, written by a clock that
    // was wrong, counts for nothing.
    vouch(&mut desk).await;
    pass(Duration::from_secs(1)).await;
    assert_eq!(desk.get(ask).await.1["accept"], true);
    let store = &tailnet.plugins().store;
    let proofs = store.ssh_check_proofs(NodeId(1)).await.unwrap();
    for mut proof in proofs.into_iter().filter(|p| p.destination == NodeId(2)) {
        let ahead = Duration::from_secs(3600);
        proof.at += ahead;
        proof.for_every_device = proof.for_every_device.map(|at| at + ahead);
        store.put_ssh_check_proof(proof).await.unwrap();
    }
    assert!(desk.get(ask).await.1["holdAndDelegate"].is_string());
    tailnet.set_policy(Actor::Admin, &hourly).await.unwrap();
    vouch(&mut desk).await;

    // A sign-in nobody completes is refused when its time is up.
    let (_, held) = laptop.get(back).await;
    let (_, wait) = sign_in(&held);
    let (status, action) = laptop.get(&wait).await;
    assert_eq!(status, 200);
    assert_eq!(
        action,
        json!({"reject": true, "message": "# Nobody confirmed the connection in time.\n"})
    );

    // Expiring the laptop's key ends what she vouched for, also once
    // the laptop has logged in again.
    assert_eq!(desk.get(ask).await.1["accept"], true);
    tailnet
        .set_node_expiry(Actor::Admin, NodeId(1), Some(SystemTime::now()))
        .await
        .unwrap();
    assert_eq!(desk.get(ask).await.1["reject"], true);
    let again = server.auth_key("alice", Default::default()).await;
    laptop.register(1, "laptop", Some(&again)).await;
    assert!(desk.get(ask).await.1["holdAndDelegate"].is_string());
}

#[tokio::test]
async fn an_approval_is_not_reused_by_another_rule_for_longer_than_it_was_given_for() {
    let server = server().await;
    for (n, name) in [(1, "laptop"), (2, "desk")] {
        let key = server.auth_key("alice", Default::default()).await;
        server.connect(n).await.register(n, name, Some(&key)).await;
    }
    let mut desk = server.connect(2).await;
    let tailnet = &server.state.tailnet;
    // Two check rules for the same two devices: root is asked about
    // every time, everyone else as the second rule says.
    let policy = |others: &str| {
        format!(
            r#"{{"ssh": [
                {{"action": "check", "src": ["alice@"], "dst": ["autogroup:self"],
                  "users": ["root"], "checkPeriod": "always"}},
                {{"action": "check", "src": ["alice@"], "dst": ["autogroup:self"],
                  "users": ["autogroup:nonroot"]{others}}},
            ]}}"#
        )
    };
    let hourly = policy(r#", "checkPeriod": "1h""#);
    tailnet.set_policy(Actor::Admin, &hourly).await.unwrap();
    let root = "/machine/ssh/action/1/to/2?ssh_user=root&local_user=root";
    let alice = "/machine/ssh/action/1/to/2?ssh_user=alice&local_user=alice";
    let vouch = async |desk: &mut NoiseClient, ask: &str, covers: Option<Duration>| {
        let (id, wait) = sign_in(&desk.get(ask).await.1);
        let shown = tailnet.pending_ssh_check(&id).await.unwrap().unwrap();
        assert_eq!(shown.period, covers);
        assert!(
            tailnet
                .decide_ssh_check(Actor::Admin, &id, true)
                .await
                .unwrap()
        );
        assert_eq!(desk.get(&wait).await.1["accept"], true);
    };
    let held = async |desk: &mut NoiseClient, ask: &str| {
        let (_, action) = desk.get(ask).await;
        assert!(action["holdAndDelegate"].is_string(), "{action}");
    };
    let pass = async |time: Duration| {
        let store = &tailnet.plugins().store;
        for mut proof in store.ssh_check_proofs(NodeId(1)).await.unwrap() {
            proof.at -= time;
            proof.for_every_device = proof.for_every_device.map(|at| at - time);
            store.put_ssh_check_proof(proof).await.unwrap();
        }
    };
    let hour = Duration::from_secs(3600);

    // An approval of a root login was shown as covering that connection
    // only. It lets no other login in, under either rule.
    vouch(&mut desk, root, Some(Duration::ZERO)).await;
    held(&mut desk, alice).await;
    held(&mut desk, root).await;
    tailnet.set_policy(Actor::Admin, &policy("")).await.unwrap();
    held(&mut desk, alice).await;
    tailnet.set_policy(Actor::Admin, &hourly).await.unwrap();

    // One given for an hour counts for an hour, also once the rule gives
    // twelve.
    vouch(&mut desk, alice, Some(hour)).await;
    assert_eq!(desk.get(alice).await.1["accept"], true);
    held(&mut desk, root).await;
    tailnet.set_policy(Actor::Admin, &policy("")).await.unwrap();
    assert_eq!(desk.get(alice).await.1["accept"], true);
    pass(hour + Duration::from_secs(1)).await;
    held(&mut desk, alice).await;

    // One given for twelve hours counts for an hour under a rule that
    // gives an hour.
    vouch(&mut desk, alice, None).await;
    tailnet.set_policy(Actor::Admin, &hourly).await.unwrap();
    assert_eq!(desk.get(alice).await.1["accept"], true);
    // An approval for a shorter time in between does not cut it short.
    vouch(&mut desk, root, Some(Duration::ZERO)).await;
    assert_eq!(desk.get(alice).await.1["accept"], true);
    pass(hour + Duration::from_secs(1)).await;
    held(&mut desk, alice).await;
    tailnet.set_policy(Actor::Admin, &policy("")).await.unwrap();
    assert_eq!(desk.get(alice).await.1["accept"], true);
    pass(hour * 11).await;
    held(&mut desk, alice).await;
}

#[tokio::test]
async fn a_proof_for_an_ssh_check_outlasts_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rustscale.db");
    let start = || async {
        let config = Config::from_toml(&format!(
            "server_url = \"http://localhost\"\n[derp]\nurls = []\n\
             [store]\nbackend = \"sqlite\"\npath = {path:?}"
        ))
        .unwrap();
        server_from(config).await
    };
    let ask = "/machine/ssh/action/1/to/2?ssh_user=alice&local_user=alice";
    let to_tower = "/machine/ssh/action/1/to/3?ssh_user=alice&local_user=alice";
    {
        let server = start().await;
        for (n, name) in [(1, "laptop"), (2, "desk"), (3, "tower")] {
            let key = server.auth_key("alice", Default::default()).await;
            server.connect(n).await.register(n, name, Some(&key)).await;
        }
        let tailnet = &server.state.tailnet;
        let policy = r#"{"ssh": [{"action": "check", "src": ["alice@"],
            "dst": ["autogroup:self"], "users": ["autogroup:nonroot"]}]}"#;
        tailnet.set_policy(Actor::Admin, policy).await.unwrap();
        let mut desk = server.connect(2).await;
        let (id, wait) = sign_in(&desk.get(ask).await.1);
        assert!(
            tailnet
                .decide_ssh_check(Actor::Admin, &id, true)
                .await
                .unwrap()
        );
        assert_eq!(desk.get(&wait).await.1["accept"], true);
    }

    // A server started on the same database still knows that she proved
    // herself, for the device she did it for and, under a rule without
    // a period, for the others.
    let server = start().await;
    let mut desk = server.connect(2).await;
    assert_eq!(desk.get(ask).await.1["accept"], true);
    let mut tower = server.connect(3).await;
    assert_eq!(tower.get(to_tower).await.1["accept"], true);
    // What the proof was tied to is kept with it: once the laptop's key
    // is given another expiry, she is asked again.
    let later = SystemTime::now() + Duration::from_secs(3600);
    let tailnet = &server.state.tailnet;
    tailnet
        .set_node_expiry(Actor::Admin, NodeId(1), Some(later))
        .await
        .unwrap();
    assert!(desk.get(ask).await.1["holdAndDelegate"].is_string());
}
