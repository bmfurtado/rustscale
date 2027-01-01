//! The API under `/api/v2`, called by Tailscale's own Go API client, and
//! what it creates used by official Tailscale clients.
//!
//! Run with: cargo test -p rustscale-server -- --ignored

// The clients relay through the server's own relay.
#![cfg(feature = "derp-server")]

use std::path::Path;
use std::time::Duration;

use rustscale_harness::{
    ApiClient, EmbeddedRelay, Nameserver, Network, RustscaleProcess, TailscaleNode,
    provider_acceptance_tests, require_docker,
};
use serde_json::{Value, json};

/// What a tailnet with Tailscale's Kubernetes operator has: the
/// operator's tag owns the tag of the proxies it creates.
const POLICY: &str = r#"{
    "tagOwners": {
        "tag:k8s-operator": [],
        "tag:k8s": ["tag:k8s-operator"],
        "tag:other": []
    },
    "acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]
}"#;

fn named<'a>(devices: &'a Value, hostname: &str) -> &'a Value {
    let devices = devices.as_array().unwrap();
    let found = devices.iter().find(|device| device["hostname"] == hostname);
    found.unwrap_or_else(|| panic!("no device {hostname} in {devices:?}"))
}

/// The calls Tailscale's Kubernetes operator makes, through the library
/// it makes them with: a token for its OAuth client, a pre-auth key for
/// a proxy with the tag its own tag owns, and the proxy's device
/// deleted at the end. In between, an official client joins with that
/// key and is what the API says it is.
#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn tailscales_api_client_creates_a_key_a_device_joins_with_and_manages_the_device() {
    require_docker!();
    let net = Network::create().unwrap();
    let relay = EmbeddedRelay::new().unwrap();
    let bin = Path::new(env!("CARGO_BIN_EXE_rustscale"));
    let server = RustscaleProcess::start(bin, &relay.rustscale_config()).unwrap();
    server.set_policy(POLICY).unwrap();
    server.create_user("alice").unwrap();
    let alices_key = server.create_auth_key("alice", &[]).unwrap();
    // Nobody joins with this one.
    server.create_auth_key("alice", &[]).unwrap();

    let scopes = ["auth_keys", "devices:core"];
    let (id, secret) = server
        .create_oauth_client(&scopes, &["tag:k8s-operator"])
        .unwrap();
    let api = ApiClient::new(server.port(), &id, &secret).unwrap();

    // Only for the tags that are the client's to give.
    for tags in [&["tag:other"][..], &["tag:k8s", "tag:other"], &[]] {
        let mut args = vec!["create-key"];
        args.extend_from_slice(tags);
        let refused = api.call(&args).unwrap().unwrap_err();
        assert_eq!(refused.status, 400, "{tags:?}: {refused:?}");
    }
    // Nothing was created; the administrator's keys for alice are listed.
    let ids = |keys: Value| -> Vec<Value> {
        let keys = keys.as_array().unwrap();
        keys.iter().map(|key| key["id"].clone()).collect()
    };
    let before = ids(api.ok(&["keys"]).unwrap());
    assert_eq!(before.len(), 2, "{before:?}");
    let key = api.ok(&["create-key", "tag:k8s"]).unwrap();
    let key_id = key["id"].as_str().unwrap();
    let key_text = key["key"].as_str().unwrap();
    assert_eq!(key["description"], "harness");
    assert_eq!(
        key["capabilities"]["devices"]["create"]["tags"],
        json!(["tag:k8s"])
    );

    // An official client joins with it, as a device of its tag and of
    // no user, and reaches a user's device.
    let proxy = TailscaleNode::start(&net, "proxy").unwrap();
    let laptop = TailscaleNode::start(&net, "laptop").unwrap();
    server.join(&proxy, key_text);
    server.join(&laptop, &alices_key);
    proxy
        .wait_for_peers(1, Duration::from_secs(30))
        .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", server.logs()));
    laptop.wait_for_peers(1, Duration::from_secs(30)).unwrap();
    let status = proxy.status().unwrap();
    assert_eq!(status["Self"]["Tags"], json!(["tag:k8s"]), "{status:#}");
    let out = laptop
        .ping(&proxy.ipv4().unwrap())
        .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", server.logs()));
    assert!(out.contains("pong"), "{out}");
    let nodes = server.nodes().unwrap();
    let listed = nodes.iter().find(|n| n["hostname"] == "proxy").unwrap();
    assert_eq!(listed["user"], Value::Null, "{listed}");

    // The key was for one device.
    let spent = api.ok(&["get-key", key_id]).unwrap();
    assert_eq!(spent["invalid"], true, "{spent}");
    assert_eq!(spent["key"], "", "a key is shown once: {spent}");
    let second = TailscaleNode::start(&net, "second").unwrap();
    let up = second
        .up(&server.login_server(), key_text, Duration::from_secs(60))
        .unwrap();
    assert!(!up.success, "{}", up.output);

    // The devices, as Tailscale's client reads them.
    let devices = api.ok(&["devices"]).unwrap();
    assert_eq!(devices.as_array().unwrap().len(), 2, "{devices}");
    let device = named(&devices, "proxy");
    let device_id = device["nodeId"].as_str().unwrap().to_owned();
    assert_eq!(device["id"], device["nodeId"]);
    assert_eq!(device["name"], "proxy.rustscale.internal");
    assert_eq!(device["tags"], json!(["tag:k8s"]));
    assert_eq!(device["user"], "tagged-devices");
    assert_eq!(device["authorized"], true);
    assert_eq!(device["connectedToControl"], true);
    assert_eq!(device["os"], "linux");
    assert_eq!(device["addresses"][0], proxy.ipv4().unwrap());
    assert_eq!(
        device["nodeKey"], status["Self"]["PublicKey"],
        "{device} {status:#}"
    );
    let version = device["clientVersion"].as_str().unwrap();
    assert!(!version.is_empty(), "{device}");
    assert_eq!(named(&devices, "laptop")["user"], "alice@local");
    assert_eq!(named(&devices, "laptop")["tags"], Value::Null);
    // Asked for alone it is the same, but for the time it was last seen:
    // it is connected, so that is the time of each answer.
    let mut alone = api.ok(&["device", &device_id]).unwrap();
    assert!(
        alone["lastSeen"].as_str().unwrap() >= device["lastSeen"].as_str().unwrap(),
        "{alone}"
    );
    alone["lastSeen"] = device["lastSeen"].clone();
    assert_eq!(&alone, device);

    // Tags: what the client holds or owns, and the device is told.
    let refused = api.call(&["set-tags", &device_id, "tag:other"]).unwrap();
    assert_eq!(refused.unwrap_err().status, 400);
    api.ok(&["set-tags", &device_id, "tag:k8s-operator"])
        .unwrap();
    server.wait_until(
        "the device has its new tag",
        Duration::from_secs(30),
        || proxy.status().unwrap()["Self"]["Tags"] == json!(["tag:k8s-operator"]),
    );

    // Named by its full name, the device is known to its peers by the
    // new name; without a name it goes by its hostname again.
    api.ok(&["rename", &device_id, "ingress.rustscale.internal"])
        .unwrap();
    let renamed_to = |name: &str| {
        let status = laptop.status().unwrap();
        let peers = status["Peer"].as_object().unwrap();
        peers.values().any(|peer| peer["DNSName"] == name)
    };
    server.wait_until(
        "the laptop knows the new name",
        Duration::from_secs(30),
        || renamed_to("ingress.rustscale.internal."),
    );
    let taken = api.call(&["rename", &device_id, "laptop"]).unwrap();
    assert_eq!(taken.unwrap_err().status, 409);
    api.ok(&["rename", &device_id]).unwrap();
    server.wait_until(
        "the laptop knows the old name",
        Duration::from_secs(30),
        || renamed_to("proxy.rustscale.internal."),
    );

    // A token asked for with less than the client's scopes does less,
    // and what is not a client's secret gets no token at all.
    let reading = api.clone().with_scopes(&["devices:core:read"]);
    assert_eq!(
        reading.ok(&["devices"]).unwrap().as_array().unwrap().len(),
        2
    );
    for args in [
        &["delete-device", device_id.as_str()][..],
        &["set-tags", &device_id, "tag:k8s"],
        &["rename", &device_id, "ingress"],
        &["keys"],
        &["create-key", "tag:k8s"],
    ] {
        let refused = reading.call(args).unwrap().unwrap_err();
        assert_eq!(refused.status, 403, "{args:?}: {refused:?}");
    }
    let more = api.clone().with_scopes(&["all"]);
    assert!(more.call(&["devices"]).is_err());
    let none = ApiClient::new(server.port(), &id, "tskey-client-nonsense").unwrap();
    assert!(none.call(&["devices"]).is_err());

    // Deleted through the API, the device is gone for its peers too.
    api.ok(&["delete-device", &device_id]).unwrap();
    server.wait_until(
        "the laptop no longer sees the proxy",
        Duration::from_secs(30),
        || {
            let status = laptop.status().unwrap();
            status["Peer"]
                .as_object()
                .is_none_or(|peers| peers.is_empty())
        },
    );
    let nodes = server.nodes().unwrap();
    let names: Vec<_> = nodes.iter().map(|n| n["hostname"].clone()).collect();
    assert_eq!(names, ["laptop"]);
    for args in [
        &["device", device_id.as_str()][..],
        &["delete-device", &device_id],
    ] {
        let refused = api.call(args).unwrap().unwrap_err();
        assert_eq!(refused.status, 404, "{args:?}: {refused:?}");
    }

    api.ok(&["delete-key", key_id]).unwrap();
    // Those the devices joined with are left out as well.
    assert_eq!(ids(api.ok(&["keys"]).unwrap()), before[1..]);
    // As on Tailscale it can still be read.
    let deleted = api.ok(&["get-key", key_id]).unwrap();
    assert_eq!(deleted["invalid"], true, "{deleted}");
    assert_eq!(deleted["revoked"], spent["revoked"], "{deleted}");
}

/// Device approval, managed as a program using Tailscale's library does:
/// switched on, it makes a new device wait, which then joins without a
/// new login once approved and is out again when that is taken back.
#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn tailscales_api_client_switches_device_approval_and_approves_a_waiting_device() {
    require_docker!();
    let net = Network::create().unwrap();
    let relay = EmbeddedRelay::new().unwrap();
    let bin = Path::new(env!("CARGO_BIN_EXE_rustscale"));
    let server = RustscaleProcess::start(bin, &relay.rustscale_config()).unwrap();
    server.create_user("alice").unwrap();
    let key = server.create_auth_key("alice", &["--reusable"]).unwrap();
    let scopes = ["devices:core", "feature_settings"];
    let (id, secret) = server.create_oauth_client(&scopes, &[]).unwrap();
    let api = ApiClient::new(server.port(), &id, &secret).unwrap();

    let member = TailscaleNode::start(&net, "member").unwrap();
    server.join(&member, &key);
    assert_eq!(
        api.ok(&["settings"]).unwrap()["devicesApprovalOn"],
        json!(false)
    );
    api.ok(&["set-device-approval", "true"]).unwrap();
    assert_eq!(
        api.ok(&["settings"]).unwrap()["devicesApprovalOn"],
        json!(true)
    );

    let newcomer = TailscaleNode::start(&net, "newcomer").unwrap();
    let up = newcomer
        .up(&server.login_server(), &key, Duration::from_secs(15))
        .unwrap();
    assert!(!up.success, "{}", up.output);
    assert_eq!(newcomer.backend_state().unwrap(), "NeedsMachineAuth");
    let devices = api.ok(&["devices"]).unwrap();
    // The member was there before and is not asked to wait.
    assert_eq!(named(&devices, "member")["authorized"], true);
    let waiting = named(&devices, "newcomer");
    assert_eq!(waiting["authorized"], false, "{waiting}");
    let waiting = waiting["id"].as_str().unwrap();

    api.ok(&["authorize", waiting]).unwrap();
    newcomer
        .wait_running(Duration::from_secs(30))
        .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", server.logs()));
    newcomer.wait_for_peers(1, Duration::from_secs(30)).unwrap();
    let out = newcomer
        .ping(&member.ipv4().unwrap())
        .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", server.logs()));
    assert!(out.contains("pong"), "{out}");

    api.ok(&["deauthorize", waiting]).unwrap();
    newcomer
        .wait_for_state("NeedsMachineAuth", Duration::from_secs(30))
        .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", server.logs()));
}

/// `tailscale up` takes an OAuth client's secret for an auth key: the
/// client asks the API for a key with it and joins with that, for one
/// device, of the tags it asked for. Ephemeral unless told otherwise.
#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn a_device_joins_with_an_oauth_clients_secret_as_its_auth_key() {
    require_docker!();
    let net = Network::create().unwrap();
    let relay = EmbeddedRelay::new().unwrap();
    let bin = Path::new(env!("CARGO_BIN_EXE_rustscale"));
    let server = RustscaleProcess::start(bin, &relay.rustscale_config()).unwrap();
    server.set_policy(POLICY).unwrap();
    let (_, secret) = server
        .create_oauth_client(&["auth_keys"], &["tag:k8s-operator"])
        .unwrap();
    let login_server = server.login_server();
    let up = |node: &TailscaleNode, key: &str, tag: &str| {
        node.up_asking_for_tags(&login_server, key, &[tag], Duration::from_secs(60))
            .unwrap()
    };

    let runner = TailscaleNode::start(&net, "runner").unwrap();
    let key = format!("{secret}?baseURL={login_server}");
    let refused = up(&runner, &key, "tag:other");
    assert!(!refused.success, "{}", refused.output);
    assert_eq!(server.nodes().unwrap(), Vec::<Value>::new());
    let joined = up(&runner, &key, "tag:k8s");
    assert!(
        joined.success,
        "{}\nServer log:\n{}",
        joined.output,
        server.logs()
    );
    let status = runner.status().unwrap();
    assert_eq!(status["Self"]["Tags"], json!(["tag:k8s"]), "{status:#}");

    // Kept when it disconnects if the secret says so.
    let kept = TailscaleNode::start(&net, "kept").unwrap();
    let joined = up(&kept, &format!("{key}&ephemeral=false"), "tag:k8s");
    assert!(joined.success, "{}", joined.output);
    let nodes = server.nodes().unwrap();
    let ephemeral = |name: &str| {
        let node = nodes.iter().find(|node| node["hostname"] == name);
        node.unwrap_or_else(|| panic!("{nodes:#?}"))["ephemeral"].clone()
    };
    assert_eq!(
        (ephemeral("runner"), ephemeral("kept")),
        (json!(true), json!(false))
    );
}

/// A subnet router's routes reach its peers once they are enabled with
/// Tailscale's library, and leave them when that is taken back.
#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn tailscales_api_client_enables_the_routes_of_a_subnet_router() {
    require_docker!();
    let net = Network::create().unwrap();
    let relay = EmbeddedRelay::new().unwrap();
    let bin = Path::new(env!("CARGO_BIN_EXE_rustscale"));
    let server = RustscaleProcess::start(bin, &relay.rustscale_config()).unwrap();
    server.create_user("alice").unwrap();
    let key = server.create_auth_key("alice", &["--reusable"]).unwrap();
    let scopes = ["devices:core:read", "devices:routes"];
    let (id, secret) = server.create_oauth_client(&scopes, &[]).unwrap();
    let api = ApiClient::new(server.port(), &id, &secret).unwrap();

    let router = TailscaleNode::start(&net, "router").unwrap();
    let laptop = TailscaleNode::start(&net, "laptop").unwrap();
    server.join(&router, &key);
    server.join(&laptop, &key);
    laptop.wait_for_peers(1, Duration::from_secs(30)).unwrap();
    router
        .set(&["--advertise-routes=10.33.0.0/16,10.34.0.0/16"])
        .unwrap();
    let devices = api.ok(&["devices"]).unwrap();
    let router_id = named(&devices, "router")["nodeId"].as_str().unwrap();
    let advertised = json!(["10.33.0.0/16", "10.34.0.0/16"]);
    server.wait_until(
        "the API shows what is advertised",
        Duration::from_secs(30),
        || {
            let routes = api.ok(&["routes", router_id]).unwrap();
            assert_eq!(routes["enabledRoutes"], json!([]), "{routes}");
            routes["advertisedRoutes"] == advertised
        },
    );

    let served = || {
        let status = laptop.status().unwrap();
        let peers = status["Peer"].as_object().unwrap();
        peers.values().next().unwrap()["PrimaryRoutes"].clone()
    };
    assert_eq!(served(), Value::Null);
    api.ok(&["set-routes", router_id, "10.33.0.0/16"]).unwrap();
    server.wait_until(
        "the laptop is given the enabled route",
        Duration::from_secs(30),
        || served() == json!(["10.33.0.0/16"]),
    );
    assert_eq!(
        api.ok(&["routes", router_id]).unwrap(),
        json!({"advertisedRoutes": advertised, "enabledRoutes": ["10.33.0.0/16"]})
    );
    let reading = api.clone().with_scopes(&["devices:core:read"]);
    for args in [
        &["routes", router_id][..],
        &["set-routes", router_id, "10.34.0.0/16"],
    ] {
        let refused = reading.call(args).unwrap().unwrap_err();
        assert_eq!(refused.status, 403, "{args:?}: {refused:?}");
    }
    api.ok(&["set-routes", router_id]).unwrap();
    server.wait_until(
        "the laptop no longer has the route",
        Duration::from_secs(30),
        || served() == Value::Null,
    );
}

/// Switched off with Tailscale's library, a key's expiry is gone from
/// the client's own view and its peers', and is back at the same time
/// when switched on. Expired through the API, the device is cut off and
/// has to log in again.
#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn a_devices_key_expiry_is_switched_and_its_key_expired_through_the_api() {
    require_docker!();
    let net = Network::create().unwrap();
    let relay = EmbeddedRelay::new().unwrap();
    let bin = Path::new(env!("CARGO_BIN_EXE_rustscale"));
    let server = RustscaleProcess::start(bin, &relay.rustscale_config()).unwrap();
    server.create_user("alice").unwrap();
    let key = server.create_auth_key("alice", &["--reusable"]).unwrap();
    let (id, secret) = server.create_oauth_client(&["devices:core"], &[]).unwrap();
    let api = ApiClient::new(server.port(), &id, &secret).unwrap();

    let phone = TailscaleNode::start(&net, "phone").unwrap();
    let laptop = TailscaleNode::start(&net, "laptop").unwrap();
    server.join(&phone, &key);
    server.join(&laptop, &key);
    laptop.wait_for_peers(1, Duration::from_secs(30)).unwrap();
    let devices = api.ok(&["devices"]).unwrap();
    let phone_id = named(&devices, "phone")["nodeId"].as_str().unwrap();
    let own_expiry = || phone.status().unwrap()["Self"]["KeyExpiry"].clone();
    let original = own_expiry();
    assert!(original.is_string(), "{original}");

    api.ok(&["set-key-expiry", phone_id, "off"]).unwrap();
    server.wait_until(
        "the phone's key no longer expires",
        Duration::from_secs(30),
        || own_expiry() == Value::Null,
    );
    let device = api.ok(&["device", phone_id]).unwrap();
    assert_eq!(device["keyExpiryDisabled"], true, "{device}");
    api.ok(&["set-key-expiry", phone_id, "on"]).unwrap();
    server.wait_until(
        "the phone's key expires when it was to",
        Duration::from_secs(30),
        || own_expiry() == original,
    );

    let token = server.api_token(&id, &secret).unwrap();
    server.api_expire_device(&token, phone_id).unwrap();
    phone
        .wait_for_state("NeedsLogin", Duration::from_secs(60))
        .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", server.logs()));
    server.wait_until(
        "the laptop is cut off from the phone",
        Duration::from_secs(30),
        || {
            laptop
                .peer("phone")
                .unwrap()
                .is_none_or(|peer| peer["Expired"] == true)
        },
    );
    assert_eq!(laptop.backend_state().unwrap(), "Running");
}

/// A person calls the API through Tailscale's own client with an access
/// token made on the command line: a key they create joins a device as
/// theirs, they see the users and give one a role, they find both among
/// their keys, and the token ends when it is revoked.
#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn a_person_calls_the_api_with_their_own_access_token() {
    require_docker!();
    let net = Network::create().unwrap();
    let relay = EmbeddedRelay::new().unwrap();
    let bin = Path::new(env!("CARGO_BIN_EXE_rustscale"));
    let server = RustscaleProcess::start(bin, &relay.rustscale_config()).unwrap();
    server.create_user("alice").unwrap();
    server.create_user("bob").unwrap();
    server.create_auth_key("bob", &[]).unwrap();
    let create = ["api-tokens", "create", "--user", "alice", "--days", "7"];
    assert!(server.admin(&create).is_err(), "a member has no token");
    server
        .admin(&["users", "set-role", "alice", "it-admin"])
        .unwrap();
    let made = server.admin(&create).unwrap();
    let token_id = made["id"].as_str().unwrap();
    let api = ApiClient::with_token(server.port(), made["token"].as_str().unwrap()).unwrap();

    let key = api.ok(&["create-key"]).unwrap();
    let unused = api.ok(&["create-key"]).unwrap();
    let laptop = TailscaleNode::start(&net, "laptop").unwrap();
    server.join(&laptop, key["key"].as_str().unwrap());
    let devices = api.ok(&["devices"]).unwrap();
    assert_eq!(named(&devices, "laptop")["user"], "alice@local");

    // They see who has devices, and give bob a role but not themselves.
    let users = api.ok(&["users"]).unwrap();
    let user = |login: &str| {
        let users = users.as_array().unwrap();
        users.iter().find(|u| u["loginName"] == login).unwrap()
    };
    let (alice, bob) = (user("alice@local"), user("bob@local"));
    assert_eq!(alice["role"], "it-admin");
    assert_eq!(alice["deviceCount"], 1);
    assert_eq!(alice["currentlyConnected"], true);
    assert_eq!(alice["status"], "active");
    assert_eq!(bob["deviceCount"], 0);
    assert_eq!(bob["currentlyConnected"], false);
    let id = |user: &Value| user["id"].as_str().unwrap().to_owned();
    api.ok(&["set-role", &id(bob), "auditor"]).unwrap();
    let changed = api.ok(&["user", &id(bob)]).unwrap();
    assert_eq!(changed["role"], "auditor", "{changed}");
    let auditors = api.ok(&["users", "auditor"]).unwrap();
    assert_eq!(auditors, json!([changed]));
    let refused = api.call(&["set-role", &id(alice), "owner"]).unwrap();
    assert_eq!(refused.unwrap_err().status, 403);

    let own = api.ok(&["own-keys"]).unwrap();
    let kinds: Vec<_> = own.as_array().unwrap().iter().collect();
    assert_eq!(kinds.len(), 2, "{own}");
    assert_eq!(kinds[0]["id"], unused["id"]);
    assert_eq!(kinds[1]["id"], token_id);
    assert_eq!(kinds[1]["keyType"], "api");
    let all = api.ok(&["keys"]).unwrap();
    assert_eq!(all.as_array().unwrap().len(), 3, "bob's too: {all}");
    // The one the laptop joined with is over, and only read by its id.
    let spent = api.ok(&["get-key", key["id"].as_str().unwrap()]).unwrap();
    assert_eq!(spent["invalid"], true, "{spent}");

    server
        .admin(&["api-tokens", "delete", "--id", token_id])
        .unwrap();
    let refused = api.call(&["devices"]).unwrap().unwrap_err();
    assert_eq!(refused.status, 401, "{refused:?}");
    assert_eq!(laptop.backend_state().unwrap(), "Running");
}

/// The acceptance tests of Tailscale's Terraform provider, unmodified,
/// for the policy file as a resource and as a data source, for its data
/// source of the devices, and for its resources of a device's approval,
/// key expiry, routes and tags; those of the tags first set a policy file that
/// defines them. The one for pre-auth keys creates one without tags, so
/// it runs with a person's access token. Most also compare with an older release of the
/// provider. The others need more of the API than this server has.
#[test]
#[ignore = "needs docker and go; run in the integration CI job"]
fn tailscales_terraform_provider_manages_the_policy_file_and_tags_devices() {
    require_docker!();
    let net = Network::create().unwrap();
    let relay = EmbeddedRelay::new().unwrap();
    let bin = Path::new(env!("CARGO_BIN_EXE_rustscale"));
    let server = RustscaleProcess::start(bin, &relay.rustscale_config()).unwrap();
    server.create_user("alice").unwrap();
    let key = server.create_auth_key("alice", &[]).unwrap();
    let device = TailscaleNode::start(&net, "managed").unwrap();
    server.join(&device, &key);

    let scopes = ["devices:core", "devices:routes", "dns", "policy_file"];
    let tags = ["tag:a", "tag:b", "tag:c"];
    let (id, secret) = server.create_oauth_client(&scopes, &tags).unwrap();
    let api = ApiClient::new(server.port(), &id, &secret).unwrap();
    let devices = api.ok(&["devices"]).unwrap();
    let name = named(&devices, "managed")["name"].as_str().unwrap();
    let token = server.api_token(&id, &secret).unwrap();
    provider_acceptance_tests(
        server.port(),
        &token,
        name,
        &[
            "TestAccACL",
            "TestAccACL_resetOnDestroy",
            "TestAccTailscaleACL",
            "TestAccTailscaleACL_UpgradeToPluginFramework",
            "TestAccTailscaleDeviceAuthorization",
            "TestAccTailscaleDeviceAuthorization_UsesNodeID",
            "TestAccTailscaleDeviceKey",
            "TestAccTailscaleDeviceKey_UsesNodeID",
            "TestAccTailscaleDeviceSubnetRoutes",
            "TestAccTailscaleDeviceTags",
            "TestAccTailscaleDeviceTags_UsesNodeID",
            "TestAccTailscaleDNSNameservers",
            "TestAccTailscaleDNSPreferences",
            "TestAccTailscaleDNSPreferences_UpgradeToPluginFramework",
            "TestAccTailscaleDNSSearchPaths",
            "TestAccTailscaleDNSSplitNameservers",
            "TestAccTailscaleDNSSplitNameServers_UpgradeToPluginFramework",
        ],
    )
    .unwrap_or_else(|e| panic!("{e:#}\nServer log:\n{}", server.logs()));

    server
        .admin(&["users", "set-role", "alice", "admin"])
        .unwrap();
    let made = server
        .admin(&["api-tokens", "create", "--user", "alice"])
        .unwrap();
    provider_acceptance_tests(
        server.port(),
        made["token"].as_str().unwrap(),
        name,
        &["TestAccTailscaleTailnetKey"],
    )
    .unwrap_or_else(|e| panic!("{e:#}\nServer log:\n{}", server.logs()));

    // What the last of the device's tests left, as the device itself has it.
    let status = device.status().unwrap();
    assert_eq!(
        status["Self"]["Tags"],
        json!(["tag:a", "tag:b"]),
        "{status:#}"
    );

    // This one compares two answers in full. A connected device is last
    // seen at the time of each answer, so they agree once it is gone.
    drop(device);
    server.wait_until("the device is offline", Duration::from_secs(90), || {
        let devices = api.ok(&["devices"]).unwrap();
        named(&devices, "managed")["connectedToControl"] == false
    });
    provider_acceptance_tests(server.port(), &token, name, &["TestAccTailscaleDevices"])
        .unwrap_or_else(|e| panic!("{e:#}\nServer log:\n{}", server.logs()));
}

/// DNS settings the configuration file leaves open are set through the
/// API: a connected official client uses them at once, and still does
/// after the server restarted.
#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn a_connected_client_uses_dns_settings_set_through_the_api() {
    require_docker!();
    let net = Network::create().unwrap();
    let relay = EmbeddedRelay::new().unwrap();
    let everything = Nameserver::start(
        &net,
        &[
            ("www.example.test", "10.1.1.1"),
            ("db.corp.test", "10.6.6.6"),
        ],
    )
    .unwrap();
    let corp = Nameserver::start(&net, &[("db.corp.test", "10.9.8.7")]).unwrap();
    let bin = Path::new(env!("CARGO_BIN_EXE_rustscale"));
    let config = format!(
        "[dns]\nsearch_domains = [\"fixed.test\"]\n{}",
        relay.rustscale_config()
    );
    let mut server = RustscaleProcess::start(bin, &config).unwrap();
    server.create_user("alice").unwrap();
    let key = server.create_auth_key("alice", &["--reusable"]).unwrap();
    let (id, secret) = server.create_oauth_client(&["dns"], &[]).unwrap();
    let api = ApiClient::new(server.port(), &id, &secret).unwrap();
    let laptop = TailscaleNode::start(&net, "laptop").unwrap();
    let web = TailscaleNode::start(&net, "web").unwrap();
    server.join(&laptop, &key);
    server.join(&web, &key);
    laptop.wait_for_peers(1, Duration::from_secs(30)).unwrap();
    let ours = |field: &str, wanted: &Value| {
        let status = laptop.dns_status().unwrap();
        status[field] == *wanted
    };
    let resolves = |name: &str, address: &str| {
        laptop
            .resolve(name)
            .is_ok_and(|found| found == [address.to_owned()])
    };

    let global = everything.ip().to_string();
    api.ok(&["set-nameservers", &global]).unwrap();
    let split = api
        .ok(&["set-split-dns", "corp.test", &corp.ip().to_string()])
        .unwrap();
    assert_eq!(split, json!({"corp.test": [corp.ip().to_string()]}));
    server.wait_until(
        "the client has the nameserver",
        Duration::from_secs(30),
        || ours("Resolvers", &json!([{"Addr": global}])),
    );
    server.wait_until("each nameserver is asked", Duration::from_secs(30), || {
        resolves("db.corp.test", "10.9.8.7") && resolves("www.example.test", "10.1.1.1")
    });

    // The file has the search domains.
    let refused = api
        .call(&["set-search-paths", "other.test"])
        .unwrap()
        .unwrap_err();
    assert_eq!(refused.status, 400, "{refused:?}");
    assert!(
        refused.message.contains("dns.search_domains"),
        "{refused:?}"
    );

    for (switch, on) in [("off", false), ("on", true)] {
        api.ok(&["set-magic-dns", switch]).unwrap();
        server.wait_until(
            "the client is told of MagicDNS",
            Duration::from_secs(30),
            || laptop.dns_status().unwrap()["CurrentTailnet"]["MagicDNSEnabled"] == on,
        );
    }
    let address = web.ipv4().unwrap();
    assert!(resolves("web.rustscale.internal", &address));

    // The server kept them, and a client that connects again has them.
    laptop.down().unwrap();
    server.restart().unwrap();
    laptop.reconnect(&server.login_server()).unwrap();
    laptop
        .wait_running(Duration::from_secs(60))
        .unwrap_or_else(|e| panic!("{e}\nServer log:\n{}", server.logs()));
    let kept = api.ok(&["dns"]).unwrap();
    assert_eq!(kept["nameservers"], json!([{"address": global}]), "{kept}");
    assert_eq!(kept["searchPaths"], json!(["fixed.test"]), "{kept}");
    server.wait_until(
        "the client has the nameserver again",
        Duration::from_secs(30),
        || ours("Resolvers", &json!([{"Addr": global}])),
    );
}
