//! Tailscale's Kubernetes operator, unmodified and installed from its
//! Helm chart into a kind cluster, with rustscale as its control server
//! and its API.
//!
//! Needs Docker, `kind`, `kubectl` and `helm`.
//! Run with: cargo test -p rustscale-server --test k8s_operator -- --ignored

// The clients relay through the server's own relay.
#![cfg(feature = "derp-server")]

use std::path::Path;
use std::time::{Duration, Instant};

use rustscale_harness::{
    EmbeddedRelay, KindCluster, RustscaleProcess, TailscaleNode, require_docker, tailscale_version,
};
use serde_json::{Value, json};

/// What Tailscale's instructions for the operator have a tailnet's
/// policy say: the operator's tag owns the tag of the proxies it makes.
const POLICY: &str = r#"{
    "tagOwners": {
        "tag:k8s-operator": [],
        "tag:k8s": ["tag:k8s-operator"]
    },
    "acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]
}"#;

const NAMESPACE: &str = "tailscale";

/// Proxies get this class: the test server's relay speaks plain HTTP,
/// which a client uses only when told to.
const PROXY_CLASS: &str = r#"
apiVersion: tailscale.com/v1alpha1
kind: ProxyClass
metadata:
  name: plain-http-relay
spec:
  statefulSet:
    pod:
      tailscaleContainer:
        env:
          - name: TS_DEBUG_USE_DERP_HTTP
            value: "true"
"#;

/// A pod that greets whoever connects, and a Service for it that asks
/// the operator to expose it on the tailnet as `kind-greeter`.
fn workload(image: &str) -> String {
    format!(
        r#"
apiVersion: v1
kind: Pod
metadata:
  name: greeter
  labels:
    app: greeter
spec:
  containers:
    - name: greeter
      image: {image}
      command: ["sh", "-c", "while true; do echo hello-from-kind | nc -l -p 8080; done"]
---
apiVersion: v1
kind: Service
metadata:
  name: greeter
  annotations:
    tailscale.com/expose: "true"
    tailscale.com/hostname: kind-greeter
spec:
  selector:
    app: greeter
  ports:
    - port: 80
      targetPort: 8080
"#
    )
}

/// Tailscale publishes the chart of its stable releases and that of its
/// unstable ones in two places.
fn chart_repository() -> &'static str {
    match tailscale_version().as_str() {
        "unstable" => "https://pkgs.tailscale.com/unstable/helmcharts",
        _ => "https://pkgs.tailscale.com/helmcharts",
    }
}

fn node_named(server: &RustscaleProcess, hostname: &str) -> Option<Value> {
    let nodes = server.nodes().unwrap();
    nodes.into_iter().find(|node| node["hostname"] == hostname)
}

/// The operator gets an OAuth client's credentials and this server's
/// URL, and nothing else that is not in Tailscale's own instructions.
/// It then does, through the API, what it does on Tailscale's service:
/// joins the tailnet itself with a key it creates, makes a proxy with
/// another key for a Service that asks to be exposed, and deletes the
/// proxy's device when the Service goes.
#[test]
#[ignore = "needs docker, kind, kubectl and helm; run in the kubernetes operator CI job"]
fn tailscales_kubernetes_operator_exposes_a_service_on_the_tailnet() {
    require_docker!();
    let cluster = KindCluster::create().unwrap();
    let relay = EmbeddedRelay::new().unwrap();
    let bin = Path::new(env!("CARGO_BIN_EXE_rustscale"));
    let host = cluster.host_address().unwrap();
    let server = RustscaleProcess::start_at(bin, &host, &relay.rustscale_config()).unwrap();
    server.set_policy(POLICY).unwrap();
    let (client_id, client_secret) = server
        .create_oauth_client(&["auth_keys", "devices:core"], &["tag:k8s-operator"])
        .unwrap();

    let wait_until = |what: &str, timeout: Duration, done: &dyn Fn() -> bool| {
        let deadline = Instant::now() + timeout;
        while !done() {
            assert!(
                Instant::now() < deadline,
                "timed out waiting until {what}\nServer log:\n{}\nCluster:\n{}",
                server.logs(),
                cluster.describe(NAMESPACE)
            );
            std::thread::sleep(Duration::from_secs(2));
        }
    };

    // The chart names the operator's and the proxies' images itself:
    // the release it was published with. A chart with images of another
    // release is not something Tailscale supports, and the permissions
    // one grants are not always those the other needs.
    cluster
        .helm(&[
            "upgrade",
            "--install",
            "tailscale-operator",
            "tailscale-operator",
            "--repo",
            chart_repository(),
            "--namespace",
            NAMESPACE,
            "--create-namespace",
            "--set-string",
            &format!("oauth.clientId={client_id}"),
            "--set-string",
            &format!("oauth.clientSecret={client_secret}"),
            "--set-string",
            &format!("loginServer={}", server.login_server()),
            "--set-string",
            "proxyConfig.defaultProxyClass=plain-http-relay",
        ])
        .unwrap();

    // The operator joins with a key it asked the API for, as a device
    // of its tag and of no user.
    wait_until(
        "the operator has joined the tailnet",
        Duration::from_secs(300),
        &|| node_named(&server, "tailscale-operator").is_some(),
    );
    let operator = node_named(&server, "tailscale-operator").unwrap();
    assert_eq!(operator["tags"], json!(["tag:k8s-operator"]), "{operator}");
    assert_eq!(operator["user"], Value::Null, "{operator}");

    // The operator makes no proxy with a class it has not yet found
    // valid, so the Service waits for that.
    cluster.apply(PROXY_CLASS).unwrap();
    cluster
        .kubectl(&[
            "wait",
            "--for=condition=ProxyClassReady",
            "proxyclass/plain-http-relay",
            "--timeout=120s",
        ])
        .unwrap();
    let version = tailscale_version();
    let image = format!("tailscale/tailscale:{version}");
    cluster.apply(&workload(&image)).unwrap();

    // For the Service it makes a proxy, which joins with a key for the
    // tag the operator's tag owns.
    wait_until(
        "the Service's proxy has joined the tailnet",
        Duration::from_secs(300),
        &|| node_named(&server, "kind-greeter").is_some_and(|node| node["online"] == true),
    );
    let proxy = node_named(&server, "kind-greeter").unwrap();
    assert_eq!(proxy["tags"], json!(["tag:k8s"]), "{proxy}");
    assert_eq!(proxy["user"], Value::Null, "{proxy}");
    let address = proxy["ipv4"].as_str().unwrap().to_owned();

    // A user's device on the tailnet reaches the pod through it.
    server.create_user("alice").unwrap();
    let key = server.create_auth_key("alice", &[]).unwrap();
    let laptop = TailscaleNode::start(&cluster.network(), "laptop").unwrap();
    let up = laptop
        .up(&server.login_server(), &key, Duration::from_secs(60))
        .unwrap();
    assert!(up.success, "{}\nServer log:\n{}", up.output, server.logs());
    let greeting = std::cell::RefCell::new(String::new());
    wait_until(
        "the laptop is greeted by the pod behind the Service",
        Duration::from_secs(120),
        &|| match laptop.read_greeting(&address, 80, Duration::from_secs(5)) {
            Ok(text) => {
                *greeting.borrow_mut() = text;
                true
            }
            Err(_) => false,
        },
    );
    assert_eq!(*greeting.borrow(), "hello-from-kind");

    // When the Service goes, the operator deletes the proxy's device
    // through the API. Its own device stays.
    cluster.kubectl(&["delete", "service", "greeter"]).unwrap();
    wait_until(
        "the proxy's device is deleted",
        Duration::from_secs(180),
        &|| node_named(&server, "kind-greeter").is_none(),
    );
    assert!(node_named(&server, "tailscale-operator").is_some());
}
