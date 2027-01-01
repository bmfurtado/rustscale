//! Official Tailscale clients getting HTTPS certificates for their names
//! through a running rustscale server, a real nameserver that takes
//! RFC 2136 updates, and Let's Encrypt's test certificate authority.
//!
//! Run with: cargo test -p rustscale-server -- --ignored

#![cfg(feature = "certificates")]

use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::Duration;

use rustscale_harness::{
    AcmeServer, Headscale, HeadscaleCertificates, HeadscaleSetup, Network, Relay, RustscaleProcess,
    TailscaleNode, UpdatableZone, eventually, require_docker, start_relay,
};

const ZONE: &str = "example.test";
const BASE_DOMAIN: &str = "ts.example.test";

struct Setup {
    /// The authorities clients trust for HTTPS: the control server's and
    /// the one behind the certificate authority's own web address.
    roots: tempfile::NamedTempFile,
    _relay: Relay,
    zone: UpdatableZone,
    acme: AcmeServer,
    server: RustscaleProcess,
    /// Last, so that it goes after the containers on it.
    net: Network,
}

/// A rustscale server whose nodes are named under [`BASE_DOMAIN`], inside
/// a zone it can write to, and a certificate authority that checks that
/// zone. Updates are signed with the key in `key_file`, or the one the
/// zone takes. The zone also holds `records`, lines of a zone file.
fn setup(key_file: Option<&Path>, records: &str) -> Setup {
    let net = Network::create().unwrap();
    let relay = start_relay!(&net).unwrap();
    let zone = UpdatableZone::start_with(&net, ZONE, records).unwrap();
    let acme = AcmeServer::start(&net, zone.ip()).unwrap();
    let config = format!(
        "{relay}\n\
         [dns]\n\
         base_domain = {BASE_DOMAIN:?}\n\
         [dns.certificates]\n\
         enabled = true\n\
         zone = {ZONE:?}\n\
         resolvers = [\"{ip}\"]\n\
         [dns.certificates.provider]\n\
         name = \"rfc2136\"\n\
         server = \"{ip}\"\n\
         key_name = {key_name:?}\n\
         key_path = {key_path:?}\n",
        relay = relay.rustscale_config(),
        ip = zone.ip(),
        key_name = UpdatableZone::KEY_NAME,
        key_path = key_file.unwrap_or(zone.key_file()),
    );
    let bin = Path::new(env!("CARGO_BIN_EXE_rustscale"));
    // Over HTTPS, as a server that hands out certificates would run.
    let server = RustscaleProcess::start_with_tls(bin, &config).unwrap();
    let roots = trusted([server.ca_file().unwrap(), acme.ca_file()]);
    Setup {
        roots,
        _relay: relay,
        zone,
        acme,
        server,
        net,
    }
}

/// A file with the root certificates in `files`, for clients to trust.
fn trusted(files: [&Path; 2]) -> tempfile::NamedTempFile {
    let mut roots = tempfile::NamedTempFile::new().unwrap();
    for file in files {
        roots.write_all(&std::fs::read(file).unwrap()).unwrap();
    }
    roots.flush().unwrap();
    let readable = std::fs::Permissions::from_mode(0o644);
    std::fs::set_permissions(roots.path(), readable).unwrap();
    roots
}

impl Setup {
    /// What went on, for a failed assertion.
    fn logs(&self, node: &TailscaleNode) -> String {
        format!(
            "Server log:\n{}\nNameserver log:\n{}\nCertificate authority log:\n{}\nClient log:\n{}",
            self.server.logs(),
            self.zone.logs(),
            self.acme.logs(),
            node.container().logs()
        )
    }

    /// A client that asks this setup's certificate authority.
    fn client(&self, hostname: &str) -> TailscaleNode {
        TailscaleNode::start_with_acme(
            &self.net,
            hostname,
            self.acme.directory_url(),
            self.roots.path(),
        )
        .unwrap()
    }

    /// A client whose container has `curl`.
    fn visitor(&self, hostname: &str) -> TailscaleNode {
        TailscaleNode::start_with_curl(&self.net, hostname, self.roots.path()).unwrap()
    }
}

/// Run `tailscale cert` for `node`'s own name. Returns what it said
/// when it failed.
fn get_certificate(node: &TailscaleNode, hostname: &str) -> Result<(), String> {
    let out = node
        .container()
        .exec(&[
            "tailscale",
            "cert",
            "--cert-file=/tmp/node.crt",
            "--key-file=/tmp/node.key",
            &name_of(hostname),
        ])
        .unwrap();
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).into_owned())
    }
}

fn name_of(hostname: &str) -> String {
    format!("{hostname}.{BASE_DOMAIN}")
}

/// Fetch `url` from `node`, which was started with `curl`, through the
/// tailnet, trusting only the root the certificate authority issues
/// under. Returns the body, or what `curl` said.
fn fetch(node: &TailscaleNode, acme: &AcmeServer, url: &str) -> Result<String, String> {
    let management = acme.directory_url().replace(":14000/dir", ":15000/roots/0");
    let script = format!(
        "curl --silent --show-error --fail --cacert /test-ca.pem -o /tmp/root.pem {management} \
         && curl --silent --show-error --fail --max-time 120 --cacert /tmp/root.pem \
         --proxy socks5h://{proxy} {url}",
        proxy = TailscaleNode::SOCKS5_PROXY,
    );
    let out = node.container().exec(&["sh", "-c", &script]).unwrap();
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_owned())
    }
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn a_node_gets_a_certificate_for_its_name_and_serves_https_with_it() {
    require_docker!();
    let setup = setup(None, "");
    setup.server.create_user("alice").unwrap();
    let key = setup
        .server
        .create_auth_key("alice", &["--reusable"])
        .unwrap();

    let laptop = setup.client("laptop");
    let desktop = setup.client("desktop");
    let phone = setup.visitor("phone");
    for node in [&laptop, &desktop, &phone] {
        setup.server.join(node, &key);
    }
    laptop.wait_for_peers(2, Duration::from_secs(30)).unwrap();

    // The client is told the one name it can get a certificate for, and
    // that HTTPS is on offer.
    let status = laptop.status().unwrap();
    assert_eq!(
        status["CertDomains"],
        serde_json::json!([name_of("laptop")]),
        "{status:#}"
    );
    let capabilities = status["Self"]["CapMap"].as_object().expect("a CapMap");
    assert!(capabilities.contains_key("https"), "{status:#}");

    // `tailscale cert`: the client has the server publish the record,
    // and the certificate authority finds it in the zone and signs.
    let out = laptop
        .container()
        .exec(&[
            "tailscale",
            "cert",
            "--cert-file=/tmp/laptop.crt",
            "--key-file=/tmp/laptop.key",
            &name_of("laptop"),
        ])
        .unwrap();
    assert!(
        out.status.success(),
        "tailscale cert failed: {}\n{}",
        String::from_utf8_lossy(&out.stderr),
        setup.logs(&laptop)
    );
    let cert = laptop
        .container()
        .exec_ok(&["cat", "/tmp/laptop.crt"])
        .unwrap();
    assert!(cert.contains("BEGIN CERTIFICATE"), "{cert}");
    // The record went into the zone, at the node's own name, while the
    // authority looked. The server takes it out again ten minutes later.
    let challenge = format!("_acme-challenge.{}", name_of("laptop"));
    let published = setup.zone.txt(&challenge).unwrap();
    assert_eq!(published.len(), 1, "{published:?}\n{}", setup.logs(&laptop));
    assert_eq!(published[0].len(), 43, "{published:?}");

    // A client refuses to ask for another node's name by itself; the
    // server's own refusal is tested with a client that does ask.
    let out = laptop
        .container()
        .exec(&["tailscale", "cert", &name_of("desktop")])
        .unwrap();
    assert!(!out.status.success());
    assert!(
        setup
            .zone
            .txt(&format!("_acme-challenge.{}", name_of("desktop")))
            .unwrap()
            .is_empty()
    );

    // `tailscale serve` over HTTPS, on a node that has no certificate
    // yet: it gets one when the first visitor arrives. The visitor, a
    // node of the same tailnet, trusts the authority's root only, so the
    // page arrives only under a certificate the authority signed for
    // this very name.
    desktop
        .container()
        .exec_ok(&[
            "tailscale",
            "serve",
            "--bg",
            "--https=443",
            "text:hello from desktop",
        ])
        .unwrap();
    let url = format!("https://{}/", name_of("desktop"));
    let page = eventually(
        Duration::from_secs(180),
        || setup.logs(&desktop),
        || fetch(&phone, &setup.acme, &url).map_err(|e| format!("fetching {url}: {e}")),
    );
    assert_eq!(page, "hello from desktop");
    // By its address the certificate does not fit, and the visitor
    // turns away.
    let by_address = format!("https://{}/", desktop.ipv4().unwrap());
    let refused = fetch(&phone, &setup.acme, &by_address).expect_err("no certificate for it");
    assert!(
        refused.contains("SSL") || refused.contains("certificate"),
        "{refused}"
    );
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn a_nameserver_that_refuses_the_update_fails_the_certificate() {
    require_docker!();
    // A key the nameserver does not know by this name.
    let mut wrong = tempfile::NamedTempFile::new().unwrap();
    wrong
        .write_all(b"d3Jvbmctd3Jvbmctd3Jvbmctd3Jvbmctd3Jvbmctd3I=\n")
        .unwrap();
    wrong.flush().unwrap();
    let setup = setup(Some(wrong.path()), "");
    setup.server.create_user("alice").unwrap();
    let key = setup.server.create_auth_key("alice", &[]).unwrap();
    let laptop = setup.client("laptop");
    setup.server.join(&laptop, &key);

    let said = get_certificate(&laptop, "laptop").expect_err("no record, no certificate");
    let challenge = format!("_acme-challenge.{}", name_of("laptop"));
    assert!(
        setup.zone.txt(&challenge).unwrap().is_empty(),
        "{}",
        setup.logs(&laptop)
    );
    // The server says why in its log, and tells the node only that it
    // failed.
    let log = setup.server.logs();
    assert!(
        log.contains("publishing a certificate challenge failed"),
        "{log}"
    );
    assert!(said.contains("502"), "{said}");
    assert!(!said.contains(UpdatableZone::KEY_NAME), "{said}");
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn published_records_are_removed_when_the_server_stops() {
    require_docker!();
    let mut setup = setup(None, "");
    setup.server.create_user("alice").unwrap();
    let key = setup.server.create_auth_key("alice", &[]).unwrap();
    let laptop = setup.client("laptop");
    setup.server.join(&laptop, &key);

    if let Err(said) = get_certificate(&laptop, "laptop") {
        panic!("tailscale cert failed: {said}\n{}", setup.logs(&laptop));
    }
    let challenge = format!("_acme-challenge.{}", name_of("laptop"));
    assert_eq!(setup.zone.txt(&challenge).unwrap().len(), 1);

    setup.server.stop().unwrap();
    assert!(
        setup.zone.txt(&challenge).unwrap().is_empty(),
        "{}",
        setup.logs(&laptop)
    );
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn a_node_named_like_a_host_of_the_zone_gets_no_certificate_for_it() {
    require_docker!();
    // The base domain is shared with a web server, and a node of the
    // same name comes along.
    let setup = setup(
        None,
        "www.ts IN A 192.0.2.80\nnas.ts IN A 100.64.0.99\nmail.ts IN MX 10 www.ts\n\
         api.apps.ts IN A 192.0.2.81",
    );
    setup.server.create_user("alice").unwrap();
    let key = setup
        .server
        .create_auth_key("alice", &["--reusable"])
        .unwrap();
    let www = setup.client("www");
    let mail = setup.client("mail");
    // Nothing is at this name, but a host is below it, and the record
    // that proves a name proves the wildcard under it too.
    let apps = setup.client("apps");
    // This name points into the tailnet. Whether hosts are below a name
    // that holds records cannot be seen, so it is refused as well.
    let nas = setup.client("nas");
    let free = setup.client("laptop");
    for node in [&www, &mail, &apps, &nas, &free] {
        setup.server.join(node, &key);
    }

    for (node, hostname) in [
        (&www, "www"),
        (&mail, "mail"),
        (&apps, "apps"),
        (&nas, "nas"),
    ] {
        let said = get_certificate(node, hostname).expect_err("the name is someone else's");
        assert!(said.contains("403"), "{said}\n{}", setup.logs(node));
        let challenge = format!("_acme-challenge.{}", name_of(hostname));
        assert!(setup.zone.txt(&challenge).unwrap().is_empty());
    }
    assert!(
        setup
            .server
            .logs()
            .contains("the name is in use in the public DNS"),
        "{}",
        setup.server.logs()
    );
    // A name the zone knows nothing of is the node's own.
    if let Err(said) = get_certificate(&free, "laptop") {
        panic!("tailscale cert failed: {said}\n{}", setup.logs(&free));
    }
}

/// What a client makes of the certificates its server offers.
#[derive(Debug, PartialEq, Eq)]
struct Certificates {
    /// The names the client is told it can have one for.
    domains: serde_json::Value,
    /// The values of its `https` capability, if it has that.
    https: Option<serde_json::Value>,
    /// The names in the certificate `tailscale cert` wrote.
    names: String,
    /// How many records were published to get it, and their length.
    records: Vec<usize>,
    /// Whether it got one for the name of another device.
    of_another: bool,
}

/// Join `laptop`, a client of the certificate authority that looks at
/// `zone`, and have it get a certificate.
fn certificates(
    laptop: &TailscaleNode,
    zone: &UpdatableZone,
    join: &dyn Fn(&TailscaleNode),
    logs: &dyn Fn() -> String,
) -> Certificates {
    join(laptop);
    let status = laptop.status().unwrap();
    if let Err(said) = get_certificate(laptop, "laptop") {
        panic!("tailscale cert failed: {said}\n{}", logs());
    }
    let pem = laptop
        .container()
        .exec_ok(&["cat", "/tmp/node.crt"])
        .unwrap();
    let published = zone
        .txt(&format!("_acme-challenge.{}", name_of("laptop")))
        .unwrap();
    Certificates {
        domains: status["CertDomains"].clone(),
        https: status["Self"]["CapMap"].get("https").cloned(),
        names: names_in(&pem),
        records: published.iter().map(String::len).collect(),
        of_another: get_certificate(laptop, "desktop").is_ok(),
    }
}

/// The names a certificate in PEM is for, as OpenSSL prints them.
fn names_in(pem: &str) -> String {
    let file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(file.path(), pem).unwrap();
    let out = std::process::Command::new("openssl")
        .args(["x509", "-noout", "-ext", "subjectAltName", "-in"])
        .arg(file.path())
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let text = String::from_utf8(out.stdout).unwrap();
    text.lines().skip(1).map(str::trim).collect()
}

#[test]
#[ignore = "needs docker; run in the integration CI job"]
fn a_node_gets_the_same_certificate_as_on_headscale() {
    require_docker!();
    let ours = {
        let setup = setup(None, "");
        setup.server.create_user("alice").unwrap();
        let key = setup.server.create_auth_key("alice", &[]).unwrap();
        let laptop = setup.client("laptop");
        certificates(
            &laptop,
            &setup.zone,
            &|node| setup.server.join(node, &key),
            &|| setup.logs(&laptop),
        )
    };
    let theirs = {
        let net = Network::create().unwrap();
        let zone = UpdatableZone::start(&net, ZONE).unwrap();
        let acme = AcmeServer::start(&net, zone.ip()).unwrap();
        let headscale = Headscale::start_with(
            &net,
            &HeadscaleSetup {
                certificates: Some(HeadscaleCertificates {
                    base_domain: BASE_DOMAIN,
                    zone: &zone,
                }),
                ..HeadscaleSetup::default()
            },
        )
        .unwrap();
        let user = headscale.create_user("alice").unwrap();
        let key = headscale.create_auth_key(user).unwrap();
        let roots = trusted([&headscale.ca_file().unwrap(), acme.ca_file()]);
        let laptop =
            TailscaleNode::start_with_acme(&net, "laptop", acme.directory_url(), roots.path())
                .unwrap();
        let logs = || {
            format!(
                "Headscale log:\n{}\nNameserver log:\n{}\nClient log:\n{}",
                headscale.logs(),
                zone.logs(),
                laptop.container().logs()
            )
        };
        certificates(
            &laptop,
            &zone,
            &|node| {
                let up = node
                    .up(&headscale.login_server(), &key, Duration::from_secs(60))
                    .unwrap();
                assert!(up.success, "{}\n{}", up.output, logs());
            },
            &logs,
        )
    };
    assert_eq!(
        ours, theirs,
        "rustscale (left) and Headscale (right) differ"
    );
    assert_eq!(ours.domains, serde_json::json!([name_of("laptop")]));
    assert_eq!(ours.names, format!("DNS:{}", name_of("laptop")));
    assert_eq!(ours.records, [43]);
    assert!(ours.https.is_some() && !ours.of_another);
}
