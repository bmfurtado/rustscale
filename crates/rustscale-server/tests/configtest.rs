//! `rustscale configtest`, run as a user would.

use std::path::Path;
use std::process::{Command, Output};

fn configtest(config: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rustscale"))
        .arg("--config")
        .arg(config)
        .arg("configtest")
        .output()
        .unwrap()
}

#[test]
fn configtest_refuses_an_extra_records_file_the_server_could_not_start_with() {
    let dir = tempfile::tempdir().unwrap();
    let records = dir.path().join("records.json");
    let config = dir.path().join("config.toml");
    std::fs::write(
        &config,
        format!(
            "server_url = \"https://rs.example.com\"\n[dns]\nextra_records_path = {records:?}\n"
        ),
    )
    .unwrap();
    let refused = |why: &str| {
        let out = configtest(&config);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{out:?}");
        assert!(stderr.contains(why), "{stderr}");
        assert_eq!(String::from_utf8_lossy(&out.stdout), "");
    };

    // The file does not exist, is not JSON, or holds a record clients
    // would not answer.
    refused("reading dns.extra_records_path");
    std::fs::write(&records, "[{\"name\": ").unwrap();
    refused("in dns.extra_records_path");
    std::fs::write(
        &records,
        r#"[{"name": "a.example.com", "type": "TXT", "value": "100.64.0.9"}]"#,
    )
    .unwrap();
    refused("only answer A and AAAA");

    std::fs::write(
        &records,
        r#"[{"name": "a.example.com", "type": "A", "value": "100.64.0.9"}]"#,
    )
    .unwrap();
    let out = configtest(&config);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(String::from_utf8_lossy(&out.stdout), "config ok\n");
}

#[test]
fn configtest_refuses_what_serve_could_not_run_with() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.toml");
    let file = |name: &str| dir.path().join(name);
    let check = |text: &str| {
        std::fs::write(&config, text).unwrap();
        configtest(&config)
    };
    let refused = |text: &str, why: &str| {
        let out = check(text);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{text}\n{out:?}");
        assert!(stderr.contains(why), "{why}: {stderr}");
    };
    let accepted = |text: &str| {
        let out = check(text);
        assert!(out.status.success(), "{text}\n{out:?}");
    };
    let url = "server_url = \"https://rs.example.com\"\n";

    refused("server_url = \"rs.example.com\"\n", "server_url");

    // HTTPS with files that are missing, then with good ones.
    let (cert, key) = (file("cert.pem"), file("key.pem"));
    let tls = format!("{url}tls_cert_path = {cert:?}\ntls_key_path = {key:?}\n");
    refused(&tls, "tls_cert_path");
    let issued = rustscale_harness::TestCa::new()
        .unwrap()
        .issue(&["rs.example.com"])
        .unwrap();
    std::fs::write(&cert, issued.cert_pem).unwrap();
    std::fs::write(&key, "not a key").unwrap();
    refused(&tls, "no usable private key");
    std::fs::write(&key, issued.key_pem).unwrap();
    accepted(&tls);

    // Keys the server made itself are looked at if they are there, and
    // not made here.
    let noise = file("noise.key");
    let with_key = format!("{url}noise_private_key_path = {noise:?}\n");
    accepted(&with_key);
    assert!(!noise.exists());
    std::fs::write(&noise, "damaged").unwrap();
    refused(&with_key, "loading Noise key");
    // A key that cannot be looked for is not taken for a missing one.
    let hidden = format!("{url}noise_private_key_path = {:?}\n", noise.join("key"));
    refused(&hidden, "looking for");
}

#[cfg(feature = "oidc")]
#[test]
fn configtest_checks_the_oidc_section_without_asking_the_provider() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.toml");
    let secret = dir.path().join("secret");
    // Nobody answers at the issuer.
    let check = |rest: &str| {
        let text = format!(
            "server_url = \"https://rs.example.com\"\n[oidc]\n\
             issuer = \"http://127.0.0.1:9\"\nclient_id = \"rustscale\"\n{rest}"
        );
        std::fs::write(&config, text).unwrap();
        let out = configtest(&config);
        let said = String::from_utf8_lossy(&out.stderr).into_owned();
        (out.status.success(), said)
    };
    let (ok, said) = check("");
    assert!(!ok && said.contains("client_secret"), "{said}");
    let from_file = format!("client_secret_path = {secret:?}\n");
    let (ok, said) = check(&from_file);
    assert!(!ok && said.contains("reading OIDC client secret"), "{said}");
    std::fs::write(&secret, "s\n").unwrap();
    let (ok, said) = check(&from_file);
    assert!(ok, "{said}");
    let (ok, said) = check(&format!(
        "{from_file}extra_params = {{ state = \"mine\" }}\n"
    ));
    assert!(!ok && said.contains("extra_params"), "{said}");
    // Every provider is checked, and the message says which one is wrong.
    let partners = "[[oidc_providers]]\nname = \"partners\"\n\
                    issuer = \"http://127.0.0.1:10\"\nclient_id = \"rustscale\"\n";
    let (ok, said) = check(&format!("{from_file}{partners}"));
    assert!(
        !ok && said.contains("partners") && said.contains("client_secret"),
        "{said}"
    );
    let (ok, said) = check(&format!("{from_file}{partners}{from_file}"));
    assert!(ok, "{said}");
}

#[cfg(feature = "certificates")]
#[test]
fn configtest_checks_the_dns_provider_of_certificates() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.toml");
    let key = dir.path().join("tsig.key");
    let check = |algorithm: &str| {
        let text = format!(
            "server_url = \"https://rs.example.com\"\n\
             [dns]\nbase_domain = \"ts.example.com\"\n\
             [dns.certificates]\nenabled = true\nresolvers = [\"192.0.2.53\"]\n\
             [dns.certificates.provider]\nname = \"rfc2136\"\nserver = \"192.0.2.53\"\n\
             key_name = \"rustscale\"\nkey_algorithm = {algorithm:?}\nkey_path = {key:?}\n"
        );
        std::fs::write(&config, text).unwrap();
        let out = configtest(&config);
        let said = String::from_utf8_lossy(&out.stderr).into_owned();
        (out.status.success(), said)
    };
    let (ok, said) = check("hmac-sha256");
    assert!(!ok && said.contains("key_path"), "{said}");
    std::fs::write(&key, "a2V5\n").unwrap();
    let (ok, said) = check("hmac-sha256");
    assert!(ok, "{said}");
    let (ok, said) = check("hmac-md5");
    assert!(!ok && said.contains("key_algorithm"), "{said}");
}
