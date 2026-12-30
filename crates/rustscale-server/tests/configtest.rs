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
