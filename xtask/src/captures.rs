//! `cargo xtask import-captures <headscale checkout> <category>`
//!
//! Headscale's repository holds captures of what Tailscale's hosted control
//! plane sent for a given policy and tailnet. Each capture carries every
//! node's full network map, about 200 kB a file. This command keeps the
//! parts the policy tests compare against (the policy, the tailnet, each
//! node's packet filter and peer list) and writes them to
//! `conformance/tailscale-captures/<category>/`.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context, bail};
use rustscale_policy::hujson::{self, Kind, Value};
use serde_json::{Map, Value as Json, json};

pub fn import(root: &Path, headscale: &Path, category: &str) -> anyhow::Result<()> {
    let source = headscale
        .join("hscontrol/policy/v2/testdata")
        .join(format!("{category}_results"));
    let target = root.join("conformance/tailscale-captures").join(category);
    std::fs::create_dir_all(&target)?;

    let mut count = 0;
    let mut entries: Vec<_> = std::fs::read_dir(&source)
        .with_context(|| format!("reading {}", source.display()))?
        .collect::<Result<_, _>>()?;
    entries.sort_by_key(std::fs::DirEntry::file_name);
    for entry in entries {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("hujson") {
            continue;
        }
        let text = std::fs::read_to_string(&path)?;
        let value = hujson::parse(&text)
            .map_err(|e| anyhow::anyhow!("{}: {}: {}", path.display(), e.pos, e.message))?;
        let trimmed = trim(&to_json(&value)).with_context(|| path.display().to_string())?;
        let name = path.file_stem().expect("has a stem").to_string_lossy();
        let mut out = serde_json::to_string_pretty(&trimmed)?;
        out.push('\n');
        std::fs::write(target.join(format!("{name}.json")), out)?;
        count += 1;
    }
    if count == 0 {
        bail!("no captures found in {}", source.display());
    }
    println!("imported {count} captures into {}", target.display());
    Ok(())
}

fn to_json(value: &Value) -> Json {
    match &value.kind {
        Kind::Null => Json::Null,
        Kind::Bool(b) => Json::Bool(*b),
        Kind::Number(n) => serde_json::from_str(n).unwrap_or(Json::Null),
        Kind::String(s) => Json::String(s.clone()),
        Kind::Array(items) => Json::Array(items.iter().map(to_json).collect()),
        Kind::Object(members) => Json::Object(
            members
                .iter()
                .map(|m| (m.key.clone(), to_json(&m.value)))
                .collect(),
        ),
    }
}

fn trim(capture: &Json) -> anyhow::Result<Json> {
    let input = &capture["input"];
    let error = if capture["error"] == Json::Bool(true) {
        json!({ "message": input["api_response_body"]["message"] })
    } else {
        Json::Null
    };

    // BTreeMap keeps node order stable across imports.
    let mut nodes: BTreeMap<String, Json> = BTreeMap::new();
    let topology = capture["topology"]["nodes"]
        .as_object()
        .context("topology.nodes is not an object")?;
    for (name, node) in topology {
        let captured = &capture["captures"][name];
        let mut out = Map::new();
        for key in ["user", "tags", "ipv4", "ipv6", "approved_routes"] {
            if let Some(v) = node.get(key) {
                out.insert(key.into(), v.clone());
            }
        }
        if captured.is_object() {
            let rules = &captured["packet_filter_rules"];
            out.insert(
                "packet_filter".into(),
                if rules.is_null() {
                    json!([])
                } else {
                    rules.clone()
                },
            );
            if let Some(peers) = captured["netmap"]["Peers"].as_array() {
                let mut names: Vec<String> = peers
                    .iter()
                    .filter_map(|p| p["Name"].as_str())
                    .map(|n| n.split('.').next().unwrap_or(n).to_owned())
                    .collect();
                names.sort();
                out.insert("peers".into(), json!(names));
            } else if captured["netmap"].is_object() {
                out.insert("peers".into(), json!([]));
            }
        }
        nodes.insert(name.clone(), Json::Object(out));
    }

    Ok(json!({
        "test_id": capture["test_id"],
        "description": capture["description"],
        "captured_at": capture["captured_at"],
        "tool_version": capture["tool_version"],
        "error": error,
        "policy": input["full_policy"],
        "users": capture["topology"]["users"],
        "nodes": nodes,
    }))
}
