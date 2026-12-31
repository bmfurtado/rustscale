//! Embeds the console's built files (`web/dist`, made by `npm run build`
//! in `web/`) by writing a table of `include_bytes!` lines.
//!
//! This never runs npm: a checkout whose console has not been built
//! embeds nothing, and the server says so at `/admin`.
//! `RUSTSCALE_WEB_DIST` names another directory to embed, and makes a
//! missing console an error: release builds set it, so that none ships
//! without its console by accident.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::{env, fs};

fn main() {
    println!("cargo:rerun-if-env-changed=RUSTSCALE_WEB_DIST");
    let manifest = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("set by cargo"));
    let named = env::var_os("RUSTSCALE_WEB_DIST").map(PathBuf::from);
    if let Some(dir) = &named {
        assert!(
            dir.join("index.html").is_file(),
            "RUSTSCALE_WEB_DIST is {}, which holds no built console (no index.html)",
            dir.display()
        );
    }
    let dist = named.unwrap_or_else(|| manifest.join("../../web/dist"));
    // Watching the directory itself notices files added and removed;
    // watching each file notices their contents. Cargo takes a path that
    // is not there for one that changed, every time, so until there is a
    // console the directory it will appear in is watched.
    let watched = match dist.is_dir() {
        true => dist.clone(),
        false => manifest.join("../../web"),
    };
    println!("cargo:rerun-if-changed={}", watched.display());
    let mut files = Vec::new();
    if dist.join("index.html").is_file() {
        collect(&dist, &dist, &mut files);
    }
    files.sort();

    let mut table = String::from("&[\n");
    for (name, path) in &files {
        println!("cargo:rerun-if-changed={}", path.display());
        let path = path.canonicalize().expect("a file that was just listed");
        writeln!(
            table,
            "    ({name:?}, include_bytes!({:?})),",
            path.display().to_string()
        )
        .expect("writing to a string");
    }
    table.push_str("]\n");
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("set by cargo")).join("files.rs");
    fs::write(out, table).expect("writing the table of files");
}

/// The files under `dir`, named by their path below `root` with `/`
/// between the parts.
fn collect(root: &Path, dir: &Path, files: &mut Vec<(String, PathBuf)>) {
    let entries = fs::read_dir(dir).unwrap_or_else(|e| panic!("reading {}: {e}", dir.display()));
    for entry in entries {
        let path = entry.expect("reading a directory entry").path();
        if path.is_dir() {
            collect(root, &path, files);
            continue;
        }
        let below = path.strip_prefix(root).expect("listed under the root");
        let parts: Vec<_> = below
            .components()
            .map(|part| part.as_os_str().to_string_lossy())
            .collect();
        files.push((parts.join("/"), path));
    }
}
