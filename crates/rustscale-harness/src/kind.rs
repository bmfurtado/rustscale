//! A Kubernetes cluster in Docker, made with `kind`, for tests that run
//! Tailscale's Kubernetes operator against a control server.
//!
//! Needs `kind`, `kubectl` and `helm` on the `PATH`, as GitHub's Ubuntu
//! runners have them. The cluster's nodes are containers on Docker's
//! `kind` network; pods reach a server on this machine at that network's
//! gateway address.

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use anyhow::{Context, bail};

use crate::docker::{Network, docker, unique_name};

/// A kind cluster, deleted on drop.
#[derive(Debug)]
pub struct KindCluster {
    name: String,
    kubeconfig: PathBuf,
    _dir: tempfile::TempDir,
}

fn run(program: &str, command: &mut Command) -> anyhow::Result<Output> {
    let out = command
        .output()
        .with_context(|| format!("running `{program}` (is it installed?)"))?;
    if !out.status.success() {
        bail!(
            "{program} failed: {}\n{}",
            String::from_utf8_lossy(&out.stderr).trim(),
            String::from_utf8_lossy(&out.stdout).trim()
        );
    }
    Ok(out)
}

impl KindCluster {
    /// Create a cluster with one node and wait until it is ready.
    pub fn create() -> anyhow::Result<Self> {
        let name = unique_name("kind");
        let dir = tempfile::tempdir()?;
        let kubeconfig = dir.path().join("kubeconfig");
        let cluster = Self {
            name,
            kubeconfig,
            _dir: dir,
        };
        run(
            "kind",
            Command::new("kind")
                .args(["create", "cluster", "--wait", "180s", "--name"])
                .arg(&cluster.name)
                .arg("--kubeconfig")
                .arg(&cluster.kubeconfig),
        )?;
        Ok(cluster)
    }

    pub fn kubeconfig(&self) -> &Path {
        &self.kubeconfig
    }

    /// Docker's network the cluster's node is on. Containers started on
    /// it are neighbours of the node.
    pub fn network(&self) -> Network {
        Network::existing("kind")
    }

    /// The IPv4 address at which the node and its pods reach this
    /// machine: the gateway of the `kind` network.
    pub fn host_address(&self) -> anyhow::Result<String> {
        let format = "{{range .IPAM.Config}}{{.Gateway}} {{end}}";
        let out = docker(["network", "inspect", "-f", format, "kind"])?;
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        text.split_whitespace()
            .find(|address| address.parse::<std::net::Ipv4Addr>().is_ok())
            .map(str::to_owned)
            .with_context(|| format!("the kind network has no IPv4 gateway: {text:?}"))
    }

    /// `kubectl <args>` against this cluster; its standard output.
    pub fn kubectl(&self, args: &[&str]) -> anyhow::Result<String> {
        let out = run(
            "kubectl",
            Command::new("kubectl")
                .arg("--kubeconfig")
                .arg(&self.kubeconfig)
                .args(args),
        )?;
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    /// `kubectl apply` the YAML in `manifest`.
    pub fn apply(&self, manifest: &str) -> anyhow::Result<()> {
        use std::io::Write;
        let mut child = Command::new("kubectl")
            .arg("--kubeconfig")
            .arg(&self.kubeconfig)
            .args(["apply", "-f", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .context("running `kubectl` (is it installed?)")?;
        let mut stdin = child.stdin.take().context("kubectl has no stdin")?;
        stdin.write_all(manifest.as_bytes())?;
        drop(stdin);
        let out = child.wait_with_output()?;
        if !out.status.success() {
            bail!(
                "kubectl apply failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        Ok(())
    }

    /// `helm <args>` against this cluster; its standard output.
    pub fn helm(&self, args: &[&str]) -> anyhow::Result<String> {
        let out = run(
            "helm",
            Command::new("helm")
                .arg("--kubeconfig")
                .arg(&self.kubeconfig)
                .args(args),
        )?;
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    /// What there is to know when something did not come up: the pods,
    /// what happened to them, and what those of `namespace` logged.
    pub fn describe(&self, namespace: &str) -> String {
        let mut text = String::new();
        let all = "--all-containers";
        for args in [
            &["get", "pods", "--all-namespaces", "-o", "wide"][..],
            &[
                "get",
                "events",
                "--all-namespaces",
                "--sort-by=.lastTimestamp",
            ],
            &["get", "statefulsets,services,secrets", "-n", namespace],
            &["get", "serviceaccounts,roles,rolebindings", "-n", namespace],
            &["get", "pods", "-n", namespace, "-o", "jsonpath={..image}"],
            &[
                "logs",
                "-n",
                namespace,
                "--tail=200",
                all,
                "--prefix",
                "-l",
                "app=operator",
            ],
            &[
                "logs",
                "-n",
                namespace,
                "--tail=200",
                all,
                "--prefix",
                "-l",
                "tailscale.com/managed=true",
            ],
        ] {
            let out = self.kubectl(args).unwrap_or_else(|e| format!("{e:#}"));
            text.push_str(&format!("$ kubectl {}\n{out}\n", args.join(" ")));
        }
        text
    }
}

impl Drop for KindCluster {
    fn drop(&mut self) {
        let _ = Command::new("kind")
            .args(["delete", "cluster", "--name"])
            .arg(&self.name)
            .output();
    }
}
