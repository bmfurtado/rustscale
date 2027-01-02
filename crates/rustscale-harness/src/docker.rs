use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};

use anyhow::{Context, bail};

/// Why Docker cannot be used here, if it cannot.
pub fn docker_missing() -> Option<String> {
    why_info_fails(Command::new("docker").arg("info"))
}

/// What `docker info` said, if it failed.
fn why_info_fails(info: &mut Command) -> Option<String> {
    match info.output() {
        Ok(out) if out.status.success() => None,
        Ok(out) => Some(format!(
            "`docker info` failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )),
        Err(e) => Some(format!("`docker info` did not run: {e}")),
    }
}

/// A name unique to this process and call, so parallel tests don't collide.
pub fn unique_name(role: &str) -> String {
    static COUNTER: AtomicU32 = AtomicU32::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("rsh-{}-{n}-{role}", std::process::id())
}

/// Run `docker <args>`; error if it exits non-zero.
pub(crate) fn docker<I, S>(args: I) -> anyhow::Result<Output>
where
    I: IntoIterator<Item = S>,
    S: AsRef<std::ffi::OsStr>,
{
    let out = docker_unchecked(args)?;
    if !out.status.success() {
        bail!(
            "docker failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(out)
}

/// Run `docker <args>` and return its output whatever the exit code.
pub(crate) fn docker_unchecked<I, S>(args: I) -> anyhow::Result<Output>
where
    I: IntoIterator<Item = S>,
    S: AsRef<std::ffi::OsStr>,
{
    Command::new("docker")
        .args(args)
        .output()
        .context("running docker")
}

/// A Docker bridge network. One made here is removed on drop.
#[derive(Debug)]
pub struct Network {
    name: String,
    /// Whether [`Network::create`] made it, so that it is ours to
    /// remove.
    created: bool,
}

impl Network {
    pub fn create() -> anyhow::Result<Self> {
        let name = unique_name("net");
        docker(["network", "create", &name])?;
        Ok(Self {
            name,
            created: true,
        })
    }

    /// A network that something else made and will remove, by its name.
    pub fn existing(name: &str) -> Self {
        Self {
            name: name.to_owned(),
            created: false,
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// Put a running container on this network as well, reachable there as
    /// `alias`.
    pub(crate) fn connect(&self, container: &Container, alias: &str) -> anyhow::Result<()> {
        docker([
            "network",
            "connect",
            "--alias",
            alias,
            &self.name,
            container.name(),
        ])
        .map(drop)
    }

    /// The network's IPv4 subnet, such as `172.18.0.0/16`.
    pub fn subnet(&self) -> anyhow::Result<String> {
        let out = docker([
            "network",
            "inspect",
            "-f",
            "{{(index .IPAM.Config 0).Subnet}}",
            &self.name,
        ])?;
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
    }
}

impl Drop for Network {
    fn drop(&mut self) {
        if self.created {
            let _ = docker_unchecked(["network", "rm", &self.name]);
        }
    }
}

/// A running container, force-removed on drop.
#[derive(Debug)]
pub struct Container {
    name: String,
}

impl Container {
    /// `docker run -d --name <name> <args>`.
    pub fn run(name: String, args: &[&str]) -> anyhow::Result<Self> {
        let mut full = vec!["run", "-d", "--name", &name];
        full.extend_from_slice(args);
        docker(&full)?;
        Ok(Self { name })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// `docker exec`, returning the output whatever the exit code.
    pub fn exec(&self, cmd: &[&str]) -> anyhow::Result<Output> {
        let mut full = vec!["exec", &self.name];
        full.extend_from_slice(cmd);
        docker_unchecked(&full)
    }

    /// `docker exec`, failing on a non-zero exit code.
    pub fn exec_ok(&self, cmd: &[&str]) -> anyhow::Result<String> {
        let out = self.exec(cmd)?;
        if !out.status.success() {
            bail!(
                "{:?} in {} failed: {}{}",
                cmd,
                self.name,
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    /// The container's IPv4 address on `net`.
    pub fn ip_on(&self, net: &Network) -> anyhow::Result<String> {
        let format = format!(
            "{{{{(index .NetworkSettings.Networks \"{}\").IPAddress}}}}",
            net.name()
        );
        let out = docker(["inspect", "-f", &format, &self.name])?;
        let ip = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        if ip.is_empty() {
            bail!("{} has no address on {}", self.name, net.name());
        }
        Ok(ip)
    }

    /// Freeze every process in the container until [`Self::unpause`].
    /// Its network connections stay open, but nothing reads or writes them.
    pub fn pause(&self) -> anyhow::Result<()> {
        docker(["pause", &self.name]).map(drop)
    }

    /// Stop the container's program; [`start`](Self::start) runs it
    /// again, with what it was first given.
    pub fn stop(&self) -> anyhow::Result<()> {
        docker(["stop", "--time", "2", &self.name]).map(drop)
    }

    pub fn start(&self) -> anyhow::Result<()> {
        docker(["start", &self.name]).map(drop)
    }

    /// `docker restart`: the container's main process starts again, with
    /// the files, environment and arguments it had.
    pub fn restart(&self) -> anyhow::Result<()> {
        docker(["restart", &self.name]).map(drop)
    }

    pub fn unpause(&self) -> anyhow::Result<()> {
        docker(["unpause", &self.name]).map(drop)
    }

    pub fn logs(&self) -> String {
        docker_unchecked(["logs", &self.name])
            .map(|o| {
                format!(
                    "{}{}",
                    String::from_utf8_lossy(&o.stdout),
                    String::from_utf8_lossy(&o.stderr)
                )
            })
            .unwrap_or_default()
    }
}

impl Drop for Container {
    fn drop(&mut self) {
        let _ = docker_unchecked(["rm", "-f", &self.name]);
    }
}

/// A directory containers started as another user can read.
pub(crate) fn shared_dir() -> anyhow::Result<tempfile::TempDir> {
    let dir = tempfile::tempdir()?;
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755))?;
    Ok(dir)
}

/// Write a file into such a directory, with `mode` as its permissions.
pub(crate) fn write_shared(
    dir: &Path,
    name: &str,
    text: &str,
    mode: u32,
) -> anyhow::Result<PathBuf> {
    let path = dir.join(name);
    std::fs::write(&path, text)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Needs no Docker: a missing command is a reason as well.
    #[test]
    fn a_daemon_that_does_not_answer_is_missing() {
        let mut info = Command::new("docker");
        info.arg("info").env("DOCKER_HOST", "tcp://127.0.0.1:1");
        let why = why_info_fails(&mut info).expect("nothing listens there");
        assert!(why.starts_with("`docker info` "), "{why}");
    }
}
