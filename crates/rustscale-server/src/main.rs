use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::Context;
use clap::{Args, Parser, Subcommand, ValueEnum};
use rustscale_noise::ControlKey;
use rustscale_server::config::{Config, DEFAULT_ADMIN_SOCKET};
use rustscale_server::{AppState, admin};
use tracing_subscriber::EnvFilter;

const DEFAULT_CONFIG: &str = "/etc/rustscale/config.toml";

#[derive(Debug, Parser)]
#[command(
    name = "rustscale",
    version,
    about = "A memory-safe Tailscale control server"
)]
struct Cli {
    /// Config file. Admin commands read the admin socket path from it.
    #[arg(short, long, global = true, default_value = DEFAULT_CONFIG)]
    config: PathBuf,
    /// Admin socket to talk to, overriding the config file.
    #[arg(long, global = true, env = "RUSTSCALE_SOCKET")]
    socket: Option<PathBuf>,
    /// Output format of admin commands.
    #[arg(short, long, global = true, value_enum, default_value_t = Output::Table)]
    output: Output,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Output {
    Table,
    Json,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the control server.
    Serve,
    /// Check a config file and exit.
    Configtest,
    /// Manage users.
    #[command(subcommand)]
    Users(UsersCommand),
    /// Manage pre-auth keys (`tailscale up --authkey`).
    #[command(subcommand)]
    Preauthkeys(KeysCommand),
    /// Manage nodes.
    #[command(subcommand)]
    Nodes(NodesCommand),
    /// Manage the tailnet policy (ACLs).
    #[command(subcommand)]
    Policy(PolicyCommand),
}

#[derive(Debug, Subcommand)]
enum PolicyCommand {
    /// Print the policy in effect, as it was set.
    Get,
    /// Replace the policy. A policy with errors is refused and the
    /// current one stays in effect.
    Set(PolicyFile),
    /// Check a policy file without a running server and without changing
    /// anything.
    Check(PolicyFile),
    /// Remove the policy, going back to the configured default.
    Remove,
}

#[derive(Debug, Args)]
struct PolicyFile {
    /// The policy file (HuJSON); `-` reads standard input.
    #[arg(short, long)]
    file: PathBuf,
}

#[derive(Debug, Subcommand)]
enum UsersCommand {
    Create { name: String },
    List,
}

#[derive(Debug, Subcommand)]
enum KeysCommand {
    Create(CreateKey),
    List,
}

#[derive(Debug, Args)]
struct CreateKey {
    /// User the nodes registered with this key belong to.
    #[arg(short, long)]
    user: String,
    /// Allow the key to register more than one node.
    #[arg(long)]
    reusable: bool,
    /// Nodes registered with this key are removed when they disconnect.
    #[arg(long)]
    ephemeral: bool,
    /// How long the key stays valid, e.g. `1h` or `30d`; `never` disables expiry.
    #[arg(short, long, default_value = "1h")]
    expiration: String,
    /// Tag given to nodes registered with this key, e.g. `tag:server`. Repeatable.
    #[arg(long = "tag")]
    tags: Vec<String>,
}

#[derive(Debug, Subcommand)]
enum NodesCommand {
    List,
    Delete { id: u64 },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Configtest => {
            Config::load(&cli.config)?;
            println!("config ok");
            Ok(())
        }
        Command::Serve => serve(Config::load(&cli.config)?).await,
        Command::Users(cmd) => users(&client(&cli.config, cli.socket)?, cli.output, cmd).await,
        Command::Preauthkeys(cmd) => keys(&client(&cli.config, cli.socket)?, cli.output, cmd).await,
        Command::Nodes(cmd) => nodes(&client(&cli.config, cli.socket)?, cli.output, cmd).await,
        Command::Policy(cmd) => policy(&cli.config, cli.socket, cli.output, cmd).await,
    }
}

async fn serve(config: Config) -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stdout()))
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let key_path = &config.noise_private_key_path;
    let control_key = ControlKey::load_or_create(key_path)
        .with_context(|| format!("loading Noise key {}", key_path.display()))?;
    let state = AppState {
        tailnet: rustscale_server::build_tailnet(&config).await?,
        control_key: Arc::new(control_key),
    };

    if config.derp.regions.is_empty() {
        tracing::warn!("no DERP regions configured: clients need one to finish connecting");
    }

    let admin_listener = admin::bind(&config.admin_socket)?;
    let listener = tokio::net::TcpListener::bind(config.listen_addr)
        .await
        .with_context(|| format!("binding {}", config.listen_addr))?;
    tracing::info!(
        addr = %listener.local_addr()?,
        server_url = %config.server_url,
        admin_socket = %config.admin_socket.display(),
        "listening"
    );

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        let _ = shutdown_tx.send(true);
    });
    let stopped = |mut rx: tokio::sync::watch::Receiver<bool>| async move {
        let _ = rx.wait_for(|stop| *stop).await;
    };

    let admin = axum::serve(
        admin_listener,
        rustscale_server::admin_router(state.clone()),
    )
    .with_graceful_shutdown(stopped(shutdown_rx.clone()));
    let public = axum::serve(listener, rustscale_server::router(state))
        .with_graceful_shutdown(stopped(shutdown_rx));
    let result = tokio::try_join!(async { admin.await }, async { public.await });
    let _ = std::fs::remove_file(&config.admin_socket);
    result?;
    Ok(())
}

/// The admin socket to use: `--socket`, else the config file's, else the default.
fn client(config: &Path, socket: Option<PathBuf>) -> anyhow::Result<admin::Client> {
    let socket = match socket {
        Some(s) => s,
        None if config.exists() => Config::load(config)?.admin_socket,
        None => PathBuf::from(DEFAULT_ADMIN_SOCKET),
    };
    Ok(admin::Client::new(socket))
}

/// Seconds in a duration written as a whole number and a unit: `s`, `m`,
/// `h`, `d` or `w`.
fn parse_duration_secs(text: &str) -> anyhow::Result<u64> {
    let unit_at = text
        .find(|c: char| !c.is_ascii_digit())
        .context("missing unit")?;
    let (count, unit) = text.split_at(unit_at);
    let count: u64 = count.parse().context("missing number")?;
    let unit_secs = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86_400,
        "w" => 604_800,
        _ => anyhow::bail!("unknown unit {unit:?}"),
    };
    count.checked_mul(unit_secs).context("duration too long")
}

fn print_json<T: serde::Serialize>(value: &T) -> anyhow::Result<()> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

/// Print rows as columns padded to the widest cell.
fn print_table(header: &[&str], rows: &[Vec<String>]) {
    let mut widths: Vec<usize> = header.iter().map(|h| h.len()).collect();
    for row in rows {
        for (w, cell) in widths.iter_mut().zip(row) {
            *w = (*w).max(cell.len());
        }
    }
    let line = |cells: Vec<&str>| {
        let padded: Vec<String> = cells
            .iter()
            .zip(&widths)
            .map(|(c, w)| format!("{c:<w$}"))
            .collect();
        println!("{}", padded.join("  ").trim_end());
    };
    line(header.to_vec());
    for row in rows {
        line(row.iter().map(String::as_str).collect());
    }
}

fn yes_no(b: bool) -> String {
    if b { "yes" } else { "no" }.into()
}

async fn users(client: &admin::Client, output: Output, cmd: UsersCommand) -> anyhow::Result<()> {
    let users: Vec<admin::User> = match cmd {
        UsersCommand::Create { name } => {
            let user: admin::User = client
                .post("/v1/users", &admin::CreateUser { name })
                .await?;
            if output == Output::Json {
                return print_json(&user);
            }
            vec![user]
        }
        UsersCommand::List => client.get("/v1/users").await?,
    };
    if output == Output::Json {
        return print_json(&users);
    }
    let rows: Vec<_> = users
        .into_iter()
        .map(|u| vec![u.id.to_string(), u.name])
        .collect();
    print_table(&["ID", "NAME"], &rows);
    Ok(())
}

async fn keys(client: &admin::Client, output: Output, cmd: KeysCommand) -> anyhow::Result<()> {
    match cmd {
        KeysCommand::Create(args) => {
            let expires_in_secs = match args.expiration.as_str() {
                "never" => None,
                text => Some(parse_duration_secs(text).with_context(|| {
                    format!(
                        "invalid --expiration {text:?}: expected e.g. 90s, 30m, 1h, 7d or never"
                    )
                })?),
            };
            let req = admin::CreatePreAuthKey {
                user: args.user,
                reusable: args.reusable,
                ephemeral: args.ephemeral,
                tags: args.tags,
                expires_in_secs,
            };
            let key: admin::PreAuthKey = client.post("/v1/preauthkeys", &req).await?;
            if output == Output::Json {
                return print_json(&key);
            }
            // Only the key itself, so the output can be piped into `tailscale up`.
            println!("{}", key.key.unwrap_or_default());
        }
        KeysCommand::List => {
            let keys: Vec<admin::PreAuthKey> = client.get("/v1/preauthkeys").await?;
            if output == Output::Json {
                return print_json(&keys);
            }
            let rows: Vec<_> = keys
                .into_iter()
                .map(|k| {
                    vec![
                        k.id.to_string(),
                        k.prefix,
                        k.user,
                        yes_no(k.reusable),
                        yes_no(k.ephemeral),
                        yes_no(k.used),
                        k.expires_at.unwrap_or_else(|| "never".into()),
                        k.tags.join(","),
                    ]
                })
                .collect();
            print_table(
                &[
                    "ID",
                    "PREFIX",
                    "USER",
                    "REUSABLE",
                    "EPHEMERAL",
                    "USED",
                    "EXPIRES",
                    "TAGS",
                ],
                &rows,
            );
        }
    }
    Ok(())
}

async fn nodes(client: &admin::Client, output: Output, cmd: NodesCommand) -> anyhow::Result<()> {
    match cmd {
        NodesCommand::Delete { id } => {
            client.delete(&format!("/v1/nodes/{id}")).await?;
            if output == Output::Table {
                println!("node {id} deleted");
            }
        }
        NodesCommand::List => {
            let nodes: Vec<admin::Node> = client.get("/v1/nodes").await?;
            if output == Output::Json {
                return print_json(&nodes);
            }
            let rows: Vec<_> = nodes
                .into_iter()
                .map(|n| {
                    vec![
                        n.id.to_string(),
                        n.hostname,
                        n.user,
                        n.ipv4.unwrap_or_default(),
                        n.ipv6.unwrap_or_default(),
                        yes_no(n.online),
                        yes_no(n.ephemeral),
                        n.tags.join(","),
                    ]
                })
                .collect();
            print_table(
                &[
                    "ID",
                    "HOSTNAME",
                    "USER",
                    "IPV4",
                    "IPV6",
                    "ONLINE",
                    "EPHEMERAL",
                    "TAGS",
                ],
                &rows,
            );
        }
    }
    Ok(())
}

fn read_policy(file: &Path) -> anyhow::Result<String> {
    if file == Path::new("-") {
        return std::io::read_to_string(std::io::stdin()).context("reading standard input");
    }
    std::fs::read_to_string(file).with_context(|| format!("reading {}", file.display()))
}

async fn policy(
    config: &Path,
    socket: Option<PathBuf>,
    output: Output,
    cmd: PolicyCommand,
) -> anyhow::Result<()> {
    match cmd {
        // Checked here, with the engine the server uses, so a policy can
        // be checked before there is a server.
        PolicyCommand::Check(file) => {
            rustscale_policy::Policy::parse_enforceable(&read_policy(&file.file)?)
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            println!("policy ok");
        }
        PolicyCommand::Get => {
            let current: admin::Policy = client(config, socket)?.get("/v1/policy").await?;
            if output == Output::Json {
                return print_json(&current);
            }
            match current.policy {
                Some(text) => print!("{text}"),
                None => anyhow::bail!("no policy is set; the configured default applies"),
            }
        }
        PolicyCommand::Set(file) => {
            let text = read_policy(&file.file)?;
            client(config, socket)?
                .put("/v1/policy", &admin::Policy { policy: Some(text) })
                .await?;
            if output == Output::Table {
                println!("policy set");
            }
        }
        PolicyCommand::Remove => {
            client(config, socket)?.delete("/v1/policy").await?;
            if output == Output::Table {
                println!("policy removed");
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations_parse_with_units() {
        assert_eq!(parse_duration_secs("90s").unwrap(), 90);
        assert_eq!(parse_duration_secs("30m").unwrap(), 1800);
        assert_eq!(parse_duration_secs("1h").unwrap(), 3600);
        assert_eq!(parse_duration_secs("7d").unwrap(), 604_800);
        assert_eq!(parse_duration_secs("2w").unwrap(), 1_209_600);
        for bad in [
            "",
            "10",
            "h",
            "1.5h",
            "-1h",
            "1 h",
            "1y",
            "99999999999999999999s",
            "18446744073709551615w",
        ] {
            assert!(
                parse_duration_secs(bad).is_err(),
                "{bad:?} should be rejected"
            );
        }
    }

    #[test]
    fn cli_definition_is_consistent() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
    }
}
