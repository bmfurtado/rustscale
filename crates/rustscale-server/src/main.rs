use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use axum::serve::ListenerExt;
use clap::{Parser, Subcommand};
use rustscale_noise::ControlKey;
use rustscale_server::config::{Config, Log, LogFormat};
use rustscale_server::tcp::keep_alive;
use rustscale_server::tls::{RELOAD_INTERVAL, TlsListener};
use rustscale_server::{AppState, VersionInfo, admin};
use tokio::signal::unix::{Signal, SignalKind, signal};
use tracing_subscriber::EnvFilter;

use commands::{
    Output, api_tokens, client, nodes, oauth_clients, policy, preauthkeys, settings, ssh_checks,
    users, web,
};

mod commands;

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

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the control server.
    Serve,
    /// Check a config file and exit.
    Configtest,
    /// Print the version of this program.
    Version,
    /// Manage users.
    #[command(subcommand)]
    Users(users::UsersCommand),
    /// Manage pre-auth keys (`tailscale up --authkey`).
    #[command(subcommand)]
    Preauthkeys(preauthkeys::KeysCommand),
    /// Manage the OAuth clients of the API: the credentials programs
    /// such as Tailscale's Kubernetes operator call `/api/v2` with.
    #[command(subcommand)]
    OauthClients(oauth_clients::OAuthClientsCommand),
    /// Manage the personal access tokens of the API, with which people
    /// call `/api/v2` as themselves.
    #[command(subcommand)]
    ApiTokens(api_tokens::ApiTokensCommand),
    /// Manage nodes.
    #[command(subcommand)]
    Nodes(nodes::NodesCommand),
    /// Manage the policy file: who may reach what.
    #[command(subcommand)]
    Policy(policy::PolicyCommand),
    /// Decide the SSH connections that wait under a `check` rule of the
    /// policy for someone to confirm who is behind them.
    #[command(subcommand)]
    SshChecks(ssh_checks::SshChecksCommand),
    /// Show or change the settings of the tailnet. They are kept in the
    /// database and changed while the server runs.
    #[command(subcommand)]
    Settings(settings::SettingsCommand),
    /// Manage who is signed in to the admin console.
    #[command(subcommand)]
    Web(web::WebCommand),
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("starting the async runtime")?;
    let result = runtime.block_on(run(cli));
    // Dropping the runtime instead would wait for blocking calls such as
    // a DNS lookup that gets no answer.
    runtime.shutdown_background();
    result
}

async fn run(cli: Cli) -> anyhow::Result<()> {
    match cli.command {
        Command::Configtest => {
            rustscale_server::check_config(&Config::load(&cli.config)?)?;
            println!("config ok");
            Ok(())
        }
        Command::Version => cli.output.show(VersionInfo::current(), |info| {
            println!("rustscale version {}", info.version);
        }),
        Command::Serve => serve(Config::load(&cli.config)?).await,
        Command::Users(cmd) => users::run(&client(&cli.config, cli.socket)?, cli.output, cmd).await,
        Command::OauthClients(cmd) => {
            oauth_clients::run(&client(&cli.config, cli.socket)?, cli.output, cmd).await
        }
        Command::ApiTokens(cmd) => {
            api_tokens::run(&client(&cli.config, cli.socket)?, cli.output, cmd).await
        }
        Command::Preauthkeys(cmd) => {
            preauthkeys::run(&client(&cli.config, cli.socket)?, cli.output, cmd).await
        }
        Command::SshChecks(cmd) => {
            ssh_checks::run(&client(&cli.config, cli.socket)?, cli.output, cmd).await
        }
        Command::Web(cmd) => web::run(&client(&cli.config, cli.socket)?, cli.output, cmd).await,
        Command::Nodes(cmd) => nodes::run(&client(&cli.config, cli.socket)?, cli.output, cmd).await,
        Command::Settings(cmd) => {
            settings::run(&client(&cli.config, cli.socket)?, cli.output, cmd).await
        }
        Command::Policy(cmd) => policy::run(&cli.config, cli.socket, cli.output, cmd).await,
    }
}

async fn serve(config: Config) -> anyhow::Result<()> {
    init_logging(&config.log, std::env::var("RUST_LOG").ok());
    // Connecting to a socket takes write permission on it.
    if config.admin_socket_permission.0 & 0o002 != 0 {
        tracing::warn!(
            "admin_socket_permission lets every user of this machine open the admin \
             socket and administer the server"
        );
    }

    // Before anything is written or looked up: a second server started by
    // mistake must find out here, without touching the database or the
    // admin socket of the one that runs. Clients that connect from now on
    // are answered once the server is up.
    let listener = tokio::net::TcpListener::bind(config.listen_addr)
        .await
        .with_context(|| format!("binding {}", config.listen_addr))?;
    let addr = listener.local_addr()?;
    let listener = match config.tls() {
        Some(files) => Public::Tls(TlsListener::new(listener, files, RELOAD_INTERVAL)?),
        None => Public::Plain(listener),
    };
    let metrics_listener = match config.metrics_listen_addr {
        Some(addr) => Some(
            tokio::net::TcpListener::bind(addr)
                .await
                .with_context(|| format!("binding metrics_listen_addr {addr}"))?,
        ),
        None => None,
    };
    let admin_listener = admin::bind(&config.admin_socket, config.admin_socket_permission).await?;
    let _admin_socket = admin::SocketFile::new(&config.admin_socket)?;

    let key_path = &config.noise_private_key_path;
    let control_key = ControlKey::load_or_create(key_path)
        .with_context(|| format!("loading Noise key {}", key_path.display()))?;
    let state = AppState::build(&config, Arc::new(control_key)).await?;
    #[cfg(feature = "derp-server")]
    let state = {
        let relay = rustscale_server::derp::start(&config, &state.tailnet).await?;
        state.with_relay(relay)
    };

    #[cfg(feature = "client-versions")]
    if config.auto_update.check_client_versions {
        let url = config.auto_update.client_versions_url.clone();
        rustscale_server::client_versions::follow(state.tailnet.clone(), url)?;
    }

    // The stored policy can take relays away too; that is said apart
    // from what the configuration lacks, which only the configuration
    // can mend.
    state.tailnet.warn_if_policy_leaves_no_relays().await;
    // Relays the policy adds are relays too: only a server that sends
    // its nodes none has something to mend in its configuration.
    let configured = state.tailnet.configured_derp_map().await?;
    let sent = state.tailnet.derp_map().await?;
    if configured.regions.is_empty() && sent.regions.is_empty() {
        if config.derp.urls.is_empty() {
            tracing::warn!(
                "no DERP relays configured: clients need one to finish connecting. \
                 Set derp.regions, enable derp.server, or set derp.urls if this build \
                 can fetch DERP maps"
            );
        } else {
            tracing::warn!(
                "no DERP relays yet: clients need one to finish connecting. \
                 Fetching derp.urls is retried every 30 seconds"
            );
        }
    }

    let metrics_addr = match &metrics_listener {
        Some(listener) => listener.local_addr()?.to_string(),
        None => "off".to_owned(),
    };
    tracing::info!(
        %addr,
        server_url = %config.server_url,
        admin_socket = %config.admin_socket.display(),
        tls = config.tls().is_some(),
        metrics = %metrics_addr,
        "listening"
    );

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let mut signals = StopSignals::new().context("listening for signals")?;
    let on_signal = shutdown_tx.clone();
    tokio::spawn(async move {
        signals.next().await;
        tracing::info!("stopping");
        let _ = on_signal.send(true);
        signals.next().await;
        tracing::warn!("asked to stop again: exiting without cleaning up");
        std::process::exit(1);
    });
    let stopped = |mut rx: tokio::sync::watch::Receiver<bool>| async move {
        let _ = rx.wait_for(|stop| *stop).await;
    };

    let admin = axum::serve(
        admin_listener,
        rustscale_server::admin_router(state.clone()),
    )
    .with_graceful_shutdown(stopped(shutdown_rx.clone()));
    let metrics = metrics_listener.map(|listener| {
        let listener = listener.tap_io(|stream| keep_alive(stream));
        axum::serve(listener, rustscale_server::metrics_router(state.clone()))
            .with_graceful_shutdown(stopped(shutdown_rx.clone()))
    });
    let tailnet = state.tailnet.clone();
    let router = rustscale_server::router(state);
    let stop_public = stopped(shutdown_rx.clone());
    let public: Pin<Box<dyn Future<Output = std::io::Result<()>> + Send>> = match listener {
        Public::Tls(listener) => Box::pin(async {
            axum::serve(listener, router)
                .with_graceful_shutdown(stop_public)
                .await
        }),
        Public::Plain(listener) => Box::pin(async {
            let listener = listener.tap_io(|stream| keep_alive(stream));
            axum::serve(listener, router)
                .with_graceful_shutdown(stop_public)
                .await
        }),
    };
    let serving = async {
        tokio::try_join!(async { admin.await }, public, async {
            match metrics {
                Some(metrics) => metrics.await,
                None => Ok(()),
            }
        })
    };
    let too_long = async {
        stopped(shutdown_rx.clone()).await;
        tokio::time::sleep(FINISH_REQUESTS).await;
    };
    let serving = async {
        let result = tokio::select! {
            result = serving => result.map(drop),
            () = too_long => {
                tracing::warn!("closing connections with a request still in progress");
                Ok(())
            }
        };
        // Also when serving ended by itself, with an error.
        let _ = shutdown_tx.send(true);
        result
    };
    // Records published for certificates go with the server. A provider
    // that hangs must not keep the process from stopping, and connections
    // that take their time must not take it from the provider.
    let cleanup = async {
        stopped(shutdown_rx.clone()).await;
        // The streams still open end with the process. It writes to the
        // store under the deadline every operation has.
        let noting = async {
            if let Err(e) = tailnet.note_connected_nodes().await {
                tracing::warn!(error = %e, "noting which nodes were connected");
            }
        };
        let closing = async {
            let closing = tokio::time::timeout(CHALLENGE_CLEANUP, tailnet.close_challenges());
            if closing.await.is_err() {
                tracing::warn!("some certificate challenge records were left in the DNS zone");
            }
        };
        // No longer than that either.
        let noting = tokio::time::timeout(CHALLENGE_CLEANUP, noting);
        let _ = tokio::join!(closing, noting);
    };
    let (result, ()) = tokio::join!(serving, cleanup);
    result?;
    Ok(())
}

/// How long shutdown waits for requests in progress.
const FINISH_REQUESTS: Duration = Duration::from_secs(5);

/// How long shutdown waits for the DNS provider to take back the records
/// published for certificates. It runs beside [`FINISH_REQUESTS`], and
/// both leave room in the 10 seconds after which Docker kills a container
/// it was asked to stop.
const CHALLENGE_CLEANUP: Duration = Duration::from_secs(8);

/// The listener clients reach: plain HTTP, or HTTPS.
#[derive(Debug)]
enum Public {
    Plain(tokio::net::TcpListener),
    Tls(TlsListener),
}

/// Requests to stop the server: Ctrl-C in a terminal, or the SIGTERM that
/// `docker stop` and systemd send. The server runs as the first process of
/// its container, where a SIGTERM nobody listens for does nothing.
struct StopSignals {
    interrupt: Signal,
    terminate: Signal,
}

impl StopSignals {
    fn new() -> std::io::Result<Self> {
        Ok(Self {
            interrupt: signal(SignalKind::interrupt())?,
            terminate: signal(SignalKind::terminate())?,
        })
    }

    async fn next(&mut self) {
        tokio::select! {
            _ = self.interrupt.recv() => {}
            _ = self.terminate.recv() => {}
        }
    }
}

/// What is logged: `RUST_LOG` when it is set to something usable, else the
/// config's level.
fn log_filter(log: &Log, rust_log: Option<String>) -> EnvFilter {
    rust_log
        .filter(|directives| !directives.trim().is_empty())
        .and_then(|directives| EnvFilter::try_new(directives).ok())
        .unwrap_or_else(|| EnvFilter::new(log.level.as_str()))
}

fn init_logging(log: &Log, rust_log: Option<String>) {
    let filter = log_filter(log, rust_log);
    match log.format {
        LogFormat::Text => tracing_subscriber::fmt()
            .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stdout()))
            .with_env_filter(filter)
            .init(),
        LogFormat::Json => tracing_subscriber::fmt()
            .json()
            .with_env_filter(filter)
            .init(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_log_level_comes_from_the_config_unless_rust_log_is_set() {
        use rustscale_server::config::LogLevel;
        let log = |level| Log {
            level,
            format: LogFormat::Text,
        };
        let shown = |level, rust_log: Option<&str>| {
            log_filter(&log(level), rust_log.map(str::to_owned)).to_string()
        };
        assert_eq!(shown(LogLevel::Info, None), "info");
        assert_eq!(shown(LogLevel::Debug, None), "debug");
        assert_eq!(shown(LogLevel::Error, Some("")), "error");
        assert_eq!(shown(LogLevel::Error, Some("trace")), "trace");
        assert_eq!(
            shown(LogLevel::Error, Some("warn,rustscale_core=debug")),
            "rustscale_core=debug,warn"
        );
    }

    #[test]
    fn cli_definition_is_consistent() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
    }
}
