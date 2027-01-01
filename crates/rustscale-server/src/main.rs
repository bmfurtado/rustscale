use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use axum::serve::ListenerExt;
use clap::{Args, Parser, Subcommand, ValueEnum};
use rustscale_noise::ControlKey;
use rustscale_plugin_api::{Ctx, PolicyEngine, RequestId};
use rustscale_policy::AclPolicyEngine;
use rustscale_server::config::{Config, DEFAULT_ADMIN_SOCKET, Log, LogFormat, parse_duration_secs};
use rustscale_server::tcp::keep_alive;
use rustscale_server::tls::{RELOAD_INTERVAL, TlsListener};
use rustscale_server::{AppState, VersionInfo, admin};
use tokio::signal::unix::{Signal, SignalKind, signal};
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
    /// Print the version of this program.
    Version,
    /// Manage users.
    #[command(subcommand)]
    Users(UsersCommand),
    /// Manage pre-auth keys (`tailscale up --authkey`).
    #[command(subcommand)]
    Preauthkeys(KeysCommand),
    /// Manage the OAuth clients of the API: the credentials programs
    /// such as Tailscale's Kubernetes operator call `/api/v2` with.
    #[command(subcommand)]
    OauthClients(OAuthClientsCommand),
    /// Manage the personal access tokens of the API, with which people
    /// call `/api/v2` as themselves.
    #[command(subcommand)]
    ApiTokens(ApiTokensCommand),
    /// Manage nodes.
    #[command(subcommand)]
    Nodes(NodesCommand),
    /// Manage the policy file: who may reach what.
    #[command(subcommand)]
    Policy(PolicyCommand),
    /// Decide the SSH connections that wait under a `check` rule of the
    /// policy for someone to confirm who is behind them.
    #[command(subcommand)]
    SshChecks(SshChecksCommand),
    /// Show or change the settings of the tailnet. They are kept in the
    /// database and changed while the server runs.
    #[command(subcommand)]
    Settings(SettingsCommand),
    /// Manage who is signed in to the admin console.
    #[command(subcommand)]
    Web(WebCommand),
}

#[derive(Debug, Subcommand)]
enum WebCommand {
    /// Print a link that signs a browser in to the admin console as a
    /// user, without the identity provider. It works once, for ten
    /// minutes. Whoever opens it acts as that user: hand it over the
    /// way you would a password.
    Login {
        /// The user's login name, as `users list` shows it. They need a
        /// role other than member.
        #[arg(short, long)]
        user: String,
    },
    /// See and end console sessions.
    #[command(subcommand)]
    Sessions(WebSessionsCommand),
}

#[derive(Debug, Subcommand)]
enum WebSessionsCommand {
    /// The browsers signed in to the console.
    List,
    /// Sign a browser out.
    Revoke {
        /// The session's id, as `web sessions list` shows it.
        id: u64,
    },
}

#[derive(Debug, Subcommand)]
enum SettingsCommand {
    /// The settings as they are now.
    Show,
    /// Change settings. One that is not named stays as it is.
    Set {
        /// Whether a new device waits until an administrator approves
        /// it (`nodes approve`) before it is part of the tailnet. It
        /// changes no device that is already registered: switching it
        /// off approves none of the devices that wait.
        #[arg(long, value_name = "true|false")]
        device_approval: Option<bool>,
    },
}

#[derive(Debug, Subcommand)]
enum SshChecksCommand {
    /// The connections waiting now.
    List,
    /// Let a connection in. You vouch that the user the connecting node
    /// belongs to is the person at its keyboard. Under a check rule
    /// that names no period, that also lets the node in to other
    /// devices under such rules for twelve hours; `ssh-checks list`
    /// shows what an approval covers.
    Approve {
        /// The connection's id, as `ssh-checks list` shows it and as the
        /// link shown to the person connecting ends in.
        id: String,
    },
    /// Turn a connection away.
    Deny {
        /// The connection's id.
        id: String,
    },
}

#[derive(Debug, Subcommand)]
enum UsersCommand {
    Create {
        /// Letters, digits, `-`, `_` and `.`. The user is known to others
        /// as `<name>@local`.
        name: String,
        /// How the user is shown to people, in place of the name.
        #[arg(short, long)]
        display_name: Option<String>,
        /// The user's address, for people to read. A policy names a user
        /// created here as `<name>@local`, not by this.
        #[arg(short, long)]
        email: Option<String>,
        /// Where clients fetch the user's picture.
        #[arg(short, long)]
        picture_url: Option<String>,
    },
    /// List users: all of them, or those that fit every option given.
    List {
        #[arg(short, long)]
        identifier: Option<u64>,
        #[arg(short, long)]
        name: Option<String>,
        #[arg(short, long)]
        email: Option<String>,
    },
    /// Give a user a role: owner, admin, network-admin, it-admin,
    /// billing-admin, auditor or member. Where a login provider has
    /// `role_groups`, its users get their role from their groups again at
    /// their next login.
    SetRole {
        /// The user, as the LOGIN column of `users list` shows them. The
        /// `@local` may be left out.
        user: String,
        role: String,
    },
    /// Remove a user, their pre-auth keys, and the keys they created
    /// for other users (`--as`), which stop registering nodes. A user
    /// who still has nodes is not removed: delete the nodes first.
    #[command(visible_alias = "delete")]
    Destroy {
        #[command(flatten)]
        user: WhichUser,
        /// Do not ask for confirmation.
        #[arg(long)]
        force: bool,
    },
    /// Rename a user created with `users create`.
    Rename {
        #[command(flatten)]
        user: WhichUser,
        #[arg(short = 'r', long)]
        new_name: String,
    },
}

/// The user a command is about, by id or by name.
#[derive(Debug, Args)]
#[group(required = true, multiple = false)]
struct WhichUser {
    /// The user's id, as `users list` shows it.
    #[arg(short, long)]
    identifier: Option<u64>,
    /// The user's name. Use the id where several users share a name.
    #[arg(short, long)]
    name: Option<String>,
}

impl WhichUser {
    async fn find(self, client: &admin::Client) -> anyhow::Result<admin::User> {
        let users: Vec<admin::User> = client.get("/v1/users").await?;
        let mut found = users
            .into_iter()
            .filter(|u| match (&self.identifier, &self.name) {
                (Some(id), _) => u.id == *id,
                (None, name) => name.as_deref().is_some_and(|name| {
                    u.name == name
                        || u.provider.is_local()
                            && rustscale_types::without_local(name) == Some(u.name.as_str())
                }),
            });
        match (found.next(), found.next(), self.identifier, self.name) {
            (Some(user), None, ..) => Ok(user),
            (Some(_), Some(_), _, name) => anyhow::bail!(
                "several users are named {:?}; pick one with --identifier",
                name.unwrap_or_default()
            ),
            (None, _, Some(id), _) => anyhow::bail!("no user with id {id}"),
            (None, _, None, name) => {
                anyhow::bail!("no user named {:?}", name.unwrap_or_default())
            }
        }
    }
}

/// Ask a yes-or-no question on the terminal; anything but yes is no.
fn confirmed(question: &str) -> anyhow::Result<bool> {
    use std::io::Write;
    eprint!("{question} [y/N] ");
    std::io::stderr().flush()?;
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    Ok(matches!(
        answer.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

#[derive(Debug, Subcommand)]
enum OAuthClientsCommand {
    /// Create a client and print its id and secret. The secret is shown
    /// this once.
    Create {
        /// What the client may do: all, auth_keys (create and delete
        /// pre-auth keys), devices:core (list, delete, name, tag and
        /// approve devices), devices:routes (enable the routes a device
        /// serves), policy_file (replace the policy file, and with it
        /// who may do what), dns (change DNS settings) or
        /// feature_settings (change the tailnet's settings), or one of
        /// them followed by :read for reading only. May be repeated.
        #[arg(short, long = "scope", required = true)]
        scopes: Vec<String>,
        /// A tag the client holds. It can give the keys it creates and
        /// the devices it tags these tags and the tags that the policy's
        /// tagOwners let one of them own. A client that creates keys
        /// needs one. May be repeated.
        #[arg(short, long = "tag")]
        tags: Vec<String>,
        /// What the client is for.
        #[arg(short, long, default_value = "")]
        description: String,
    },
    List,
    /// Remove a client, with its access tokens and the pre-auth keys it
    /// created. Nodes those keys registered stay.
    Delete {
        /// The client's id, as `oauth-clients list` shows it.
        #[arg(short, long)]
        id: u64,
    },
}

#[derive(Debug, Subcommand)]
enum ApiTokensCommand {
    /// Create a token and print it. It is shown this once. It may do
    /// what its user's role allows at the time it is used.
    Create {
        /// The user it speaks for (a LOGIN of `users list`), who needs
        /// the role owner, admin, network-admin or it-admin.
        #[arg(short, long)]
        user: String,
        /// How many days the token lasts, 1 to 90.
        #[arg(long, default_value_t = 90)]
        days: u64,
        /// What the token is for.
        #[arg(short, long, default_value = "")]
        description: String,
    },
    List,
    /// Revoke a token: it stops working at once.
    #[command(visible_alias = "revoke")]
    Delete {
        /// The token's id, as `api-tokens list` shows it.
        #[arg(short, long)]
        id: String,
    },
}

#[derive(Debug, Subcommand)]
enum KeysCommand {
    Create(CreateKey),
    List,
    /// Stop a key from registering nodes. Nodes it registered stay.
    #[command(visible_alias = "revoke")]
    Expire {
        /// The key's id, as `preauthkeys list` shows it.
        #[arg(short, long)]
        id: u64,
    },
    /// Remove a key. Nodes it registered stay.
    Delete {
        /// The key's id, as `preauthkeys list` shows it.
        #[arg(short, long)]
        id: u64,
    },
}

#[derive(Debug, Args)]
struct CreateKey {
    /// User the nodes registered with this key belong to. A key that
    /// gives tags needs none: its nodes then belong to their tags alone.
    #[arg(short, long)]
    user: Option<String>,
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
    /// Make the key on behalf of this user (a LOGIN of `users list`): it
    /// can only carry tags the policy lets them apply, and stops working
    /// if they lose that right. Without this the key is the
    /// administrator's own and may carry any tag the policy defines.
    #[arg(long = "as", value_name = "USER")]
    created_by: Option<String>,
    /// A device that joins with this key is approved by it: it does not
    /// wait for `nodes approve` where `settings set --device-approval true`
    /// makes new devices wait.
    #[arg(long)]
    preapproved: bool,
}

#[derive(Debug, Subcommand)]
enum NodesCommand {
    List {
        /// Only the nodes of this user, named as the USER column does.
        #[arg(short, long)]
        user: Option<String>,
        /// Only the nodes of approved devices (`true`), or only those of
        /// devices that wait for approval (`false`).
        #[arg(long, value_name = "true|false")]
        approved: Option<bool>,
    },
    /// Approve the device a node runs on, so that it becomes part of the
    /// tailnet. Every node of that device is approved with it.
    Approve {
        /// The node's id, as `nodes list` shows it.
        #[arg(short = 'i', long = "identifier", visible_alias = "id")]
        id: u64,
    },
    /// Take a device's approval back: its nodes stay registered, but are
    /// cut off from the others until it is approved again. A device that
    /// holds a pre-approved key can approve itself again with it, so
    /// expire that key first.
    Unapprove {
        /// The node's id, as `nodes list` shows it.
        #[arg(short = 'i', long = "identifier", visible_alias = "id")]
        id: u64,
    },
    Delete {
        id: u64,
    },
    /// Give a node another name in MagicDNS. The name is used as given
    /// and no longer follows the device's hostname, until
    /// `--from-hostname` hands it back.
    Rename {
        /// The node's id, as `nodes list` shows it.
        #[arg(short, long)]
        identifier: u64,
        /// A DNS label: lower-case letters, digits and hyphens.
        #[arg(required_unless_present = "from_hostname")]
        new_name: Option<String>,
        /// Make the name from the device's hostname again, and let it
        /// follow the hostname.
        #[arg(long, conflicts_with = "new_name")]
        from_hostname: bool,
    },
    /// Replace a node's tags. A tagged node belongs to its tags rather
    /// than its user. The tags cannot all be taken off here: they last
    /// until someone logs in on the node again.
    #[command(visible_alias = "tags")]
    Tag {
        /// The node's id, as `nodes list` shows it.
        #[arg(short, long)]
        identifier: u64,
        /// The tags the node is to have, e.g. `tag:server,tag:prod`.
        #[arg(short, long, value_delimiter = ',', required = true)]
        tags: Vec<String>,
    },
    /// Give nodes that lack an IPv4 or IPv6 address one.
    Backfillips {
        /// Accepted as on Headscale; nothing is asked, since no address
        /// a node already has is changed.
        #[arg(long)]
        force: bool,
    },
    /// End a node's login: it is kept, cut off from the others, until
    /// someone logs in on it again. With `--expiry` the login ends at
    /// that time instead of now, and `--disable` lets it last for good.
    Expire {
        id: u64,
        /// When the login ends, in RFC 3339, e.g. `2030-01-31T10:00:00Z`.
        #[arg(short, long, conflicts_with = "disable")]
        expiry: Option<String>,
        /// Keep the key from expiring.
        #[arg(short, long)]
        disable: bool,
    },
    /// Ask a connected node to update its Tailscale client, as
    /// `tailscale update` on the device does. The command ends when the
    /// client has started the update, not when it is done; `nodes list`
    /// shows the client as updating until it reports its new version.
    ///
    /// A device is only asked if it allows remote updates, which
    /// `tailscale set --auto-update` on the device turns on.
    UpdateClient {
        /// The node's id, as `nodes list` shows it.
        id: u64,
    },
    /// Approve a node waiting at its login URL and assign it to a user.
    Register {
        /// User the node will belong to.
        #[arg(short, long)]
        user: String,
        /// The id at the end of the login URL the node printed.
        #[arg(short, long)]
        key: String,
    },
    /// List the routes nodes advertise, are approved for, and serve.
    ListRoutes {
        /// Only the node with this id. Without it, every node that
        /// advertises or is approved for a route.
        #[arg(short = 'i', long = "identifier", visible_alias = "id")]
        id: Option<u64>,
    },
    /// Set the routes a node is approved to serve, replacing the ones it
    /// has. Approving `0.0.0.0/0` or `::/0` makes it an exit node.
    ApproveRoutes {
        /// The node's id.
        #[arg(short = 'i', long = "identifier", visible_alias = "id")]
        id: u64,
        /// The routes, separated by commas; empty to approve none.
        #[arg(short, long, value_delimiter = ',')]
        routes: Vec<String>,
    },
}

#[derive(Debug, Subcommand)]
enum PolicyCommand {
    /// Print the policy in force.
    Get,
    /// Replace the policy. Connected nodes are updated at once; a file
    /// with errors is refused and changes nothing.
    Set {
        /// Policy file in Tailscale's HuJSON format.
        #[arg(short, long)]
        file: PathBuf,
    },
    /// Check a policy file without a running server.
    Check {
        #[arg(short, long)]
        file: PathBuf,
    },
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
        Command::Version => {
            let info = VersionInfo::current();
            match cli.output {
                Output::Json => print_json(&info),
                Output::Table => {
                    println!("rustscale version {}", info.version);
                    Ok(())
                }
            }
        }
        Command::Serve => serve(Config::load(&cli.config)?).await,
        Command::Users(cmd) => users(&client(&cli.config, cli.socket)?, cli.output, cmd).await,
        Command::OauthClients(cmd) => {
            oauth_clients(&client(&cli.config, cli.socket)?, cli.output, cmd).await
        }
        Command::ApiTokens(cmd) => {
            api_tokens(&client(&cli.config, cli.socket)?, cli.output, cmd).await
        }
        Command::Preauthkeys(cmd) => keys(&client(&cli.config, cli.socket)?, cli.output, cmd).await,
        Command::SshChecks(cmd) => {
            ssh_checks(&client(&cli.config, cli.socket)?, cli.output, cmd).await
        }
        Command::Web(cmd) => web(&client(&cli.config, cli.socket)?, cli.output, cmd).await,
        Command::Nodes(cmd) => nodes(&client(&cli.config, cli.socket)?, cli.output, cmd).await,
        Command::Settings(cmd) => {
            settings(&client(&cli.config, cli.socket)?, cli.output, cmd).await
        }
        Command::Policy(cmd) => policy(&cli.config, cli.socket, cli.output, cmd).await,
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
        let closing = tokio::time::timeout(CHALLENGE_CLEANUP, tailnet.close_challenges());
        if closing.await.is_err() {
            tracing::warn!("some certificate challenge records were left in the DNS zone");
        }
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

/// The admin socket to use: `--socket`, else the config file's, else the default.
fn client(config: &Path, socket: Option<PathBuf>) -> anyhow::Result<admin::Client> {
    let socket = match socket {
        Some(s) => s,
        None if config.exists() => Config::load(config)?.admin_socket,
        None => PathBuf::from(DEFAULT_ADMIN_SOCKET),
    };
    Ok(admin::Client::new(socket))
}

fn print_json<T: serde::Serialize>(value: &T) -> anyhow::Result<()> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

/// Print rows as columns padded to the widest cell.
fn print_table(header: &[&str], rows: &[Vec<String>]) {
    let mut widths: Vec<usize> = header.iter().map(|h| h.len()).collect();
    for row in rows {
        debug_assert_eq!(
            row.len(),
            header.len(),
            "a row of {header:?} has other columns"
        );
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

/// `text` as the value of a URL query parameter.
fn query_value(text: &str) -> String {
    let mut out = String::new();
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn print_routes(nodes: Vec<admin::Node>) {
    let rows: Vec<_> = nodes
        .into_iter()
        .map(|n| {
            vec![
                n.id.to_string(),
                n.name,
                n.advertised_routes.join(", "),
                n.approved_routes.join(", "),
                if n.unresponsive {
                    "(not answering)".to_owned()
                } else {
                    n.serving_routes.join(", ")
                },
            ]
        })
        .collect();
    print_table(&["ID", "NAME", "ADVERTISED", "APPROVED", "SERVING"], &rows);
}

fn yes_no(b: bool) -> String {
    if b { "yes" } else { "no" }.into()
}

async fn users(client: &admin::Client, output: Output, cmd: UsersCommand) -> anyhow::Result<()> {
    let users: Vec<admin::User> = match cmd {
        UsersCommand::Create {
            name,
            display_name,
            email,
            picture_url,
        } => {
            let req = admin::CreateUser {
                name,
                display_name,
                email,
                picture_url,
            };
            let user: admin::User = client.post("/v1/users", &req).await?;
            if output == Output::Json {
                return print_json(&user);
            }
            vec![user]
        }
        UsersCommand::List {
            identifier,
            name,
            email,
        } => {
            let filters = [
                identifier.map(|id| format!("id={id}")),
                name.map(|name| format!("name={}", query_value(&name))),
                email.map(|email| format!("email={}", query_value(&email))),
            ];
            let query: Vec<String> = filters.into_iter().flatten().collect();
            client
                .get(&format!("/v1/users?{}", query.join("&")))
                .await?
        }
        UsersCommand::SetRole { user, role } => {
            let user: admin::User = client
                .post("/v1/users/role", &admin::SetRole { user, role })
                .await?;
            if output == Output::Json {
                return print_json(&user);
            }
            vec![user]
        }
        UsersCommand::Destroy { user, force } => {
            let user = user.find(client).await?;
            let keys: Vec<admin::PreAuthKey> = client.get("/v1/preauthkeys").await?;
            let for_others = keys
                .iter()
                .filter(|k| {
                    k.created_by.as_ref() == Some(&user.login)
                        && k.user.as_ref() != Some(&user.login)
                })
                .count();
            let mut question = format!(
                "Remove user {:?} (id {}) and their pre-auth keys",
                user.name, user.id
            );
            if for_others > 0 {
                question.push_str(&format!(
                    ", and {for_others} key(s) they created for other users"
                ));
            }
            question.push('?');
            if !force && !confirmed(&question)? {
                anyhow::bail!("not confirmed; nothing was removed (--force skips the question)");
            }
            client.delete(&format!("/v1/users/{}", user.id)).await?;
            if output == Output::Table {
                println!("user {} ({}) destroyed", user.name, user.id);
            }
            return Ok(());
        }
        UsersCommand::Rename { user, new_name } => {
            let id = user.find(client).await?.id;
            let user: admin::User = client
                .post(
                    &format!("/v1/users/{id}/rename"),
                    &admin::RenameUser { new_name },
                )
                .await?;
            if output == Output::Json {
                return print_json(&user);
            }
            vec![user]
        }
    };
    if output == Output::Json {
        return print_json(&users);
    }
    let rows: Vec<_> = users
        .into_iter()
        .map(|u| {
            vec![
                u.id.to_string(),
                u.login,
                u.role.to_string(),
                u.name,
                u.email.unwrap_or_default(),
                u.provider.issuer,
                u.provider.subject,
            ]
        })
        .collect();
    print_table(
        &["ID", "LOGIN", "ROLE", "NAME", "EMAIL", "ISSUER", "SUBJECT"],
        &rows,
    );
    Ok(())
}

/// An id as `ssh-checks list` shows it, checked before it becomes part
/// of a request path.
fn ssh_check_id(text: &str) -> anyhow::Result<&str> {
    let id = text.trim();
    if id.len() != 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        anyhow::bail!("{id:?} is not the id of a waiting SSH connection: expected 64 hex digits");
    }
    Ok(id)
}

async fn settings(
    client: &admin::Client,
    output: Output,
    cmd: SettingsCommand,
) -> anyhow::Result<()> {
    let settings: admin::Settings = match cmd {
        SettingsCommand::Show => client.get("/v1/settings").await?,
        SettingsCommand::Set { device_approval } => {
            let change = admin::ChangeSettings { device_approval };
            client.put_for("/v1/settings", &change).await?
        }
    };
    if output == Output::Json {
        return print_json(&settings);
    }
    print_table(
        &["SETTING", "VALUE"],
        &[vec![
            "device-approval".into(),
            settings.device_approval.to_string(),
        ]],
    );
    Ok(())
}

async fn ssh_checks(
    client: &admin::Client,
    output: Output,
    cmd: SshChecksCommand,
) -> anyhow::Result<()> {
    match cmd {
        SshChecksCommand::List => {
            let checks: Vec<admin::SshCheck> = client.get("/v1/ssh/checks").await?;
            if output == Output::Json {
                return print_json(&checks);
            }
            let rows: Vec<_> = checks
                .into_iter()
                .map(|c| {
                    vec![
                        c.id,
                        c.user,
                        c.source,
                        c.destination,
                        c.local_user,
                        c.approval_covers,
                    ]
                })
                .collect();
            print_table(
                &[
                    "ID",
                    "USER",
                    "FROM",
                    "TO",
                    "LOGGING IN AS",
                    "AN APPROVAL COVERS",
                ],
                &rows,
            );
        }
        SshChecksCommand::Approve { id } => {
            client
                .post_empty(&format!("/v1/ssh/checks/{}/approve", ssh_check_id(&id)?))
                .await?;
            if output == Output::Table {
                println!("connection approved");
            }
        }
        SshChecksCommand::Deny { id } => {
            client
                .post_empty(&format!("/v1/ssh/checks/{}/deny", ssh_check_id(&id)?))
                .await?;
            if output == Output::Table {
                println!("connection denied");
            }
        }
    }
    Ok(())
}

async fn web(client: &admin::Client, output: Output, cmd: WebCommand) -> anyhow::Result<()> {
    match cmd {
        WebCommand::Login { user } => {
            let link: admin::WebLoginLink = client
                .post("/v1/web/logins", &admin::WebLogin { user })
                .await?;
            if output == Output::Json {
                return print_json(&link);
            }
            println!("{}", link.url);
            eprintln!(
                "Valid once, for {} minutes. Whoever opens it is signed in as that user.",
                link.valid_secs / 60
            );
        }
        WebCommand::Sessions(WebSessionsCommand::List) => {
            let sessions: Vec<admin::WebSession> = client.get("/v1/web/sessions").await?;
            if output == Output::Json {
                return print_json(&sessions);
            }
            let rows: Vec<_> = sessions
                .into_iter()
                .map(|s| {
                    vec![
                        s.id.to_string(),
                        s.user,
                        s.role.to_string(),
                        s.created,
                        s.last_seen,
                        s.expires,
                    ]
                })
                .collect();
            print_table(
                &["ID", "USER", "ROLE", "SIGNED IN", "LAST USED", "EXPIRES"],
                &rows,
            );
        }
        WebCommand::Sessions(WebSessionsCommand::Revoke { id }) => {
            client.delete(&format!("/v1/web/sessions/{id}")).await?;
            if output == Output::Table {
                println!("session {id} revoked");
            }
        }
    }
    Ok(())
}

/// The owner column of a table: the user, or for what belongs to no
/// user the account clients see tagged devices under.
fn owner(user: Option<String>) -> String {
    user.unwrap_or_else(|| "tagged-devices".into())
}

async fn oauth_clients(
    client: &admin::Client,
    output: Output,
    cmd: OAuthClientsCommand,
) -> anyhow::Result<()> {
    match cmd {
        OAuthClientsCommand::Create {
            scopes,
            tags,
            description,
        } => {
            let req = admin::CreateOAuthClient {
                scopes,
                tags,
                description,
            };
            let made: admin::OAuthClient = client.post("/v1/oauth-clients", &req).await?;
            if output == Output::Json {
                return print_json(&made);
            }
            println!("client id:     {}", made.client_id);
            println!("client secret: {}", made.secret.unwrap_or_default());
            println!("The secret is not shown again.");
        }
        OAuthClientsCommand::Delete { id } => {
            client.delete(&format!("/v1/oauth-clients/{id}")).await?;
            if output == Output::Table {
                println!("OAuth client {id} deleted");
            }
        }
        OAuthClientsCommand::List => {
            let clients: Vec<admin::OAuthClient> = client.get("/v1/oauth-clients").await?;
            if output == Output::Json {
                return print_json(&clients);
            }
            let rows: Vec<_> = clients
                .into_iter()
                .map(|c| {
                    vec![
                        c.id.to_string(),
                        c.client_id,
                        c.scopes.join(","),
                        c.tags.join(","),
                        c.created_at,
                        c.description,
                    ]
                })
                .collect();
            print_table(
                &[
                    "ID",
                    "CLIENT ID",
                    "SCOPES",
                    "TAGS",
                    "CREATED",
                    "DESCRIPTION",
                ],
                &rows,
            );
        }
    }
    Ok(())
}

async fn api_tokens(
    client: &admin::Client,
    output: Output,
    cmd: ApiTokensCommand,
) -> anyhow::Result<()> {
    match cmd {
        ApiTokensCommand::Create {
            user,
            days,
            description,
        } => {
            let req = admin::CreatePersonalToken {
                user,
                days,
                description,
            };
            let made: admin::PersonalToken = client.post("/v1/api-tokens", &req).await?;
            if output == Output::Json {
                return print_json(&made);
            }
            println!("{}", made.token.unwrap_or_default());
            println!("It is not shown again, and expires {}.", made.expires_at);
        }
        ApiTokensCommand::Delete { id } => {
            client.delete(&format!("/v1/api-tokens/{id}")).await?;
            if output == Output::Table {
                println!("API access token {id} revoked");
            }
        }
        ApiTokensCommand::List => {
            let tokens: Vec<admin::PersonalToken> = client.get("/v1/api-tokens").await?;
            if output == Output::Json {
                return print_json(&tokens);
            }
            let rows: Vec<_> = tokens
                .into_iter()
                .map(|t| vec![t.id, t.user, t.created_at, t.expires_at, t.description])
                .collect();
            print_table(&["ID", "USER", "CREATED", "EXPIRES", "DESCRIPTION"], &rows);
        }
    }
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
                created_by: args.created_by,
                preapproved: args.preapproved,
            };
            let key: admin::PreAuthKey = client.post("/v1/preauthkeys", &req).await?;
            if output == Output::Json {
                return print_json(&key);
            }
            // Only the key itself, so the output can be piped into `tailscale up`.
            println!("{}", key.key.unwrap_or_default());
        }
        KeysCommand::Expire { id } => {
            client
                .post_empty(&format!("/v1/preauthkeys/{id}/expire"))
                .await?;
            if output == Output::Table {
                println!("key {id} expired");
            }
        }
        KeysCommand::Delete { id } => {
            client.delete(&format!("/v1/preauthkeys/{id}")).await?;
            if output == Output::Table {
                println!("key {id} deleted");
            }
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
                        owner(k.user),
                        k.created_by.unwrap_or_else(|| "-".into()),
                        yes_no(k.reusable),
                        yes_no(k.ephemeral),
                        yes_no(k.used),
                        yes_no(k.revoked),
                        yes_no(k.preapproved),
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
                    "CREATED BY",
                    "REUSABLE",
                    "EPHEMERAL",
                    "USED",
                    "REVOKED",
                    "PREAPPROVED",
                    "EXPIRES",
                    "TAGS",
                ],
                &rows,
            );
        }
    }
    Ok(())
}

fn read_policy_file(path: &Path) -> anyhow::Result<String> {
    std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))
}

async fn policy(
    config: &Path,
    socket: Option<PathBuf>,
    output: Output,
    cmd: PolicyCommand,
) -> anyhow::Result<()> {
    match cmd {
        PolicyCommand::Get => {
            let current: admin::Policy = client(config, socket)?.get("/v1/policy").await?;
            if output == Output::Json {
                return print_json(&current);
            }
            match current.policy {
                Some(text) => print!("{text}"),
                None => eprintln!("no policy is set: the server's [policy] default applies"),
            }
        }
        PolicyCommand::Set { file } => {
            let text = read_policy_file(&file)?;
            client(config, socket)?
                .put("/v1/policy", &admin::Policy { policy: Some(text) })
                .await
                .context("the policy was not changed")?;
            if output != Output::Json {
                println!("policy updated");
            }
        }
        // Needs no server: the file is checked by the same engine the
        // server runs.
        PolicyCommand::Check { file } => {
            AclPolicyEngine::new()
                .check(&Ctx::start(RequestId(0)), None, &read_policy_file(&file)?)
                .with_context(|| format!("{} is not a valid policy", file.display()))?;
            if output != Output::Json {
                println!("policy ok");
            }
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
        NodesCommand::Rename {
            identifier,
            new_name,
            from_hostname: _,
        } => {
            let node: admin::Node = client
                .post(
                    &format!("/v1/nodes/{identifier}/rename"),
                    &admin::RenameNode { new_name },
                )
                .await?;
            if output == Output::Json {
                return print_json(&node);
            }
            println!("node {} renamed to {}", node.id, node.name);
        }
        NodesCommand::Tag { identifier, tags } => {
            let node: admin::Node = client
                .post(
                    &format!("/v1/nodes/{identifier}/tags"),
                    &admin::TagNode { tags },
                )
                .await?;
            if output == Output::Json {
                return print_json(&node);
            }
            println!("node {} tagged {}", node.id, node.tags.join(","));
        }
        NodesCommand::Backfillips { force: _ } => {
            let done: admin::Backfill = client.post("/v1/nodes/backfillips", &()).await?;
            if output == Output::Json {
                return print_json(&done);
            }
            if done.changes.is_empty() {
                println!("no node lacks an address");
            }
            for change in done.changes {
                println!("{change}");
            }
        }
        NodesCommand::Expire {
            id,
            expiry,
            disable,
        } => {
            let node: admin::Node = client
                .post(
                    &format!("/v1/nodes/{id}/expire"),
                    &admin::ExpireNode { expiry, disable },
                )
                .await?;
            if output == Output::Json {
                return print_json(&node);
            }
            match node.key_expiry {
                Some(_) if node.expired => println!("node {id} ({}) expired", node.hostname),
                Some(at) => println!("node {id} ({}) expires at {at}", node.hostname),
                None => println!("node {id} ({}) never expires", node.hostname),
            }
        }
        NodesCommand::UpdateClient { id } => {
            let node: admin::Node = client
                .post(&format!("/v1/nodes/{id}/update-client"), &())
                .await?;
            if output == Output::Json {
                return print_json(&node);
            }
            println!("client update started on node {id} ({})", node.hostname);
        }
        NodesCommand::Register { user, key } => {
            let node: admin::Node = client
                .post("/v1/nodes/register", &admin::RegisterNode { user, key })
                .await?;
            if output == Output::Json {
                return print_json(&node);
            }
            println!("node {} ({}) registered", node.id, node.hostname);
        }
        NodesCommand::ListRoutes { id } => {
            let mut nodes: Vec<admin::Node> = client.get("/v1/nodes").await?;
            match id {
                Some(id) => {
                    nodes.retain(|n| n.id == id);
                    anyhow::ensure!(!nodes.is_empty(), "no node with id {id}");
                }
                None => nodes
                    .retain(|n| !(n.advertised_routes.is_empty() && n.approved_routes.is_empty())),
            }
            if output == Output::Json {
                return print_json(&nodes);
            }
            print_routes(nodes);
        }
        NodesCommand::ApproveRoutes { id, routes } => {
            let routes = routes.into_iter().filter(|r| !r.is_empty()).collect();
            let node: admin::Node = client
                .put_for(
                    &format!("/v1/nodes/{id}/routes"),
                    &admin::ApproveRoutes { routes },
                )
                .await?;
            if output == Output::Json {
                return print_json(&node);
            }
            print_routes(vec![node]);
        }
        NodesCommand::Approve { id } | NodesCommand::Unapprove { id } => {
            let approved = matches!(cmd, NodesCommand::Approve { .. });
            let node: admin::Node = client
                .put_for(
                    &format!("/v1/nodes/{id}/approval"),
                    &admin::ApproveNode { approved },
                )
                .await?;
            if output == Output::Json {
                return print_json(&node);
            }
            if node.approved {
                println!("node {id} ({}) approved", node.hostname);
            } else {
                println!("node {id} ({}) waits for approval", node.hostname);
            }
        }
        NodesCommand::List { user, approved } => {
            let mut query = Vec::new();
            if let Some(user) = user {
                query.push(format!("user={}", query_value(&user)));
            }
            if let Some(approved) = approved {
                query.push(format!("approved={approved}"));
            }
            let path = match query.as_slice() {
                [] => "/v1/nodes".into(),
                query => format!("/v1/nodes?{}", query.join("&")),
            };
            let nodes: Vec<admin::Node> = client.get(&path).await?;
            if output == Output::Json {
                return print_json(&nodes);
            }
            let rows: Vec<_> = nodes
                .into_iter()
                .map(|n| {
                    vec![
                        n.id.to_string(),
                        n.name,
                        n.hostname,
                        owner(n.user),
                        match n.ipv4 {
                            // Kept for the node, and told to nobody.
                            Some(address) if n.ipv4_disabled => format!("{address} (off)"),
                            address => address.unwrap_or_default(),
                        },
                        n.ipv6.unwrap_or_default(),
                        yes_no(n.online),
                        yes_no(n.approved),
                        yes_no(n.ephemeral),
                        match n.key_expiry {
                            Some(_) if n.expired => "expired".into(),
                            Some(at) => at,
                            None => "never".into(),
                        },
                        match (n.client_version, n.client_updating) {
                            (Some(version), true) => format!("{version} (updating)"),
                            (Some(version), false) if n.update_available => {
                                format!("{version} (update available)")
                            }
                            (Some(version), false) => version,
                            (None, true) => "(updating)".into(),
                            (None, false) => String::new(),
                        },
                        n.tags.join(","),
                    ]
                })
                .collect();
            print_table(
                &[
                    "ID",
                    "NAME",
                    "HOSTNAME",
                    "USER",
                    "IPV4",
                    "IPV6",
                    "ONLINE",
                    "APPROVED",
                    "EPHEMERAL",
                    "EXPIRES",
                    "CLIENT",
                    "TAGS",
                ],
                &rows,
            );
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
    fn query_values_are_escaped() {
        assert_eq!(query_value("alice"), "alice");
        assert_eq!(
            query_value("https://idp.example#a b&c=d@é"),
            "https%3A%2F%2Fidp.example%23a%20b%26c%3Dd%40%C3%A9"
        );
    }

    #[test]
    fn cli_definition_is_consistent() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
    }
}
