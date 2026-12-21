use std::path::PathBuf;

use anyhow::Context;
use clap::{Parser, Subcommand};
use rustscale_server::config::Config;
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "rustscale",
    version,
    about = "A memory-safe Tailscale control server"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the control server.
    Serve {
        #[arg(short, long, default_value = "/etc/rustscale/config.toml")]
        config: PathBuf,
    },
    /// Check a config file and exit.
    Configtest {
        #[arg(short, long, default_value = "/etc/rustscale/config.toml")]
        config: PathBuf,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stdout()))
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    match Cli::parse().command {
        Command::Configtest { config } => {
            Config::load(&config)?;
            println!("config ok");
        }
        Command::Serve { config } => {
            let config = Config::load(&config)?;
            let listener = tokio::net::TcpListener::bind(config.listen_addr)
                .await
                .with_context(|| format!("binding {}", config.listen_addr))?;
            tracing::info!(addr = %listener.local_addr()?, server_url = %config.server_url, "listening");
            let app = rustscale_server::router(rustscale_server::build_tailnet(&config));
            axum::serve(listener, app)
                .with_graceful_shutdown(async {
                    let _ = tokio::signal::ctrl_c().await;
                })
                .await?;
        }
    }
    Ok(())
}
