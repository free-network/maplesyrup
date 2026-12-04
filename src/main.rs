use anyhow::Result;
use clap::{Parser, Subcommand};
use maplesyrup::config::Config;
use maplesyrup::crypto::MasterKey;
use std::path::PathBuf;

#[derive(Parser)]
#[command(version, about = "Matrix <-> Freenet River bridge")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the bridge.
    Run {
        #[arg(short, long, default_value = "maplesyrup.toml")]
        config: PathBuf,
    },
    /// Write the appservice registration YAML for the homeserver to stdout.
    GenerateRegistration {
        #[arg(short, long, default_value = "maplesyrup.toml")]
        config: PathBuf,
    },
    /// Create a new 32-byte master key file (refuses to overwrite).
    GenerateKey { path: PathBuf },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt().with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into())).init();
    match Cli::parse().cmd {
        Cmd::Run { config } => maplesyrup::bridge::run(Config::load(&config)?).await?,
        Cmd::GenerateRegistration { config } => print!("{}", Config::load(&config)?.registration_yaml()),
        Cmd::GenerateKey { path } => MasterKey::generate(&path)?,
    }
    Ok(())
}
