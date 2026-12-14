//! `pingme` CLI. Thin client over `pingme-core`; contains no business logic.
//! Only commands backed by real functionality exist in this phase.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use pingme_core::{App, Config, NetworkMode};

#[derive(Parser)]
#[command(
    name = "pingme",
    version,
    about = "PINGME privacy-first terminal messenger"
)]
struct Cli {
    /// Data directory (default: $PINGME_DATA_DIR or the platform data dir)
    #[arg(long, global = true)]
    data_dir: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create the local data directory and database
    Init,
    /// Show application status
    Status,
    /// Show or change the network privacy policy
    Network {
        #[command(subcommand)]
        action: Option<NetworkAction>,
    },
    /// Show what this build does and does not do for privacy
    Privacy,
    /// Print redacted diagnostics (no paths, keys or addresses)
    Diagnostics,
}

#[derive(Subcommand)]
enum NetworkAction {
    /// Set the network mode
    Set {
        /// maximum-privacy | tor-only | i2p-only | tor-and-i2p | direct-p2p
        mode: NetworkMode,
        /// Required for direct-p2p: acknowledge that peers will see your IP address
        #[arg(long)]
        allow_direct: bool,
    },
}

fn run(cli: Cli) -> Result<(), Box<dyn std::error::Error>> {
    let data_dir = Config::resolve_data_dir(cli.data_dir)?;
    let config = Config::load(data_dir)?;
    match cli.command {
        Command::Init => {
            let app = App::init(config)?;
            println!("Initialized PINGME in {}", app.config().data_dir.display());
            println!(
                "Network mode: {} (no transport is active in this build)",
                app.config().network_mode
            );
        }
        Command::Status => {
            let s = App::open(config)?.status()?;
            println!("PINGME {}", s.version);
            println!("schema version : {}", s.schema_version);
            println!("network mode   : {}", s.network_mode);
            println!(
                "network active : {}",
                if s.network_active { "yes" } else { "no" }
            );
            println!("created (unix) : {}", s.created_at_unix);
        }
        Command::Network { action: None } => {
            let app = App::open(config)?;
            let current = app.config().network_mode;
            for m in NetworkMode::ALL {
                let mark = if m == current { "*" } else { " " };
                println!("{mark} {:<16} {}", m.as_str(), m.description());
            }
            println!("\nPolicy is recorded only; no transport exists to enforce it yet.");
        }
        Command::Network {
            action: Some(NetworkAction::Set { mode, allow_direct }),
        } => {
            let mut app = App::open(config)?;
            app.set_network_mode(mode, allow_direct)?;
            println!("Network mode set to {mode}. Policy recorded; no transport is active yet.");
        }
        Command::Privacy => {
            let app = App::open(config)?;
            println!("Network mode: {}", app.config().network_mode);
            println!("This build (Phase 1):");
            println!("  - makes no network connections and runs no background services");
            println!("  - collects no telemetry or analytics");
            println!("  - stores no keys, contacts or messages yet");
            println!("  - does NOT encrypt the local database at rest");
            println!("Anonymity claims are not made: Tor/I2P are not implemented yet.");
        }
        Command::Diagnostics => {
            let d = App::open(config)?.diagnostics()?;
            println!("version                    : {}", d.version);
            println!("platform                   : {}/{}", d.os, d.arch);
            println!("schema version             : {}", d.schema_version);
            println!(
                "database encrypted at rest : {}",
                d.database_encrypted_at_rest
            );
            println!("network mode               : {}", d.network_mode);
            println!(
                "network components active  : {}",
                d.network_components_active
            );
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
