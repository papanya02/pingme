//! `pingme` CLI. Thin client over `pingme-core`; contains no business logic.

use std::io::ErrorKind;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use pingme_core::{
    App, Config, ContactRecord, DeliveryState, Direction, NetworkMode, MAX_DELIVERY_ATTEMPTS,
};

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
    /// Create the local data directory, database and identity
    Init,
    /// Show application status
    Status,
    /// Show the local identity fingerprint and public key
    Identity,
    /// Create a private invitation to share out-of-band
    Invite {
        /// Optional label shown to the person you invite
        #[arg(long)]
        label: Option<String>,
    },
    /// Manage contacts
    Contact {
        #[command(subcommand)]
        action: ContactAction,
    },
    /// Show or change the network privacy policy
    Network {
        #[command(subcommand)]
        action: Option<NetworkAction>,
    },
    /// Send one message through the direct libp2p transport
    Send {
        /// Contact fingerprint, fingerprint prefix or display name
        #[arg(long)]
        to: String,
        /// libp2p PeerId of the contact (defaults to the stored one)
        #[arg(long)]
        peer: Option<String>,
        /// Multiaddress to dial, e.g. /ip4/203.0.113.5/tcp/4001 (defaults to stored)
        #[arg(long)]
        addr: Option<String>,
        /// Message body
        body: String,
    },
    /// Show stored messages of one conversation
    Messages {
        /// Contact fingerprint, fingerprint prefix or display name
        contact: String,
        /// Maximum number of messages to print (most recent last)
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// List conversations with message counts
    Conversations,
    /// Show the persistent outbox (messages awaiting acknowledgement)
    Outbox,
    /// Run a node and receive messages until Ctrl-C
    Listen {
        /// Listen multiaddress (default: /ip4/0.0.0.0/tcp/0)
        #[arg(long)]
        listen: Option<String>,
    },
    /// Show what this build does and does not do for privacy
    Privacy,
    /// Print redacted diagnostics (no paths or keys)
    Diagnostics,
}

#[derive(Subcommand)]
enum ContactAction {
    /// Add a contact from an invitation (starts as pending)
    Add {
        /// The PINGME-INVITE-V1:... token
        invitation: String,
        /// Display name (defaults to the invitation label)
        #[arg(long)]
        name: Option<String>,
        /// libp2p PeerId of the contact
        #[arg(long)]
        peer: Option<String>,
        /// Multiaddress to dial, e.g. /ip4/203.0.113.5/tcp/4001
        #[arg(long)]
        addr: Option<String>,
    },
    /// List contacts
    List,
    /// Accept a pending contact (allows messaging)
    Accept {
        /// Fingerprint, fingerprint prefix or display name
        contact: String,
    },
    /// Reject a contact
    Reject {
        /// Fingerprint, fingerprint prefix or display name
        contact: String,
    },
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

fn input_error(message: String) -> std::io::Error {
    std::io::Error::new(ErrorKind::InvalidInput, message)
}

fn short(fingerprint: &str) -> &str {
    &fingerprint[..fingerprint.len().min(12)]
}

fn resolve_contact(app: &App, query: &str) -> Result<ContactRecord, Box<dyn std::error::Error>> {
    let contacts = app.list_contacts()?;
    let lower = query.to_ascii_lowercase();
    if let Some(exact) = contacts.iter().find(|c| c.fingerprint == lower) {
        return Ok(exact.clone());
    }
    let by_prefix: Vec<&ContactRecord> = contacts
        .iter()
        .filter(|c| c.fingerprint.starts_with(&lower))
        .collect();
    match by_prefix.len() {
        1 => return Ok(by_prefix[0].clone()),
        0 => {}
        _ => {
            return Err(input_error(format!(
                "'{query}' matches {} contacts; use a longer fingerprint prefix",
                by_prefix.len()
            ))
            .into())
        }
    }
    let by_name: Vec<&ContactRecord> = contacts
        .iter()
        .filter(|c| c.display_name.to_lowercase() == lower)
        .collect();
    match by_name.len() {
        1 => Ok(by_name[0].clone()),
        0 => Err(input_error(format!("no contact matches '{query}'")).into()),
        _ => Err(input_error(format!(
            "'{query}' matches {} contacts; use a fingerprint instead",
            by_name.len()
        ))
        .into()),
    }
}

fn print_state(state: DeliveryState) -> &'static str {
    state.as_str()
}

async fn run(cli: Cli) -> Result<(), Box<dyn std::error::Error>> {
    let data_dir = Config::resolve_data_dir(cli.data_dir)?;
    let config = Config::load(data_dir)?;
    match cli.command {
        Command::Init => {
            let app = App::init(config)?;
            println!("Initialized PINGME in {}", app.config().data_dir.display());
            println!(
                "Identity fingerprint: {}",
                app.public_identity()?.fingerprint_grouped()
            );
            println!("Network mode        : {}", app.config().network_mode);
            println!();
            println!("The local database is NOT encrypted at rest.");
            println!("Create an invitation with `pingme invite`.");
        }
        Command::Status => {
            let app = App::open(config)?;
            let s = app.status()?;
            println!("PINGME {}", s.version);
            println!("schema version : {}", s.schema_version);
            println!(
                "identity       : {}",
                s.identity_fingerprint.as_deref().unwrap_or("(none)")
            );
            println!("network mode   : {}", s.network_mode);
            println!(
                "network active : {}",
                if s.network_active { "yes" } else { "no" }
            );
            println!("created (unix) : {}", s.created_at_unix);
        }
        Command::Identity => {
            let app = App::open(config)?;
            let public = app.public_identity()?;
            println!("fingerprint : {}", public.fingerprint_grouped());
            println!("public key  : {}", public.to_base64());
            println!("short id    : {}", public.short_fingerprint());
            println!();
            println!("Share `pingme invite` output out-of-band; nothing is published.");
        }
        Command::Invite { label } => {
            let app = App::open(config)?;
            let encoded = app.create_invitation(label)?;
            println!("{encoded}");
            println!();
            println!("Send this token privately (it is not signed by a third party).");
        }
        Command::Contact { action } => match action {
            ContactAction::Add {
                invitation,
                name,
                peer,
                addr,
            } => {
                let app = App::open(config)?;
                let contact = app.add_contact(&invitation, name, peer, addr)?;
                println!(
                    "Added {} ({}) - status {}",
                    contact.display_name,
                    short(&contact.fingerprint),
                    contact.status.as_str()
                );
                if contact.status != pingme_core::ContactStatus::Accepted {
                    println!(
                        "Accept it with `pingme contact accept {}`.",
                        short(&contact.fingerprint)
                    );
                }
            }
            ContactAction::List => {
                let app = App::open(config)?;
                let contacts = app.list_contacts()?;
                if contacts.is_empty() {
                    println!("No contacts.");
                }
                for c in contacts {
                    println!(
                        "{}  {:<24} {:<9} peer={} addr={}",
                        short(&c.fingerprint),
                        c.display_name,
                        c.status.as_str(),
                        c.peer_id.as_deref().unwrap_or("-"),
                        c.peer_addr.as_deref().unwrap_or("-")
                    );
                }
            }
            ContactAction::Accept { contact } => {
                let app = App::open(config)?;
                let resolved = resolve_contact(&app, &contact)?;
                app.accept_contact(&resolved.fingerprint)?;
                println!(
                    "Accepted {} ({}).",
                    resolved.display_name,
                    short(&resolved.fingerprint)
                );
            }
            ContactAction::Reject { contact } => {
                let app = App::open(config)?;
                let resolved = resolve_contact(&app, &contact)?;
                app.reject_contact(&resolved.fingerprint)?;
                println!(
                    "Rejected {} ({}).",
                    resolved.display_name,
                    short(&resolved.fingerprint)
                );
            }
        },
        Command::Network { action: None } => {
            let app = App::open(config)?;
            let current = app.config().network_mode;
            for m in NetworkMode::ALL {
                let mark = if m == current { "*" } else { " " };
                println!("{mark} {:<16} {}", m.as_str(), m.description());
            }
            println!();
            println!("Implemented transport: direct-p2p only (explicit opt-in).");
            println!("Tor and I2P adapters are not implemented; there is no silent fallback.");
        }
        Command::Network {
            action: Some(NetworkAction::Set { mode, allow_direct }),
        } => {
            let mut app = App::open(config)?;
            app.set_network_mode(mode, allow_direct)?;
            println!("Network mode set to {mode}.");
            if mode != NetworkMode::DirectP2p {
                println!("No transport is implemented for this mode in this build.");
            }
        }
        Command::Send {
            to,
            peer,
            addr,
            body,
        } => {
            let mut app = App::open(config)?;
            let contact = resolve_contact(&app, &to)?;
            // A sender does not need a public listener, but libp2p requires a
            // localhost socket to be opened before requests can be made.
            app.start_network(Some("/ip4/127.0.0.1/tcp/0")).await?;
            let outcome = app
                .send_message(
                    &contact.fingerprint,
                    peer.as_deref(),
                    addr.as_deref(),
                    &body,
                )
                .await?;
            if outcome.delivered {
                println!(
                    "delivered {} ({} attempt{})",
                    short(&outcome.message.id),
                    outcome.attempts,
                    if outcome.attempts == 1 { "" } else { "s" }
                );
            } else {
                println!(
                    "NOT delivered {} (state {}, attempt {}/{}): {}",
                    short(&outcome.message.id),
                    print_state(outcome.message.state),
                    outcome.attempts,
                    MAX_DELIVERY_ATTEMPTS,
                    outcome.error.as_deref().unwrap_or("unknown error")
                );
                if outcome.message.state == DeliveryState::Failed {
                    println!(
                        "Retries exhausted; inspect `pingme messages {}`.",
                        contact.display_name
                    );
                } else {
                    println!("The message remains in the persistent outbox and can be retried.");
                }
            }
            app.stop_network();
        }
        Command::Messages { contact, limit } => {
            let app = App::open(config)?;
            let resolved = resolve_contact(&app, &contact)?;
            let messages = app.list_messages(&resolved.fingerprint)?;
            if messages.is_empty() {
                println!("No messages with {}.", resolved.display_name);
            }
            let skip = messages.len().saturating_sub(limit);
            for m in messages.into_iter().skip(skip) {
                let who = match m.direction {
                    Direction::Outgoing => "->",
                    Direction::Incoming => "<-",
                };
                println!(
                    "{} {} [{} attempts={}] {}",
                    who,
                    short(&m.id),
                    m.state.as_str(),
                    m.attempts,
                    m.body
                );
            }
        }
        Command::Conversations => {
            let app = App::open(config)?;
            let conversations = app.list_conversations()?;
            if conversations.is_empty() {
                println!("No conversations.");
            }
            for c in conversations {
                let name = app
                    .get_contact(&c.conversation)
                    .map(|contact| contact.display_name)
                    .unwrap_or_else(|_| short(&c.conversation).to_owned());
                println!(
                    "{}  {:<24} {} message(s), last at {}",
                    short(&c.conversation),
                    name,
                    c.message_count,
                    c.last_created_at
                );
            }
        }
        Command::Outbox => {
            let app = App::open(config)?;
            let messages = app.pending_outbox()?;
            if messages.is_empty() {
                println!("Outbox is empty.");
            }
            for m in messages {
                println!(
                    "{}  to {}  state {}  attempts {}/{}  {}",
                    short(&m.id),
                    short(&m.conversation),
                    m.state.as_str(),
                    m.attempts,
                    MAX_DELIVERY_ATTEMPTS,
                    m.body
                );
            }
        }
        Command::Listen { listen } => {
            let mut app = App::open(config)?;
            let info = app.start_network(listen.as_deref()).await?;
            println!("PeerId      : {}", info.peer_id);
            println!("Listening on: {}", info.listen_addr);
            println!(
                "Share that address with a contact: `pingme contact add --peer {} --addr {}`.",
                info.peer_id, info.bound_addr
            );
            println!("Waiting for messages; press Ctrl-C to stop.");
            tokio::signal::ctrl_c().await?;
            app.stop_network();
            println!("\nStopped.");
        }
        Command::Privacy => {
            let app = App::open(config)?;
            println!("Network mode: {}", app.config().network_mode);
            println!("This build:");
            println!("  - implements only the direct libp2p transport (TCP + Noise + Yamux)");
            println!("  - runs PINGME Noise XX end-to-end encryption on top of it");
            println!("  - never substitutes a direct connection for Tor or I2P");
            println!("  - collects no telemetry or analytics");
            println!("  - does NOT encrypt the local database at rest");
            println!("  - stores the identity seed on disk with owner-only permissions");
            println!("Anonymity claims are not made: Tor/I2P are not implemented yet.");
        }
        Command::Diagnostics => {
            let app = App::open(config)?;
            let d = app.diagnostics()?;
            println!("version                    : {}", d.version);
            println!("platform                   : {}/{}", d.os, d.arch);
            println!("schema version             : {}", d.schema_version);
            println!(
                "database encrypted at rest : {}",
                d.database_encrypted_at_rest
            );
            println!("identity present           : {}", d.identity_present);
            println!("network mode               : {}", d.network_mode);
            println!(
                "network components active  : {}",
                d.network_components_active
            );
        }
    }
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    match run(Cli::parse()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
