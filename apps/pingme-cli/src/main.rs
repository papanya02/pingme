//! `pingme` CLI. Thin client over `pingme-core`; contains no business logic.
//!
//! The command surface is deliberately small and messenger-like:
//!
//! ```text
//! pingme init                         create this data directory
//! pingme me                           show my fingerprint
//! pingme invite [--label NAME]        create an invitation
//! pingme add <token>                  add someone from their invitation
//! pingme accept <who> / reject <who>  decide on a pending contact
//! pingme people                       list contacts with trust badges
//! pingme say <who> <text...>          send a message (peer/addr come from the DB)
//! pingme read [who] [-n 20]           read history (no argument: conversations)
//! pingme outbox                       messages awaiting acknowledgement
//! pingme net [direct]                 show/change the network mode
//! pingme listen                       receive messages until Ctrl-C
//! pingme code <who>                   show the safety number
//! pingme verify <who> <code>          mark a contact as verified
//! pingme forget <who>                 delete a contact and its conversation
//! pingme lock on|off|status           encrypt identity seed + message bodies
//! pingme privacy | status | help
//! ```

use std::io::{ErrorKind, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::{Parser, Subcommand};
use pingme_core::{
    App, Config, ContactRecord, ContactStatus, DeliveryState, Direction, NetworkMode, StorageError,
    MAX_DELIVERY_ATTEMPTS,
};

/// Environment variable used for non-interactive passphrase input.
const PASSPHRASE_ENV: &str = "PINGME_PASSPHRASE";

#[derive(Parser)]
#[command(
    name = "pingme",
    version,
    about = "PINGME privacy-first terminal messenger",
    arg_required_else_help = true,
    after_help = "Start here: `pingme init`, then `pingme invite`.\n\
                  After connecting, compare safety numbers with `pingme code <who>`."
)]
struct Cli {
    /// Data directory (default: $PINGME_DATA_DIR or the platform data dir)
    #[arg(long, global = true)]
    data_dir: Option<PathBuf>,
    /// Assume "yes" for confirmation prompts (non-interactive scripts)
    #[arg(long, global = true)]
    yes: bool,
    /// Machine-readable output where supported (currently `status`)
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create the local data directory, database and identity
    Init,
    /// Show your identity fingerprint and public key
    #[command(alias = "identity", alias = "who")]
    Me,
    /// Create a private invitation to share out-of-band
    #[command(alias = "link")]
    Invite {
        /// Optional label shown to the person you invite
        #[arg(long)]
        label: Option<String>,
    },
    /// Add someone from their invitation (starts as pending)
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
    /// List contacts with safety-number badges
    #[command(alias = "contacts")]
    People,
    /// Send a message: `pingme say alice hello there`
    #[command(alias = "send")]
    Say {
        /// Recipient (fingerprint, prefix or name). May also be passed with `--to`.
        #[arg(long)]
        to: Option<String>,
        /// libp2p PeerId override (defaults to the stored one)
        #[arg(long)]
        peer: Option<String>,
        /// Multiaddress override (defaults to the stored one)
        #[arg(long)]
        addr: Option<String>,
        /// Message text (the first word is the recipient unless `--to` is used)
        #[arg(required = true, num_args = 1.., trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Show conversation history (no argument: list conversations)
    #[command(alias = "messages", alias = "log")]
    Read {
        /// Fingerprint, fingerprint prefix or display name
        contact: Option<String>,
        /// Maximum number of messages to print (most recent last)
        #[arg(short = 'n', long, default_value_t = 20)]
        limit: usize,
    },
    /// Show the persistent outbox (messages awaiting acknowledgement)
    #[command(alias = "pending")]
    Outbox,
    /// Show or change the network privacy policy
    #[command(alias = "network")]
    Net {
        #[command(subcommand)]
        action: Option<NetAction>,
    },
    /// Run a node and receive messages until Ctrl-C
    Listen {
        /// Listen multiaddress (default: /ip4/0.0.0.0/tcp/0)
        #[arg(long)]
        listen: Option<String>,
    },
    /// Show the safety number to compare over another channel
    Code {
        /// Fingerprint, fingerprint prefix or display name
        contact: String,
    },
    /// Confirm a contact's safety number
    Verify {
        /// Fingerprint, fingerprint prefix or display name
        contact: String,
        /// The safety number they read to you (spaces are ignored)
        code: String,
    },
    /// Delete a contact and its whole conversation
    Forget {
        /// Fingerprint, fingerprint prefix or display name
        contact: String,
    },
    /// Encrypt the identity seed and message bodies with a passphrase
    Lock {
        #[command(subcommand)]
        action: LockAction,
    },
    /// Show what this build does and does not do for privacy
    Privacy,
    /// Show a one-screen dashboard with next steps
    Status,
    /// Print redacted diagnostics (no paths or keys)
    Diagnostics,
    /// List conversations (legacy alias of `read`)
    #[command(hide = true)]
    Conversations,
    /// Manage contacts (legacy nested form)
    #[command(hide = true)]
    Contact {
        #[command(subcommand)]
        action: LegacyContactAction,
    },
}

#[derive(Subcommand)]
enum NetAction {
    /// Show the current mode and the available modes
    Status,
    /// Enable the direct transport (reveals your IP address)
    Direct,
    /// Set a named mode (direct-p2p also needs --allow-direct)
    Set {
        /// maximum-privacy | tor-only | i2p-only | tor-and-i2p | direct-p2p
        mode: NetworkMode,
        /// Required for direct-p2p: acknowledge that peers will see your IP address
        #[arg(long)]
        allow_direct: bool,
    },
}

#[derive(Subcommand)]
enum LockAction {
    /// Encrypt at rest (asks for a passphrase twice)
    On,
    /// Remove encryption at rest
    Off,
    /// Show whether at-rest encryption is enabled
    Status,
}

#[derive(Subcommand)]
enum LegacyContactAction {
    Add {
        invitation: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        peer: Option<String>,
        #[arg(long)]
        addr: Option<String>,
    },
    List,
    Accept {
        contact: String,
    },
    Reject {
        contact: String,
    },
}

fn input_error(message: String) -> std::io::Error {
    std::io::Error::new(ErrorKind::InvalidInput, message)
}

fn short(fingerprint: &str) -> &str {
    &fingerprint[..fingerprint.len().min(12)]
}

fn trust_badge(contact: &ContactRecord) -> &'static str {
    if contact.verified {
        "✓"
    } else {
        "✗"
    }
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

/// Open the data directory, asking for the passphrase only when the database is locked.
fn open_app(config: &Config) -> Result<App, Box<dyn std::error::Error>> {
    if let Some(passphrase) = std::env::var_os(PASSPHRASE_ENV) {
        let passphrase = passphrase.to_string_lossy();
        if !passphrase.is_empty() {
            return Ok(App::open_with_passphrase(
                config.clone(),
                Some(passphrase.as_ref()),
            )?);
        }
    }
    match App::open(config.clone()) {
        Ok(app) => Ok(app),
        Err(pingme_core::Error::Storage(StorageError::Locked)) => {
            let passphrase = read_passphrase("Passphrase: ")?;
            Ok(App::open_with_passphrase(
                config.clone(),
                Some(&passphrase),
            )?)
        }
        Err(e) => Err(e.into()),
    }
}

fn read_passphrase(prompt: &str) -> Result<String, Box<dyn std::error::Error>> {
    rpassword::prompt_password(prompt).map_err(|e| {
        input_error(format!(
            "could not read the passphrase ({e}); set {PASSPHRASE_ENV} for non-interactive use"
        ))
        .into()
    })
}

/// arti-style destructive-action confirmation: the user must type `yes`.
fn confirm(yes: bool, question: &str) -> Result<(), Box<dyn std::error::Error>> {
    if yes {
        return Ok(());
    }
    println!("{question}");
    print!("Type 'yes' to continue: ");
    std::io::stdout().flush()?;
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    if answer.trim().eq_ignore_ascii_case("yes") {
        Ok(())
    } else {
        Err(input_error("cancelled; nothing was changed".to_owned()).into())
    }
}

/// Resolve the recipient and the text of a `say`/`send` invocation.
///
/// With `--to`, every positional argument is message text (so `send --to alice hello`
/// sends "hello"). Without it, the first positional argument is the recipient.
fn split_message(to: Option<String>, args: &[String]) -> Result<(String, String), std::io::Error> {
    let (who, text) = match to {
        Some(to) => (to, args.join(" ")),
        None => match args.split_first() {
            Some((first, rest)) => (first.clone(), rest.join(" ")),
            None => {
                return Err(input_error(
                    "missing recipient; usage: pingme say <who> <text>".to_owned(),
                ))
            }
        },
    };
    if text.trim().is_empty() {
        return Err(input_error(format!(
            "missing message text; usage: pingme say {who} <text>"
        )));
    }
    Ok((who, text))
}

fn print_people(app: &App) -> Result<(), Box<dyn std::error::Error>> {
    let contacts = app.list_contacts()?;
    if contacts.is_empty() {
        println!("No contacts yet.");
        println!("Share `pingme invite` and add theirs with `pingme add <token>`.");
        return Ok(());
    }
    println!("✓ = safety number verified   ✗ = not verified yet");
    for contact in &contacts {
        println!(
            "{}  {:<24} {:<9} peer={} addr={}",
            trust_badge(contact),
            contact.display_name,
            contact.status.as_str(),
            contact.peer_id.as_deref().unwrap_or("-"),
            contact.peer_addr.as_deref().unwrap_or("-")
        );
        println!(
            "   {}  compare: pingme code {}",
            short(&contact.fingerprint),
            contact.display_name
        );
    }
    println!();
    println!(
        "Verify: pingme code <who>, compare over another channel, then pingme verify <who> <code>."
    );
    Ok(())
}

fn add_contact(
    app: &App,
    invitation: String,
    name: Option<String>,
    peer: Option<String>,
    addr: Option<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    // Anti-enumeration / duplicate-key warning (Briar-style).
    if let Some(existing) = app.contact_for_invitation(&invitation)? {
        println!(
            "⚠ This invitation belongs to an existing contact: {} ({})",
            existing.display_name,
            short(&existing.fingerprint)
        );
        println!("  One identity key can only be one contact. Nothing changed.");
        println!(
            "  To re-add under another name, remove the old entry first: pingme forget {}",
            existing.display_name
        );
        return Ok(());
    }
    let desired = name
        .clone()
        .or_else(|| app.invitation_label(&invitation).ok().flatten())
        .unwrap_or_default();
    if !desired.is_empty() {
        if let Some(other) = app
            .list_contacts()?
            .into_iter()
            .find(|c| c.display_name.eq_ignore_ascii_case(&desired))
        {
            println!(
                "⚠ A contact named '{}' already exists with a different identity key.",
                other.display_name
            );
            println!(
                "  Their security code changed, or this is someone else. Compare both with `pingme code`."
            );
        }
    }
    let contact = app.add_contact(&invitation, name, peer, addr)?;
    println!(
        "Added {} ({}) - status {}.",
        contact.display_name,
        short(&contact.fingerprint),
        contact.status.as_str()
    );
    if contact.status != ContactStatus::Accepted {
        println!("Accept them with: pingme accept {}", contact.display_name);
    }
    println!(
        "When you can talk over another channel: pingme code {}",
        contact.display_name
    );
    Ok(())
}

fn accept_contact(app: &App, query: &str) -> Result<(), Box<dyn std::error::Error>> {
    let contact = resolve_contact(app, query)?;
    app.accept_contact(&contact.fingerprint)?;
    println!(
        "Accepted {} ({}). They can now message you.",
        contact.display_name,
        short(&contact.fingerprint)
    );
    Ok(())
}

fn reject_contact(app: &App, query: &str) -> Result<(), Box<dyn std::error::Error>> {
    let contact = resolve_contact(app, query)?;
    app.reject_contact(&contact.fingerprint)?;
    println!(
        "Rejected {} ({}).",
        contact.display_name,
        short(&contact.fingerprint)
    );
    Ok(())
}

fn print_conversations(app: &App) -> Result<(), Box<dyn std::error::Error>> {
    let conversations = app.list_conversations()?;
    if conversations.is_empty() {
        println!("No conversations yet. Start one with `pingme say <who> hello`.");
        return Ok(());
    }
    for conversation in conversations {
        let contact = app.get_contact(&conversation.conversation).ok();
        let name = contact
            .as_ref()
            .map(|c| c.display_name.clone())
            .unwrap_or_else(|| short(&conversation.conversation).to_owned());
        let badge = contact.as_ref().map(trust_badge).unwrap_or("✗");
        println!(
            "{}  {:<24} {} message(s)  read: pingme read {}",
            badge, name, conversation.message_count, name
        );
    }
    Ok(())
}

fn print_status(app: &App, json: bool) -> Result<(), Box<dyn std::error::Error>> {
    let status = app.status()?;
    let contacts = app.list_contacts()?;
    let verified = contacts.iter().filter(|c| c.verified).count();
    let outbox = app.pending_outbox()?;
    if json {
        let value = serde_json::json!({
            "version": status.version,
            "schema_version": status.schema_version,
            "identity_fingerprint": status.identity_fingerprint,
            "network_mode": status.network_mode.as_str(),
            "network_active": status.network_active,
            "database_encrypted_at_rest": status.database_encrypted_at_rest,
            "contacts": contacts.len(),
            "contacts_verified": verified,
            "outbox_pending": outbox.len(),
            "created_at_unix": status.created_at_unix,
        });
        println!("{}", serde_json::to_string_pretty(&value)?);
        return Ok(());
    }
    println!("PINGME {}", status.version);
    println!();
    println!(
        "Identity   {}",
        status.identity_fingerprint.as_deref().unwrap_or("(none)")
    );
    println!("           show: pingme me");
    println!(
        "Network    {}{}",
        status.network_mode,
        if status.network_active {
            " (running)"
        } else {
            ""
        }
    );
    println!(
        "           {}",
        if status.network_mode == NetworkMode::DirectP2p && status.direct_p2p_opt_in {
            "receive: pingme listen"
        } else {
            "change: pingme net direct"
        }
    );
    println!(
        "Storage    {}",
        if status.database_encrypted_at_rest {
            "encrypted at rest"
        } else {
            "NOT encrypted at rest"
        }
    );
    println!("           encrypt: pingme lock on");
    println!("Contacts   {} ({verified} verified)", contacts.len());
    println!("           list: pingme people");
    println!("Outbox     {} awaiting acknowledgement", outbox.len());
    println!("           view: pingme outbox");
    Ok(())
}

async fn run(cli: Cli) -> Result<(), Box<dyn std::error::Error>> {
    let data_dir = Config::resolve_data_dir(cli.data_dir.clone())?;
    let config = Config::load(data_dir)?;
    let yes = cli.yes;
    let json = cli.json;
    match cli.command {
        Command::Init => {
            let app = App::init(config)?;
            let public = app.public_identity()?;
            println!("PINGME initialized in {}", app.config().data_dir.display());
            println!();
            println!("Your identity fingerprint:");
            println!("  {}", public.fingerprint_grouped());
            println!();
            println!("Step 1  Create an invitation:  pingme invite --label \"Your name\"");
            println!("Step 2  Send it over a channel you trust (in person is best).");
            println!("Step 3  Add their invitation:  pingme add <token>");
            println!("        then accept them:      pingme accept <name>");
            println!();
            println!(
                "Keep {} private: it holds your identity seed.",
                app.config().db_path().display()
            );
            println!("Optional: `pingme lock on` encrypts the seed and message bodies at rest.");
            println!("Compare safety numbers once connected: `pingme code <name>`.");
        }
        Command::Me => {
            let app = open_app(&config)?;
            let public = app.public_identity()?;
            println!("fingerprint : {}", public.fingerprint_grouped());
            println!("public key  : {}", public.to_base64());
            println!("short id    : {}", public.short_fingerprint());
            println!();
            println!("Share `pingme invite` out-of-band; nothing is published anywhere.");
            println!("Verify contacts with `pingme code <name>` after they accept you.");
        }
        Command::Invite { label } => {
            let app = open_app(&config)?;
            let encoded = app.create_invitation(label)?;
            println!("{encoded}");
            println!();
            println!(
                "Share this token privately. Anyone who has it can send you a contact request."
            );
            println!("It does not reveal your IP address or publish anything to a server.");
        }
        Command::Add {
            invitation,
            name,
            peer,
            addr,
        } => {
            let app = open_app(&config)?;
            add_contact(&app, invitation, name, peer, addr)?;
        }
        Command::Accept { contact } => {
            let app = open_app(&config)?;
            accept_contact(&app, &contact)?;
        }
        Command::Reject { contact } => {
            let app = open_app(&config)?;
            reject_contact(&app, &contact)?;
        }
        Command::People => {
            let app = open_app(&config)?;
            print_people(&app)?;
        }
        Command::Say {
            to,
            peer,
            addr,
            args,
        } => {
            let (who, text) = split_message(to, &args)?;
            let mut app = open_app(&config)?;
            let contact = resolve_contact(&app, &who)?;
            // A sender does not need a public listener, but libp2p requires a
            // localhost socket to be opened before requests can be made.
            if let Err(e) = app.start_network(Some("/ip4/127.0.0.1/tcp/0")).await {
                return Err(input_error(format!(
                    "{e}\nHint: this build implements only the direct transport. Enable it with `pingme net direct`."
                ))
                .into());
            }
            let outcome = app
                .send_message(
                    &contact.fingerprint,
                    peer.as_deref(),
                    addr.as_deref(),
                    &text,
                )
                .await?;
            if outcome.delivered {
                println!(
                    "delivered {} ({} attempt{})",
                    short(&outcome.message.id),
                    outcome.attempts,
                    if outcome.attempts == 1 { "" } else { "s" }
                );
                if !contact.verified {
                    println!(
                        "tip: this contact is not verified yet; compare safety numbers with `pingme code {}`.",
                        contact.display_name
                    );
                }
            } else {
                println!(
                    "NOT delivered {} (state {}, attempt {}/{}): {}",
                    short(&outcome.message.id),
                    outcome.message.state.as_str(),
                    outcome.attempts,
                    MAX_DELIVERY_ATTEMPTS,
                    outcome.error.as_deref().unwrap_or("unknown error")
                );
                if outcome.message.state == DeliveryState::Failed {
                    println!(
                        "Retries exhausted; inspect `pingme read {}`.",
                        contact.display_name
                    );
                } else {
                    println!("The message remains in the persistent outbox and can be retried.");
                }
            }
            app.stop_network();
        }
        Command::Read { contact, limit } => {
            let app = open_app(&config)?;
            let Some(query) = contact else {
                print_conversations(&app)?;
                return Ok(());
            };
            let resolved = resolve_contact(&app, &query)?;
            let messages = app.list_messages(&resolved.fingerprint)?;
            println!(
                "{}  {}  {}",
                resolved.display_name,
                trust_badge(&resolved),
                if resolved.verified {
                    "verified".to_owned()
                } else {
                    format!("not verified (pingme code {})", resolved.display_name)
                }
            );
            if messages.is_empty() {
                println!(
                    "No messages yet. Send one with `pingme say {} hello`.",
                    resolved.display_name
                );
                return Ok(());
            }
            let skip = messages.len().saturating_sub(limit);
            for message in messages.into_iter().skip(skip) {
                let who = match message.direction {
                    Direction::Outgoing => "you ->",
                    Direction::Incoming => "<- them",
                };
                println!("{} [{}] {}", who, message.state.as_str(), message.body);
            }
        }
        Command::Outbox => {
            let app = open_app(&config)?;
            let messages = app.pending_outbox()?;
            if messages.is_empty() {
                println!("Outbox is empty.");
            }
            for message in messages {
                println!(
                    "{}  to {}  state {}  attempts {}/{}  {}",
                    short(&message.id),
                    short(&message.conversation),
                    message.state.as_str(),
                    message.attempts,
                    MAX_DELIVERY_ATTEMPTS,
                    message.body
                );
            }
        }
        Command::Net { action } => match action {
            None | Some(NetAction::Status) => {
                let app = open_app(&config)?;
                let current = app.config().network_mode;
                println!("Network mode: {current}");
                for mode in NetworkMode::ALL {
                    let mark = if mode == current { "*" } else { " " };
                    println!("{mark} {:<16} {}", mode.as_str(), mode.description());
                }
                println!();
                println!("Implemented transport: direct-p2p only (explicit opt-in).");
                if current == NetworkMode::DirectP2p && app.config().direct_p2p_opt_in {
                    println!("Direct mode is enabled; start receiving with `pingme listen`.");
                } else {
                    println!("Enable it: pingme net direct   (peers will see your IP address)");
                }
            }
            Some(NetAction::Direct) => {
                let mut app = open_app(&config)?;
                if app.config().network_mode == NetworkMode::DirectP2p
                    && app.config().direct_p2p_opt_in
                {
                    println!("Direct mode is already enabled.");
                    return Ok(());
                }
                confirm(
                    yes,
                    "Direct connections reveal your IP address to the people you message.\n\
                     Tor and I2P are not implemented in this build.",
                )?;
                app.set_network_mode(NetworkMode::DirectP2p, true)?;
                println!("Direct mode enabled. Start receiving with `pingme listen`.");
            }
            Some(NetAction::Set { mode, allow_direct }) => {
                let mut app = open_app(&config)?;
                if mode == NetworkMode::DirectP2p {
                    if !allow_direct {
                        return Err(input_error(
                            "direct-p2p reveals your IP address; pass --allow-direct or use `pingme net direct`"
                                .to_owned(),
                        )
                        .into());
                    }
                    confirm(
                        yes,
                        "Direct connections reveal your IP address to the people you message.\n\
                         Tor and I2P are not implemented in this build.",
                    )?;
                }
                app.set_network_mode(mode, allow_direct)?;
                println!("Network mode set to {mode}.");
                if mode != NetworkMode::DirectP2p {
                    println!("No transport is implemented for this mode in this build.");
                }
            }
        },
        Command::Listen { listen } => {
            let mut app = open_app(&config)?;
            let info = app.start_network(listen.as_deref()).await?;
            println!("PeerId      : {}", info.peer_id);
            println!("Listening on: {}", info.listen_addr);
            println!(
                "Share that address with a contact: `pingme add --peer {} --addr {}`.",
                info.peer_id, info.bound_addr
            );
            println!("Waiting for messages; press Ctrl-C to stop.");
            tokio::signal::ctrl_c().await?;
            println!("Stopping after the current operation; press Ctrl-C again to force.");
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = tokio::time::sleep(Duration::from_secs(3)) => {}
            }
            app.stop_network();
            println!("Stopped.");
        }
        Command::Code { contact } => {
            let app = open_app(&config)?;
            let resolved = resolve_contact(&app, &contact)?;
            let code = app.safety_number(&resolved.fingerprint)?;
            println!(
                "Safety number for {} ({}):",
                resolved.display_name,
                short(&resolved.fingerprint)
            );
            println!();
            println!("  {code}");
            println!();
            println!(
                "Compare this with {} over a different channel (in person, a call you started, another messenger).",
                resolved.display_name
            );
            println!("They should run `pingme code <your name>` and read their number.");
            println!(
                "If the numbers match: pingme verify {} <code>",
                resolved.display_name
            );
            println!(
                "Status: {}",
                if resolved.verified {
                    "already verified"
                } else {
                    "not verified yet"
                }
            );
        }
        Command::Verify { contact, code } => {
            let app = open_app(&config)?;
            let resolved = resolve_contact(&app, &contact)?;
            app.verify_contact(&resolved.fingerprint, &code)?;
            println!(
                "✓ {} is now verified ({}). Their key is pinned to this safety number.",
                resolved.display_name,
                short(&resolved.fingerprint)
            );
        }
        Command::Forget { contact } => {
            let app = open_app(&config)?;
            let resolved = resolve_contact(&app, &contact)?;
            let count = app.list_messages(&resolved.fingerprint)?.len();
            confirm(
                yes,
                &format!(
                    "This permanently deletes {} and {} message(s) from this device.",
                    resolved.display_name, count
                ),
            )?;
            let removed = app.forget_contact(&resolved.fingerprint)?;
            println!(
                "Forgot {} ({} message(s) removed).",
                resolved.display_name, removed
            );
        }
        Command::Lock { action } => match action {
            LockAction::Status => {
                if App::database_encrypted(&config)? {
                    println!("At rest: encrypted (identity seed and message bodies).");
                    println!("The passphrase is required to open this data directory.");
                    println!("For scripts, set {PASSPHRASE_ENV} instead of typing it.");
                } else {
                    println!("At rest: NOT encrypted.");
                    println!("Encrypt now: pingme lock on");
                }
                println!(
                    "Metadata (contact names, timestamps, delivery states) is never encrypted."
                );
            }
            LockAction::On => {
                let mut app = open_app(&config)?;
                if app.lock_enabled()? {
                    println!("At-rest encryption is already enabled.");
                    println!("To change the passphrase, run `pingme lock off` first (not implemented yet).");
                    return Ok(());
                }
                println!(
                    "If you lose this passphrase, you lose your identity and messages. There is no recovery."
                );
                let (first, second) = match std::env::var_os(PASSPHRASE_ENV) {
                    Some(passphrase) if !passphrase.is_empty() => {
                        let passphrase = passphrase.to_string_lossy().into_owned();
                        (passphrase.clone(), passphrase)
                    }
                    _ => {
                        let first = read_passphrase("New passphrase: ")?;
                        let second = read_passphrase("Repeat passphrase: ")?;
                        (first, second)
                    }
                };
                if first.is_empty() {
                    return Err(input_error("passphrase must not be empty".to_owned()).into());
                }
                if first != second {
                    return Err(input_error("passphrases do not match".to_owned()).into());
                }
                app.enable_lock(&first)?;
                println!("Encryption enabled. The passphrase is required from now on.");
                println!(
                    "Metadata (contact names, timestamps, delivery states) remains visible in the file."
                );
            }
            LockAction::Off => {
                let mut app = open_app(&config)?;
                if !app.lock_enabled()? {
                    println!("At-rest encryption is not enabled.");
                    return Ok(());
                }
                confirm(
                    yes,
                    "This removes encryption at rest; the identity seed and message bodies will be stored as plaintext.",
                )?;
                app.disable_lock()?;
                println!("Encryption disabled.");
            }
        },
        Command::Privacy => {
            let app = open_app(&config)?;
            println!("Network mode: {}", app.config().network_mode);
            println!("This build:");
            println!("  - implements only the direct libp2p transport (TCP + Noise + Yamux)");
            println!("  - runs PINGME Noise XX end-to-end encryption on top of it");
            println!("  - never substitutes a direct connection for Tor or I2P");
            println!("  - collects no telemetry or analytics");
            println!(
                "  - encrypts the identity seed and message bodies when `pingme lock on` is used"
            );
            println!("  - leaves metadata (names, timestamps, delivery states) readable on disk");
            println!("Anonymity claims are not made: Tor/I2P are not implemented yet.");
        }
        Command::Status => {
            let app = open_app(&config)?;
            print_status(&app, json)?;
        }
        Command::Diagnostics => {
            let app = open_app(&config)?;
            let diagnostics = app.diagnostics()?;
            println!("version                    : {}", diagnostics.version);
            println!(
                "platform                   : {}/{}",
                diagnostics.os, diagnostics.arch
            );
            println!(
                "schema version             : {}",
                diagnostics.schema_version
            );
            println!(
                "database encrypted at rest : {}",
                diagnostics.database_encrypted_at_rest
            );
            println!(
                "identity present           : {}",
                diagnostics.identity_present
            );
            println!("network mode               : {}", diagnostics.network_mode);
            println!(
                "network components active  : {}",
                diagnostics.network_components_active
            );
        }
        Command::Conversations => {
            let app = open_app(&config)?;
            print_conversations(&app)?;
        }
        Command::Contact { action } => {
            let app = open_app(&config)?;
            match action {
                LegacyContactAction::Add {
                    invitation,
                    name,
                    peer,
                    addr,
                } => add_contact(&app, invitation, name, peer, addr)?,
                LegacyContactAction::List => print_people(&app)?,
                LegacyContactAction::Accept { contact } => accept_contact(&app, &contact)?,
                LegacyContactAction::Reject { contact } => reject_contact(&app, &contact)?,
            }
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(std::iter::once("pingme").chain(args.iter().copied()))
    }

    fn say_args(args: &[&str]) -> (Option<String>, Vec<String>) {
        match parse(args).unwrap().command {
            Command::Say { to, args, .. } => (to, args),
            _ => panic!("expected say"),
        }
    }

    #[test]
    fn cli_definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn bare_invocation_shows_help() {
        let error = match parse(&[]) {
            Ok(_) => panic!("expected a help error for a bare invocation"),
            Err(error) => error,
        };
        assert_eq!(
            error.kind(),
            clap::error::ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand
        );
    }

    #[test]
    fn new_verbs_and_aliases_parse() {
        assert!(matches!(parse(&["me"]).unwrap().command, Command::Me));
        assert!(matches!(parse(&["identity"]).unwrap().command, Command::Me));
        assert!(matches!(parse(&["who"]).unwrap().command, Command::Me));
        assert!(matches!(
            parse(&["link"]).unwrap().command,
            Command::Invite { .. }
        ));
        assert!(matches!(
            parse(&["contacts"]).unwrap().command,
            Command::People
        ));
        assert!(matches!(
            parse(&["pending"]).unwrap().command,
            Command::Outbox
        ));
        assert!(matches!(
            parse(&["messages", "alice", "-n", "3"]).unwrap().command,
            Command::Read { limit: 3, .. }
        ));
        assert!(matches!(
            parse(&["code", "alice"]).unwrap().command,
            Command::Code { .. }
        ));
        assert!(matches!(
            parse(&["verify", "alice", "12345 67890"]).unwrap().command,
            Command::Verify { .. }
        ));
        assert!(matches!(
            parse(&["forget", "alice", "--yes"]).unwrap().command,
            Command::Forget { .. }
        ));
        assert!(matches!(
            parse(&["lock", "status"]).unwrap().command,
            Command::Lock {
                action: LockAction::Status
            }
        ));
        assert!(matches!(
            parse(&["net", "direct"]).unwrap().command,
            Command::Net {
                action: Some(NetAction::Direct)
            }
        ));
        assert!(matches!(
            parse(&["status", "--json"]).unwrap().command,
            Command::Status
        ));
    }

    #[test]
    fn say_accepts_positional_and_to_flag() {
        let (to, args) = say_args(&["say", "alice", "hello", "there"]);
        assert!(to.is_none());
        assert_eq!(args, vec!["alice", "hello", "there"]);

        let (to, args) = say_args(&["send", "--to", "alice", "hello", "there"]);
        assert_eq!(to.as_deref(), Some("alice"));
        assert_eq!(args, vec!["hello", "there"]);

        // Overrides are parsed before the message text.
        let (to, args) = say_args(&[
            "say",
            "--peer",
            "12D3KooW",
            "--addr",
            "/ip4/127.0.0.1/tcp/1",
            "alice",
            "hi",
        ]);
        assert!(to.is_none());
        assert_eq!(args, vec!["alice", "hi"]);
    }

    #[test]
    fn split_message_keeps_all_words_in_both_forms() {
        let (who, text) =
            split_message(None, &["alice".into(), "hi".into(), "there".into()]).unwrap();
        assert_eq!(who, "alice");
        assert_eq!(text, "hi there");

        let (who, text) =
            split_message(Some("alice".into()), &["hi".into(), "there".into()]).unwrap();
        assert_eq!(who, "alice");
        assert_eq!(text, "hi there");

        // `send --to alice hello` must not drop "hello".
        let (who, text) = split_message(Some("alice".into()), &["hello".into()]).unwrap();
        assert_eq!(who, "alice");
        assert_eq!(text, "hello");

        assert!(split_message(None, &["alice".into()]).is_err());
        assert!(split_message(Some("alice".into()), &[]).is_err());
        assert!(split_message(None, &[]).is_err());
        assert!(split_message(None, &["alice".into(), "   ".into()]).is_err());
    }

    #[test]
    fn legacy_nested_commands_still_parse() {
        assert!(matches!(
            parse(&["contact", "add", "TOKEN"]).unwrap().command,
            Command::Contact { .. }
        ));
        assert!(matches!(
            parse(&["network", "set", "direct-p2p", "--allow-direct"])
                .unwrap()
                .command,
            Command::Net {
                action: Some(NetAction::Set { .. })
            }
        ));
        assert!(matches!(
            parse(&["conversations"]).unwrap().command,
            Command::Conversations
        ));
        assert!(matches!(
            parse(&["diagnostics"]).unwrap().command,
            Command::Diagnostics
        ));
    }
}
