//! Application core shared by every client (CLI, TUI, future GUI).
//!
//! The core owns configuration, the local SQLite database, the PINGME identity and an
//! optional libp2p node. It contains no UI code. All networking goes through
//! `pingme-network`, which enforces the transport policy before opening any socket.

use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

use pingme_crypto::CryptoError;
use pingme_delivery::{
    self as delivery, DeliveryError, FailureDisposition, IncomingDisposition, MAX_ATTEMPTS,
};
use pingme_identity::{Identity, IdentityError, Invitation, PublicIdentity};
use pingme_messaging::MessagingError;
use pingme_network::{
    format_listen_addr, parse_multiaddr, parse_peer_id, IncomingHandler, IncomingMessage,
    NetworkError, Node, NodeConfig, SendRequest,
};
use pingme_storage::Storage;
use pingme_transport::TransportError;

pub use pingme_config::{Config, ConfigError, NetworkMode};
pub use pingme_events::{Event, EventBus};
pub use pingme_messaging::{MAX_BODY_BYTES, PROTOCOL_NAME};
pub use pingme_storage::{
    ContactRecord, ContactStatus, ConversationSummary, DeliveryState, Direction, MessageRecord,
    StorageError, StoredIdentity,
};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
const CREATED_AT_KEY: &str = "created_at_unix";
const MAX_DISPLAY_NAME_CHARS: usize = 64;
const DEFAULT_LISTEN_ADDR: &str = "/ip4/0.0.0.0/tcp/0";

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error(transparent)]
    Storage(#[from] StorageError),
    #[error(transparent)]
    Identity(#[from] IdentityError),
    #[error(transparent)]
    Messaging(#[from] MessagingError),
    #[error(transparent)]
    Delivery(#[from] DeliveryError),
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error(transparent)]
    Network(#[from] NetworkError),
    #[error(transparent)]
    Transport(#[from] TransportError),
    #[error("PINGME is not initialized in this data directory; run `pingme init`")]
    NotInitialized,
    #[error("PINGME is already initialized in this data directory; refusing to overwrite it")]
    AlreadyInitialized,
    #[error("system clock is before the Unix epoch")]
    Clock,
    #[error("stored setting '{0}' is corrupt")]
    CorruptSetting(&'static str),
    #[error("stored identity is corrupt")]
    CorruptIdentity,
    #[error("the local database is locked by another thread")]
    StorageBusy,
    #[error("no contact with fingerprint '{0}'")]
    ContactNotFound(String),
    #[error("contact '{0}' has not accepted the invitation yet")]
    ContactNotAccepted(String),
    #[error("contact '{0}' has no libp2p peer id; re-add it with `--peer`")]
    ContactMissingPeer(String),
    #[error("contact name must be between 1 and {MAX_DISPLAY_NAME_CHARS} characters and contain no control characters")]
    InvalidContactName,
    #[error("you cannot add your own identity as a contact")]
    SelfContact,
    #[error("the network node is not running; start it first")]
    NetworkNotStarted,
    #[error("the network node is already running")]
    NetworkAlreadyStarted,
    #[error(
        "the safety number does not match; check the code over a separate channel and try again"
    )]
    SafetyNumberMismatch,
}

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    pub version: &'static str,
    pub schema_version: u32,
    pub network_mode: NetworkMode,
    pub direct_p2p_opt_in: bool,
    pub created_at_unix: u64,
    /// The local PINGME identity fingerprint (full lowercase hex), if initialized.
    pub identity_fingerprint: Option<String>,
    /// Whether a libp2p node is running in this process.
    pub network_active: bool,
    /// Whether the identity seed and message bodies are encrypted at rest.
    pub database_encrypted_at_rest: bool,
}

/// Deliberately contains no paths, keys or addresses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostics {
    pub version: &'static str,
    pub os: &'static str,
    pub arch: &'static str,
    pub schema_version: u32,
    pub database_encrypted_at_rest: bool,
    pub network_mode: NetworkMode,
    pub network_components_active: bool,
    pub identity_present: bool,
}

/// A running network node's addressing information.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkInfo {
    /// libp2p `PeerId` (transport identity; **not** the PINGME identity).
    pub peer_id: String,
    /// Bound listen address including the `/p2p/<peer-id>` suffix.
    pub listen_addr: String,
    /// The raw bound multiaddress as reported by libp2p.
    pub bound_addr: String,
}

/// Result of one send attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendOutcome {
    pub message: MessageRecord,
    /// True only when the recipient acknowledged after persisting the message.
    pub delivered: bool,
    /// Attempts used so far.
    pub attempts: u32,
    /// Transport/protocol error when `delivered` is false.
    pub error: Option<String>,
}

pub struct App {
    config: Config,
    storage: Arc<Mutex<Storage>>,
    events: EventBus,
    identity: Option<Identity>,
    pub network: Option<Node>,
    listen_addr: Option<String>,
    bound_addr: Option<String>,
}

impl App {
    pub fn is_initialized(config: &Config) -> bool {
        config.db_path().exists()
    }

    /// Create a new data directory, database and PINGME identity. Never overwrites data.
    pub fn init(config: Config) -> Result<Self> {
        if Self::is_initialized(&config) {
            return Err(Error::AlreadyInitialized);
        }
        config.validate()?;
        pingme_config::create_private_dir(&config.data_dir)?;
        let storage = Storage::open(&config.db_path())?;
        let now = unix_now()?;
        storage.set_setting(CREATED_AT_KEY, &now.to_string())?;

        let identity = Identity::generate();
        save_identity(&storage, &identity, now)?;
        config.save()?;

        let events = EventBus::new();
        let app = App {
            config,
            storage: Arc::new(Mutex::new(storage)),
            events,
            identity: Some(identity),
            network: None,
            listen_addr: None,
            bound_addr: None,
        };
        app.events.publish(Event::Initialized);
        app.events.publish(Event::IdentityCreated {
            fingerprint: app
                .identity
                .as_ref()
                .map(|id| id.public().fingerprint_hex())
                .unwrap_or_default(),
        });
        Ok(app)
    }

    /// Open an existing data directory. A schema-v1 database has no identity yet; one is
    /// generated once and stored. In-flight outbox messages are recovered for retry.
    pub fn open(config: Config) -> Result<Self> {
        Self::open_with_passphrase(config, None)
    }

    /// Open an existing data directory, unlocking at-rest encryption with `passphrase`
    /// when one is supplied.
    pub fn open_with_passphrase(config: Config, passphrase: Option<&str>) -> Result<Self> {
        if !Self::is_initialized(&config) {
            return Err(Error::NotInitialized);
        }
        config.validate()?;
        let storage = match passphrase {
            Some(passphrase) => Storage::open_with_passphrase(&config.db_path(), passphrase)?,
            None => Storage::open(&config.db_path())?,
        };
        let events = EventBus::new();
        events.publish(Event::Opened {
            schema_version: storage.schema_version()?,
        });

        let identity = match storage.load_identity()? {
            Some(stored) => Some(identity_from_stored(&stored)?),
            None => {
                let now = unix_now()?;
                let identity = Identity::generate();
                save_identity(&storage, &identity, now)?;
                events.publish(Event::IdentityCreated {
                    fingerprint: identity.public().fingerprint_hex(),
                });
                Some(identity)
            }
        };

        let recovered = delivery::recover_in_flight(&storage)?;
        if recovered > 0 {
            // Recovery is observable through `pingme outbox`.
        }

        Ok(App {
            config,
            storage: Arc::new(Mutex::new(storage)),
            events,
            identity,
            network: None,
            listen_addr: None,
            bound_addr: None,
        })
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    pub fn events(&self) -> &EventBus {
        &self.events
    }

    fn storage(&self) -> Result<MutexGuard<'_, Storage>> {
        self.storage.lock().map_err(|_| Error::StorageBusy)
    }

    fn identity(&self) -> Result<&Identity> {
        self.identity.as_ref().ok_or(Error::CorruptIdentity)
    }

    pub fn public_identity(&self) -> Result<PublicIdentity> {
        Ok(self.identity()?.public())
    }

    pub fn fingerprint_hex(&self) -> Result<String> {
        Ok(self.public_identity()?.fingerprint_hex())
    }

    pub fn status(&self) -> Result<Status> {
        let (created_at_unix, schema_version, database_encrypted_at_rest) = {
            let storage = self.storage()?;
            let created_at_unix = storage
                .get_setting(CREATED_AT_KEY)?
                .and_then(|v| v.parse().ok())
                .ok_or(Error::CorruptSetting(CREATED_AT_KEY))?;
            (
                created_at_unix,
                storage.schema_version()?,
                storage.is_encrypted()?,
            )
        };
        Ok(Status {
            version: VERSION,
            schema_version,
            network_mode: self.config.network_mode,
            direct_p2p_opt_in: self.config.direct_p2p_opt_in,
            created_at_unix,
            identity_fingerprint: self
                .identity
                .as_ref()
                .map(|id| id.public().fingerprint_hex()),
            network_active: self.network.is_some(),
            database_encrypted_at_rest,
        })
    }

    pub fn diagnostics(&self) -> Result<Diagnostics> {
        let (schema_version, database_encrypted_at_rest) = {
            let storage = self.storage()?;
            (storage.schema_version()?, storage.is_encrypted()?)
        };
        Ok(Diagnostics {
            version: VERSION,
            os: std::env::consts::OS,
            arch: std::env::consts::ARCH,
            schema_version,
            database_encrypted_at_rest,
            network_mode: self.config.network_mode,
            network_components_active: self.network.is_some(),
            identity_present: self.identity.is_some(),
        })
    }

    // ------------------------------------------------------------------ at-rest lock

    /// Whether the database at `config` is encrypted at rest. Works without a passphrase.
    pub fn database_encrypted(config: &Config) -> Result<bool> {
        if !Self::is_initialized(config) {
            return Ok(false);
        }
        Ok(Storage::encryption_status(&config.db_path())?)
    }

    /// Whether the currently open database is encrypted at rest.
    pub fn lock_enabled(&self) -> Result<bool> {
        Ok(self.storage()?.is_encrypted()?)
    }

    /// Seal the identity seed and all message bodies with a passphrase-derived key.
    pub fn enable_lock(&mut self, passphrase: &str) -> Result<()> {
        self.storage()?.enable_encryption(passphrase)?;
        self.events.publish(Event::LockChanged { enabled: true });
        Ok(())
    }

    /// Remove at-rest encryption. The database must already be unlocked.
    pub fn disable_lock(&mut self) -> Result<()> {
        self.storage()?.disable_encryption()?;
        self.events.publish(Event::LockChanged { enabled: false });
        Ok(())
    }

    /// Record a new network policy. Selecting `direct-p2p` requires `allow_direct`.
    /// A running node must be stopped and restarted for the new policy to take effect.
    pub fn set_network_mode(&mut self, mode: NetworkMode, allow_direct: bool) -> Result<()> {
        let mut next = self.config.clone();
        next.network_mode = mode;
        next.direct_p2p_opt_in = mode.allows_direct() && allow_direct;
        next.validate()?;
        next.save()?;
        self.config = next;
        self.events.publish(Event::NetworkModeChanged { mode });
        Ok(())
    }

    // ------------------------------------------------------------------ identity

    /// Create a private, out-of-band invitation for the local identity.
    pub fn create_invitation(&self, label: Option<String>) -> Result<String> {
        let invitation = Invitation::new(self.public_identity()?, label)?;
        Ok(invitation.encode()?)
    }

    /// Add a contact from an invitation. New contacts start `pending`; messaging is only
    /// allowed once the user accepts them with [`App::accept_contact`].
    pub fn add_contact(
        &self,
        encoded_invitation: &str,
        display_name: Option<String>,
        peer_id: Option<String>,
        peer_addr: Option<String>,
    ) -> Result<ContactRecord> {
        let invitation = Invitation::parse(encoded_invitation)?;
        let public = *invitation.public_identity();
        if public == self.public_identity()? {
            return Err(Error::SelfContact);
        }
        let name = match display_name.or_else(|| invitation.label().map(str::to_owned)) {
            Some(name) => normalize_display_name(&name)?,
            None => format!("contact-{}", public.short_fingerprint()),
        };
        if let Some(peer) = &peer_id {
            parse_peer_id(peer)?;
        }
        if let Some(addr) = &peer_addr {
            parse_multiaddr(addr)?;
        }
        let fingerprint = public.fingerprint_hex();
        let now = unix_now()?;
        {
            let storage = self.storage()?;
            storage.insert_contact(
                &fingerprint,
                &public.as_bytes(),
                &name,
                Some(invitation.encode()?.as_str()),
                peer_id.as_deref(),
                peer_addr.as_deref(),
                now,
            )?;
        }
        self.events.publish(Event::ContactAdded {
            fingerprint: fingerprint.clone(),
            display_name: name,
        });
        self.storage()?
            .get_contact(&fingerprint)?
            .ok_or(Error::ContactNotFound(fingerprint))
    }

    pub fn list_contacts(&self) -> Result<Vec<ContactRecord>> {
        Ok(self.storage()?.list_contacts()?)
    }

    pub fn get_contact(&self, fingerprint: &str) -> Result<ContactRecord> {
        self.storage()?
            .get_contact(fingerprint)?
            .ok_or_else(|| Error::ContactNotFound(fingerprint.to_owned()))
    }

    fn set_contact_status(&self, fingerprint: &str, status: ContactStatus) -> Result<()> {
        let changed = self
            .storage()?
            .set_contact_status(fingerprint, status, unix_now()?)?;
        if !changed {
            return Err(Error::ContactNotFound(fingerprint.to_owned()));
        }
        self.events.publish(Event::ContactStatusChanged {
            fingerprint: fingerprint.to_owned(),
            status: status.as_str().to_owned(),
        });
        Ok(())
    }

    pub fn accept_contact(&self, fingerprint: &str) -> Result<()> {
        self.set_contact_status(fingerprint, ContactStatus::Accepted)
    }

    pub fn reject_contact(&self, fingerprint: &str) -> Result<()> {
        self.set_contact_status(fingerprint, ContactStatus::Rejected)
    }

    /// If an invitation belongs to a contact already in the database, return that contact.
    /// Used to warn about re-adding the same identity key under a different name.
    pub fn contact_for_invitation(
        &self,
        encoded_invitation: &str,
    ) -> Result<Option<ContactRecord>> {
        let invitation = Invitation::parse(encoded_invitation)?;
        let fingerprint = invitation.public_identity().fingerprint_hex();
        Ok(self.storage()?.get_contact(&fingerprint)?)
    }

    /// The label carried inside an invitation, if any (validates the token).
    pub fn invitation_label(&self, encoded_invitation: &str) -> Result<Option<String>> {
        Ok(Invitation::parse(encoded_invitation)?
            .label()
            .map(str::to_owned))
    }

    /// The safety number both contacts derive identically from their two public keys.
    pub fn safety_number(&self, fingerprint: &str) -> Result<String> {
        let contact = self.get_contact(fingerprint)?;
        let key: [u8; 32] = contact
            .public_key
            .as_slice()
            .try_into()
            .map_err(|_| Error::CorruptIdentity)?;
        let other = PublicIdentity::from_slice(&key)?;
        Ok(pingme_identity::safety_number(
            &self.public_identity()?,
            &other,
        ))
    }

    /// Confirm that the user compared the safety number over a separate channel.
    /// `code` may contain spaces or punctuation; only decimal digits are compared.
    pub fn verify_contact(&self, fingerprint: &str, code: &str) -> Result<()> {
        let expected = self.safety_number(fingerprint)?;
        let expected_digits = pingme_identity::normalize_safety_number(&expected);
        let supplied_digits = pingme_identity::normalize_safety_number(code);
        if supplied_digits != expected_digits {
            return Err(Error::SafetyNumberMismatch);
        }
        let changed = self
            .storage()?
            .set_contact_verified(fingerprint, true, unix_now()?)?;
        if !changed {
            return Err(Error::ContactNotFound(fingerprint.to_owned()));
        }
        self.events.publish(Event::ContactVerified {
            fingerprint: fingerprint.to_owned(),
        });
        Ok(())
    }

    /// Delete a contact and its entire conversation. Returns the number of removed messages.
    pub fn forget_contact(&self, fingerprint: &str) -> Result<usize> {
        let removed = self
            .storage()?
            .delete_contact(fingerprint)?
            .ok_or_else(|| Error::ContactNotFound(fingerprint.to_owned()))?;
        self.events.publish(Event::ContactRemoved {
            fingerprint: fingerprint.to_owned(),
        });
        Ok(removed)
    }

    // ------------------------------------------------------------------ messages

    /// Persist a message in the outbox as `queued`. Messaging requires an accepted contact.
    pub fn enqueue_message(&self, fingerprint: &str, body: &str) -> Result<MessageRecord> {
        let contact = self.get_contact(fingerprint)?;
        if contact.status != ContactStatus::Accepted {
            return Err(Error::ContactNotAccepted(fingerprint.to_owned()));
        }
        let message = {
            let storage = self.storage()?;
            delivery::enqueue_outgoing(&storage, fingerprint, body, unix_now()?)?
        };
        self.events.publish(Event::MessageQueued {
            id: message.id.clone(),
            conversation: fingerprint.to_owned(),
        });
        Ok(message)
    }

    pub fn list_messages(&self, fingerprint: &str) -> Result<Vec<MessageRecord>> {
        Ok(self.storage()?.list_messages(fingerprint)?)
    }

    pub fn list_conversations(&self) -> Result<Vec<ConversationSummary>> {
        Ok(self.storage()?.list_conversations()?)
    }

    pub fn pending_outbox(&self) -> Result<Vec<MessageRecord>> {
        Ok(self.storage()?.pending_outbox()?)
    }

    /// Put a failed message back in the queue.
    pub fn requeue_message(&self, id: &str) -> Result<()> {
        let changed = self.storage()?.requeue_message(id)?;
        if !changed {
            return Err(Error::Storage(StorageError::MessageNotFound(id.to_owned())));
        }
        Ok(())
    }

    // ------------------------------------------------------------------ network

    pub fn network_info(&self) -> Option<NetworkInfo> {
        let node = self.network.as_ref()?;
        Some(NetworkInfo {
            peer_id: node.peer_id().to_string(),
            listen_addr: self.listen_addr.clone().unwrap_or_default(),
            bound_addr: self.bound_addr.clone().unwrap_or_default(),
        })
    }

    /// Start the libp2p node and listen. Fails honestly when the configured privacy mode
    /// has no implemented transport; never falls back to a direct connection.
    pub async fn start_network(&mut self, listen: Option<&str>) -> Result<NetworkInfo> {
        if self.network.is_some() {
            return Err(Error::NetworkAlreadyStarted);
        }
        let identity = self.identity()?.clone();
        let local_fingerprint = identity.public().fingerprint_hex();
        let storage = Arc::clone(&self.storage);
        let events = self.events.clone();
        let handler: IncomingHandler = Arc::new(move |message| {
            handle_incoming(&storage, &events, &local_fingerprint, message)
        });

        let node = Node::start(NodeConfig {
            identity,
            mode: self.config.network_mode,
            direct_p2p_opt_in: self.config.direct_p2p_opt_in,
            handler,
        })
        .await?;

        let addr = match listen {
            Some(text) => parse_multiaddr(text)?,
            None => parse_multiaddr(DEFAULT_LISTEN_ADDR)?,
        };
        let bound = node.listen(addr).await?;
        let listen_addr = format_listen_addr(&bound, node.peer_id());
        let info = NetworkInfo {
            peer_id: node.peer_id().to_string(),
            listen_addr: listen_addr.clone(),
            bound_addr: bound.to_string(),
        };
        self.network = Some(node);
        self.listen_addr = Some(listen_addr);
        self.bound_addr = Some(bound.to_string());
        self.events.publish(Event::NetworkStarted {
            mode: self.config.network_mode,
        });
        Ok(info)
    }

    pub fn stop_network(&mut self) {
        if self.network.take().is_some() {
            self.listen_addr = None;
            self.bound_addr = None;
            self.events.publish(Event::NetworkStopped);
        }
    }

    /// Send one message to an accepted contact through the running node.
    ///
    /// The message is persisted before any bytes leave the machine. Delivery is confirmed
    /// only by the recipient's acknowledgement; a transport failure requeues the message
    /// (or marks it `failed` once attempts are exhausted) and is reported in
    /// [`SendOutcome::error`].
    pub async fn send_message(
        &self,
        fingerprint: &str,
        peer_id: Option<&str>,
        addr: Option<&str>,
        body: &str,
    ) -> Result<SendOutcome> {
        let node = self.network.as_ref().ok_or(Error::NetworkNotStarted)?;
        let contact = self.get_contact(fingerprint)?;
        if contact.status != ContactStatus::Accepted {
            return Err(Error::ContactNotAccepted(fingerprint.to_owned()));
        }
        let peer_text = peer_id
            .map(str::to_owned)
            .or_else(|| contact.peer_id.clone())
            .ok_or_else(|| Error::ContactMissingPeer(fingerprint.to_owned()))?;
        let peer = parse_peer_id(&peer_text)?;
        let addr_text = addr
            .map(str::to_owned)
            .or_else(|| contact.peer_addr.clone());
        let addr = match addr_text {
            Some(text) => Some(parse_multiaddr(&text)?),
            None => None,
        };
        let public_key: [u8; 32] = contact
            .public_key
            .as_slice()
            .try_into()
            .map_err(|_| Error::CorruptIdentity)?;
        let contact_identity = PublicIdentity::from_slice(&public_key)?;

        let now = unix_now()?;
        let message = {
            let storage = self.storage()?;
            delivery::enqueue_outgoing(&storage, fingerprint, body, now)?
        };
        self.events.publish(Event::MessageQueued {
            id: message.id.clone(),
            conversation: fingerprint.to_owned(),
        });
        {
            let storage = self.storage()?;
            delivery::begin_attempt(&storage, &message.id, now)?;
        }

        // One delivery attempt has already been recorded. Retry transient transport
        // failures up to MAX_ATTEMPTS, sleeping briefly between attempts; identity,
        // protocol and rejection errors are final and are never retried.
        let mut last_error: Option<NetworkError> = None;
        let mut delivered = false;
        loop {
            let request = SendRequest {
                peer,
                addr: addr.clone(),
                contact: contact_identity,
                message_id: message.id.clone(),
                body: body.to_owned(),
                created_at: now,
            };
            match node.send_message(request).await {
                Ok(_ack) => {
                    delivered = true;
                    break;
                }
                Err(error) => {
                    let retryable = matches!(error, NetworkError::Libp2p(_));
                    last_error = Some(error);
                    let disposition = {
                        let storage = self.storage()?;
                        delivery::record_failed_attempt(&storage, &message.id)?
                    };
                    let retry = match disposition {
                        FailureDisposition::RetryQueued { attempts } => {
                            retryable && attempts < MAX_ATTEMPTS
                        }
                        FailureDisposition::PermanentlyFailed { .. } => false,
                    };
                    if !retry {
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
                    let storage = self.storage()?;
                    delivery::begin_attempt(&storage, &message.id, unix_now()?)?;
                }
            }
        }

        if delivered {
            let record = {
                let storage = self.storage()?;
                delivery::confirm_delivered(&storage, &message.id, unix_now()?)?;
                storage.get_message(&message.id)?.ok_or_else(|| {
                    Error::Storage(StorageError::MessageNotFound(message.id.clone()))
                })?
            };
            self.events.publish(Event::MessageDelivered {
                id: message.id.clone(),
                conversation: fingerprint.to_owned(),
            });
            Ok(SendOutcome {
                attempts: record.attempts,
                message: record,
                delivered: true,
                error: None,
            })
        } else {
            let record = {
                let storage = self.storage()?;
                storage.get_message(&message.id)?.ok_or_else(|| {
                    Error::Storage(StorageError::MessageNotFound(message.id.clone()))
                })?
            };
            self.events.publish(Event::MessageDeliveryFailed {
                id: message.id.clone(),
                conversation: fingerprint.to_owned(),
            });
            Ok(SendOutcome {
                attempts: record.attempts,
                message: record,
                delivered: false,
                error: Some(
                    last_error
                        .map(|e| e.to_string())
                        .unwrap_or_else(|| "delivery failed".to_owned()),
                ),
            })
        }
    }
}

/// Validate an incoming message for a running node: the sender must be an accepted
/// contact, and the message is persisted with deduplication before it is acknowledged.
fn handle_incoming(
    storage: &Arc<Mutex<Storage>>,
    events: &EventBus,
    local_fingerprint: &str,
    message: IncomingMessage,
) -> std::result::Result<(), String> {
    let guard = storage.lock().map_err(|_| "storage_busy".to_owned())?;
    let contact = guard
        .get_contact(&message.sender_fingerprint)
        .map_err(|_| "storage_error".to_owned())?
        .ok_or_else(|| "unknown_contact".to_owned())?;
    if contact.status != ContactStatus::Accepted {
        return Err("contact_not_accepted".to_owned());
    }
    if message.sender_fingerprint == local_fingerprint {
        return Err("sender_mismatch".to_owned());
    }
    let disposition = delivery::record_incoming(
        &guard,
        &message.sender_fingerprint,
        &message.id,
        &message.body,
        message.created_at,
    )
    .map_err(|_| "storage_error".to_owned())?;
    drop(guard);
    if disposition == IncomingDisposition::Stored {
        events.publish(Event::MessageReceived {
            id: message.id,
            conversation: message.sender_fingerprint,
        });
    }
    Ok(())
}

fn save_identity(storage: &Storage, identity: &Identity, now: u64) -> Result<()> {
    storage.save_identity(&pingme_storage::StoredIdentity {
        public_key: identity.public().as_bytes().to_vec(),
        seed: identity.seed_bytes().to_vec(),
        created_at: now,
    })?;
    Ok(())
}

fn identity_from_stored(stored: &pingme_storage::StoredIdentity) -> Result<Identity> {
    let seed: [u8; 32] = stored
        .seed
        .as_slice()
        .try_into()
        .map_err(|_| Error::CorruptIdentity)?;
    let identity = Identity::from_seed_bytes(&seed);
    if identity.public().as_bytes().as_slice() != stored.public_key.as_slice() {
        return Err(Error::CorruptIdentity);
    }
    Ok(identity)
}

fn normalize_display_name(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.chars().count() > MAX_DISPLAY_NAME_CHARS
        || trimmed.chars().any(char::is_control)
    {
        return Err(Error::InvalidContactName);
    }
    Ok(trimmed.to_owned())
}

fn unix_now() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| Error::Clock)
}

/// `MAX_ATTEMPTS` is re-exported for clients that display retry limits.
pub const MAX_DELIVERY_ATTEMPTS: u32 = MAX_ATTEMPTS;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn cfg(dir: &tempfile::TempDir) -> Config {
        Config::new(dir.path().join("data"))
    }

    #[test]
    fn open_before_init_fails() {
        let d = tempfile::tempdir().unwrap();
        assert!(matches!(App::open(cfg(&d)), Err(Error::NotInitialized)));
    }

    #[test]
    fn init_creates_identity_and_reopen_persists_it() {
        let d = tempfile::tempdir().unwrap();
        let app = App::init(cfg(&d)).unwrap();
        let fingerprint = app.fingerprint_hex().unwrap();
        assert_eq!(fingerprint.len(), 64);
        let s = app.status().unwrap();
        assert_eq!(
            s.identity_fingerprint.as_deref(),
            Some(fingerprint.as_str())
        );
        assert_eq!(s.schema_version, 4);
        assert!(!s.network_active);
        assert!(!s.database_encrypted_at_rest);

        let again = App::open(Config::load(d.path().join("data")).unwrap()).unwrap();
        assert_eq!(again.fingerprint_hex().unwrap(), fingerprint);
        assert_eq!(
            again.public_identity().unwrap(),
            app.public_identity().unwrap()
        );
        assert_eq!(again.status().unwrap().created_at_unix, s.created_at_unix);
    }

    #[test]
    fn init_refuses_to_overwrite() {
        let d = tempfile::tempdir().unwrap();
        App::init(cfg(&d)).unwrap();
        assert!(matches!(App::init(cfg(&d)), Err(Error::AlreadyInitialized)));
    }

    #[test]
    fn direct_mode_needs_opt_in_and_failure_changes_nothing() {
        let d = tempfile::tempdir().unwrap();
        let mut app = App::init(cfg(&d)).unwrap();
        assert!(app.set_network_mode(NetworkMode::DirectP2p, false).is_err());
        assert_eq!(app.config().network_mode, NetworkMode::MaximumPrivacy);
        app.set_network_mode(NetworkMode::DirectP2p, true).unwrap();
        let reloaded = Config::load(d.path().join("data")).unwrap();
        assert_eq!(reloaded.network_mode, NetworkMode::DirectP2p);
        assert!(reloaded.direct_p2p_opt_in);
        app.set_network_mode(NetworkMode::TorOnly, true).unwrap();
        assert!(!app.config().direct_p2p_opt_in);
    }

    #[test]
    fn mode_change_emits_event() {
        let d = tempfile::tempdir().unwrap();
        let mut app = App::init(cfg(&d)).unwrap();
        let mut rx = app.events().subscribe();
        app.set_network_mode(NetworkMode::I2pOnly, false).unwrap();
        assert_eq!(
            rx.try_recv().ok(),
            Some(Event::NetworkModeChanged {
                mode: NetworkMode::I2pOnly
            })
        );
    }

    #[test]
    fn diagnostics_report_no_encryption_and_no_network() {
        let d = tempfile::tempdir().unwrap();
        let diag = App::init(cfg(&d)).unwrap().diagnostics().unwrap();
        assert!(!diag.database_encrypted_at_rest);
        assert!(!diag.network_components_active);
        assert!(diag.identity_present);
    }

    #[test]
    fn invitation_contact_and_message_flow() {
        let alice_dir = tempfile::tempdir().unwrap();
        let bob_dir = tempfile::tempdir().unwrap();
        let alice = App::init(cfg(&alice_dir)).unwrap();
        let bob = App::init(cfg(&bob_dir)).unwrap();

        let invitation = alice.create_invitation(Some("Alice".into())).unwrap();
        let contact = bob.add_contact(&invitation, None, None, None).unwrap();
        assert_eq!(contact.fingerprint, alice.fingerprint_hex().unwrap());
        assert_eq!(contact.display_name, "Alice");
        assert_eq!(contact.status, ContactStatus::Pending);

        // Pending contacts cannot receive messages.
        assert!(matches!(
            bob.enqueue_message(&contact.fingerprint, "too early"),
            Err(Error::ContactNotAccepted(_))
        ));
        bob.accept_contact(&contact.fingerprint).unwrap();
        let message = bob.enqueue_message(&contact.fingerprint, "hello").unwrap();
        assert_eq!(message.state, DeliveryState::Queued);
        assert_eq!(message.attempts, 0);

        let messages = bob.list_messages(&contact.fingerprint).unwrap();
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].body, "hello");
        let conversations = bob.list_conversations().unwrap();
        assert_eq!(conversations.len(), 1);
        assert_eq!(conversations[0].conversation, contact.fingerprint);
        assert_eq!(bob.pending_outbox().unwrap().len(), 1);

        // A contact cannot be its own peer.
        assert!(matches!(
            alice.add_contact(&alice.create_invitation(None).unwrap(), None, None, None),
            Err(Error::SelfContact)
        ));
    }

    #[test]
    fn duplicate_contact_and_invalid_inputs_are_rejected() {
        let d = tempfile::tempdir().unwrap();
        let app = App::init(cfg(&d)).unwrap();
        let other = Identity::generate().public();
        let invite = Invitation::new(other, Some("x".into()))
            .unwrap()
            .encode()
            .unwrap();
        app.add_contact(&invite, None, None, None).unwrap();
        assert!(matches!(
            app.add_contact(&invite, None, None, None),
            Err(Error::Storage(StorageError::ContactExists))
        ));
        assert!(app.add_contact("garbage", None, None, None).is_err());
        assert!(matches!(
            app.add_contact(&invite, Some("   ".into()), None, None),
            Err(Error::InvalidContactName)
        ));
        assert!(app
            .add_contact(&invite, None, Some("not-a-peer".to_owned()), None)
            .is_err());
        assert!(app
            .add_contact(&invite, None, None, Some("not-an-addr".to_owned()))
            .is_err());
    }

    #[test]
    fn outbox_is_recovered_on_open() {
        let d = tempfile::tempdir().unwrap();
        let fingerprint;
        let id;
        {
            let app = App::init(cfg(&d)).unwrap();
            let other = Identity::generate().public();
            let invite = Invitation::new(other, None).unwrap().encode().unwrap();
            let contact = app.add_contact(&invite, None, None, None).unwrap();
            app.accept_contact(&contact.fingerprint).unwrap();
            fingerprint = contact.fingerprint;
            let message = app.enqueue_message(&fingerprint, "pending").unwrap();
            id = message.id;
            let storage = app.storage().unwrap();
            delivery::begin_attempt(&storage, &id, 123).unwrap();
            assert_eq!(
                storage.get_message(&id).unwrap().unwrap().state,
                DeliveryState::Sent
            );
        }
        let reopened = App::open(Config::load(d.path().join("data")).unwrap()).unwrap();
        let message = reopened
            .list_messages(&fingerprint)
            .unwrap()
            .into_iter()
            .find(|m| m.id == id)
            .unwrap();
        assert_eq!(message.state, DeliveryState::Queued);
        assert_eq!(message.attempts, 1);
    }

    #[tokio::test]
    async fn starting_network_without_a_transport_fails_honestly() {
        let d = tempfile::tempdir().unwrap();
        let mut app = App::init(cfg(&d)).unwrap();
        // Default mode is maximum-privacy: no Tor/I2P adapter, no direct fallback.
        let error = app.start_network(None).await.unwrap_err();
        assert!(matches!(error, Error::Network(NetworkError::Transport(_))));
        assert!(app.network_info().is_none());
        assert!(!app.status().unwrap().network_active);
    }

    #[tokio::test]
    async fn send_without_running_node_is_an_error() {
        let d = tempfile::tempdir().unwrap();
        let app = App::init(cfg(&d)).unwrap();
        let other = Identity::generate().public();
        let invite = Invitation::new(other, None).unwrap().encode().unwrap();
        let contact = app.add_contact(&invite, None, None, None).unwrap();
        app.accept_contact(&contact.fingerprint).unwrap();
        assert!(matches!(
            app.send_message(&contact.fingerprint, None, None, "hi")
                .await,
            Err(Error::NetworkNotStarted)
        ));
    }

    #[test]
    fn safety_number_is_identical_on_both_sides_and_verifies_contacts() {
        let alice_dir = tempfile::tempdir().unwrap();
        let bob_dir = tempfile::tempdir().unwrap();
        let alice = App::init(cfg(&alice_dir)).unwrap();
        let bob = App::init(cfg(&bob_dir)).unwrap();

        let alice_invite = alice.create_invitation(Some("Alice".into())).unwrap();
        let bob_invite = bob.create_invitation(Some("Bob".into())).unwrap();
        let bob_contact = bob.add_contact(&alice_invite, None, None, None).unwrap();
        let alice_contact = alice.add_contact(&bob_invite, None, None, None).unwrap();

        // Both sides compute exactly the same safety number.
        let on_bob = bob.safety_number(&bob_contact.fingerprint).unwrap();
        let on_alice = alice.safety_number(&alice_contact.fingerprint).unwrap();
        assert_eq!(on_bob, on_alice);
        assert!(!bob_contact.verified);
        assert_eq!(bob_contact.verified_at, None);

        // A wrong code is rejected and does not mark the contact verified.
        assert!(matches!(
            bob.verify_contact(&bob_contact.fingerprint, "00000 00000"),
            Err(Error::SafetyNumberMismatch)
        ));
        assert!(!bob.get_contact(&bob_contact.fingerprint).unwrap().verified);

        // The code may be pasted with or without spaces.
        let compact: String = on_bob.chars().filter(|c| *c != ' ').collect();
        let mut rx = bob.events().subscribe();
        bob.verify_contact(&bob_contact.fingerprint, &compact)
            .unwrap();
        let verified = bob.get_contact(&bob_contact.fingerprint).unwrap();
        assert!(verified.verified);
        assert!(verified.verified_at.is_some());
        assert_eq!(
            rx.try_recv().ok(),
            Some(Event::ContactVerified {
                fingerprint: bob_contact.fingerprint.clone()
            })
        );

        // A changed invitation still resolves to the same existing contact.
        let again = alice.create_invitation(Some("Alice".into())).unwrap();
        assert_eq!(
            bob.contact_for_invitation(&again)
                .unwrap()
                .map(|c| c.fingerprint),
            Some(bob_contact.fingerprint.clone())
        );
        assert_eq!(
            bob.invitation_label(&alice_invite).unwrap().as_deref(),
            Some("Alice")
        );
    }

    #[test]
    fn forget_contact_removes_messages_and_emits_event() {
        let d = tempfile::tempdir().unwrap();
        let app = App::init(cfg(&d)).unwrap();
        let other = Identity::generate().public();
        let invite = Invitation::new(other, None).unwrap().encode().unwrap();
        let contact = app.add_contact(&invite, None, None, None).unwrap();
        app.accept_contact(&contact.fingerprint).unwrap();
        app.enqueue_message(&contact.fingerprint, "hello").unwrap();
        assert_eq!(app.list_messages(&contact.fingerprint).unwrap().len(), 1);

        let mut rx = app.events().subscribe();
        let removed = app.forget_contact(&contact.fingerprint).unwrap();
        assert_eq!(removed, 1);
        assert!(app.list_contacts().unwrap().is_empty());
        assert!(app.list_messages(&contact.fingerprint).unwrap().is_empty());
        assert!(matches!(
            app.forget_contact(&contact.fingerprint),
            Err(Error::ContactNotFound(_))
        ));
        assert_eq!(
            rx.try_recv().ok(),
            Some(Event::ContactRemoved {
                fingerprint: contact.fingerprint
            })
        );
    }

    #[test]
    fn lock_encrypts_at_rest_and_requires_the_passphrase_to_reopen() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("data");
        let fingerprint;
        let peer_fingerprint;
        let message_id;
        {
            let mut app = App::init(cfg(&d)).unwrap();
            fingerprint = app.fingerprint_hex().unwrap();
            let other = Identity::generate().public();
            let invite = Invitation::new(other, None).unwrap().encode().unwrap();
            let contact = app.add_contact(&invite, None, None, None).unwrap();
            peer_fingerprint = contact.fingerprint.clone();
            app.accept_contact(&contact.fingerprint).unwrap();
            message_id = app
                .enqueue_message(&contact.fingerprint, "secret")
                .unwrap()
                .id;
            assert!(!app.lock_enabled().unwrap());

            let mut rx = app.events().subscribe();
            app.enable_lock("hunter2 correct horse").unwrap();
            assert_eq!(
                rx.try_recv().ok(),
                Some(Event::LockChanged { enabled: true })
            );
            assert!(app.lock_enabled().unwrap());
            assert!(app.status().unwrap().database_encrypted_at_rest);
            assert!(app.diagnostics().unwrap().database_encrypted_at_rest);
            // While unlocked, the same process still reads its data.
            assert_eq!(
                app.list_messages(&contact.fingerprint).unwrap()[0].body,
                "secret"
            );
        }

        let config = Config::load(path.clone()).unwrap();
        assert!(App::database_encrypted(&config).unwrap());
        assert!(matches!(
            App::open(config.clone()),
            Err(Error::Storage(StorageError::Locked))
        ));
        assert!(matches!(
            App::open_with_passphrase(config.clone(), Some("wrong")),
            Err(Error::Storage(StorageError::WrongPassphrase))
        ));

        let mut reopened =
            App::open_with_passphrase(config.clone(), Some("hunter2 correct horse")).unwrap();
        assert_eq!(reopened.fingerprint_hex().unwrap(), fingerprint);
        let messages = reopened.list_messages(&peer_fingerprint).unwrap();
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].id, message_id);
        assert_eq!(messages[0].body, "secret");

        reopened.disable_lock().unwrap();
        assert!(!reopened.lock_enabled().unwrap());
        drop(reopened);

        // Encryption is gone: a plain open works again.
        let plain = App::open(config).unwrap();
        assert_eq!(plain.fingerprint_hex().unwrap(), fingerprint);
        assert!(!App::database_encrypted(plain.config()).unwrap());
    }
}
