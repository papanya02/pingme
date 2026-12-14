//! Local-first SQLite storage with versioned migrations.
//!
//! Schema history (append-only [`MIGRATIONS`]):
//! * v1 — `settings` key/value table.
//! * v2 — `identity` (single row: Ed25519 public key + secret seed), `contacts`
//!   (pending / accepted / rejected), `messages` (incoming history and the persistent
//!   outgoing outbox with explicit delivery states, attempt counters and deduplication
//!   by primary-key message ID).
//! * v3 — contact verification state (`verified`, `verified_at`) for safety numbers.
//! * v4 — `identity.seed` accepts a sealed (encrypted) value; at-rest encryption of the
//!   identity seed and message bodies becomes available via [`Storage::enable_encryption`].
//!
//! # Encryption at rest
//!
//! By default the database is **not** encrypted at rest. `pingme lock on` derives an
//! Argon2id key from the user's passphrase and seals the identity seed and message bodies
//! with XChaCha20-Poly1305. Metadata (contact names, timestamps, delivery states) stays
//! visible; see `docs/SECURITY.md` for the exact scope.

mod crypto;

use std::path::Path;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use rusqlite::{params, Connection, OptionalExtension};

use crypto::{random_salt, EncryptionKey, NONCE_LEN, SALT_LEN, SEED_MAGIC, TEXT_PREFIX};

/// Append-only. Each entry runs in its own transaction and bumps `user_version`.
const MIGRATIONS: &[&str] = &[
    "CREATE TABLE settings (key TEXT PRIMARY KEY NOT NULL, value TEXT NOT NULL) STRICT;",
    r#"
CREATE TABLE identity (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    public_key BLOB NOT NULL CHECK (length(public_key) = 32),
    seed BLOB NOT NULL CHECK (length(seed) = 32),
    created_at INTEGER NOT NULL
) STRICT;

CREATE TABLE contacts (
    fingerprint TEXT PRIMARY KEY NOT NULL,
    public_key BLOB NOT NULL UNIQUE CHECK (length(public_key) = 32),
    display_name TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending', 'accepted', 'rejected')),
    invitation TEXT,
    peer_id TEXT,
    peer_addr TEXT,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
) STRICT;

CREATE TABLE messages (
    id TEXT PRIMARY KEY NOT NULL,
    conversation TEXT NOT NULL,
    direction TEXT NOT NULL CHECK (direction IN ('outgoing', 'incoming')),
    body TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('queued', 'sent', 'delivered', 'failed', 'received')),
    attempts INTEGER NOT NULL DEFAULT 0,
    last_attempt_at INTEGER,
    delivered_at INTEGER
) STRICT;

CREATE INDEX messages_by_conversation ON messages (conversation, created_at, id);
CREATE INDEX messages_outbox ON messages (direction, state, created_at);
"#,
    r#"
ALTER TABLE contacts ADD COLUMN verified INTEGER NOT NULL DEFAULT 0;
ALTER TABLE contacts ADD COLUMN verified_at INTEGER;
"#,
    r#"
CREATE TABLE identity_v4 (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    public_key BLOB NOT NULL CHECK (length(public_key) = 32),
    seed BLOB NOT NULL,
    created_at INTEGER NOT NULL
) STRICT;
INSERT INTO identity_v4 (id, public_key, seed, created_at)
    SELECT id, public_key, seed, created_at FROM identity;
DROP TABLE identity;
ALTER TABLE identity_v4 RENAME TO identity;
"#,
];

pub const SCHEMA_VERSION: u32 = MIGRATIONS.len() as u32;

#[derive(Debug, thiserror::Error)]
pub enum StorageError {
    #[error("database error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("database schema version {found} is newer than this build supports ({supported}); refusing to open it")]
    SchemaTooNew { found: u32, supported: u32 },
    #[error("corrupt stored value: {0}")]
    Corrupt(String),
    #[error("a contact with this fingerprint already exists")]
    ContactExists,
    #[error("message id '{0}' already exists")]
    MessageIdExists(String),
    #[error("message '{0}' was not found or is not in a deliverable state")]
    MessageNotFound(String),
    #[error("the database is encrypted; a passphrase is required")]
    Locked,
    #[error("the passphrase is wrong or the encrypted data was tampered with")]
    WrongPassphrase,
    #[error("the database is already encrypted")]
    AlreadyEncrypted,
    #[error("the database is not encrypted")]
    NotEncrypted,
    #[error("at-rest encryption error: {0}")]
    Crypto(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContactStatus {
    Pending,
    Accepted,
    Rejected,
}

impl ContactStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            ContactStatus::Pending => "pending",
            ContactStatus::Accepted => "accepted",
            ContactStatus::Rejected => "rejected",
        }
    }

    pub fn parse(value: &str) -> Result<Self, StorageError> {
        match value {
            "pending" => Ok(ContactStatus::Pending),
            "accepted" => Ok(ContactStatus::Accepted),
            "rejected" => Ok(ContactStatus::Rejected),
            other => Err(StorageError::Corrupt(format!(
                "unknown contact status '{other}'"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Outgoing,
    Incoming,
}

impl Direction {
    pub fn as_str(self) -> &'static str {
        match self {
            Direction::Outgoing => "outgoing",
            Direction::Incoming => "incoming",
        }
    }

    pub fn parse(value: &str) -> Result<Self, StorageError> {
        match value {
            "outgoing" => Ok(Direction::Outgoing),
            "incoming" => Ok(Direction::Incoming),
            other => Err(StorageError::Corrupt(format!(
                "unknown message direction '{other}'"
            ))),
        }
    }
}

/// Explicit delivery states. `Delivered` is set only after a peer acknowledgement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryState {
    /// Outgoing, not yet acknowledged; ready for the next attempt.
    Queued,
    /// Outgoing, transmitted in the current attempt, awaiting acknowledgement.
    Sent,
    /// Outgoing, acknowledged by the recipient (persisted there before the ack).
    Delivered,
    /// Outgoing, retries exhausted (or rejected by the peer).
    Failed,
    /// Incoming message stored locally.
    Received,
}

impl DeliveryState {
    pub fn as_str(self) -> &'static str {
        match self {
            DeliveryState::Queued => "queued",
            DeliveryState::Sent => "sent",
            DeliveryState::Delivered => "delivered",
            DeliveryState::Failed => "failed",
            DeliveryState::Received => "received",
        }
    }

    pub fn parse(value: &str) -> Result<Self, StorageError> {
        match value {
            "queued" => Ok(DeliveryState::Queued),
            "sent" => Ok(DeliveryState::Sent),
            "delivered" => Ok(DeliveryState::Delivered),
            "failed" => Ok(DeliveryState::Failed),
            "received" => Ok(DeliveryState::Received),
            other => Err(StorageError::Corrupt(format!(
                "unknown delivery state '{other}'"
            ))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredIdentity {
    pub public_key: Vec<u8>,
    pub seed: Vec<u8>,
    pub created_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContactRecord {
    pub fingerprint: String,
    pub public_key: Vec<u8>,
    pub display_name: String,
    pub status: ContactStatus,
    pub invitation: Option<String>,
    /// libp2p `PeerId` of the contact, if the user supplied one. This is transport
    /// metadata only and is **not** the PINGME identity.
    pub peer_id: Option<String>,
    /// Last known dialable multiaddress of the contact, if supplied by the user.
    pub peer_addr: Option<String>,
    /// True after the user compared the safety number over a separate channel.
    pub verified: bool,
    /// Unix time of the last successful safety-number verification.
    pub verified_at: Option<u64>,
    pub created_at: u64,
    pub updated_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageRecord {
    pub id: String,
    pub conversation: String,
    pub direction: Direction,
    pub body: String,
    pub created_at: u64,
    pub state: DeliveryState,
    pub attempts: u32,
    pub last_attempt_at: Option<u64>,
    pub delivered_at: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConversationSummary {
    pub conversation: String,
    pub message_count: u64,
    pub last_created_at: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IncomingInsert {
    Inserted,
    Duplicate,
}

fn to_i64(value: u64) -> Result<i64, StorageError> {
    i64::try_from(value).map_err(|_| StorageError::Corrupt(format!("value {value} overflows i64")))
}

fn sql_corrupt(index: usize, error: StorageError) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(index, rusqlite::types::Type::Text, Box::new(error))
}

fn from_i64(index: usize, value: i64) -> rusqlite::Result<u64> {
    u64::try_from(value).map_err(|_| {
        rusqlite::Error::FromSqlConversionFailure(
            index,
            rusqlite::types::Type::Integer,
            Box::new(StorageError::Corrupt(format!(
                "negative timestamp or counter {value}"
            ))),
        )
    })
}

pub struct Storage {
    conn: Connection,
    key: Option<EncryptionKey>,
}

/// Settings keys for at-rest encryption metadata.
const SALT_KEY: &str = "encryption.salt";
const CHECK_KEY: &str = "encryption.check";
const CHECK_PLAINTEXT: &[u8] = b"pingme-db-check-v1";
const CHECK_CONTEXT: &str = "check";
const SEED_CONTEXT: &str = "identity-seed";
const BODY_CONTEXT: &str = "message-body";

impl Storage {
    pub fn open(path: &Path) -> Result<Self, StorageError> {
        let mut storage = Self::open_connection(path)?;
        if storage.is_encrypted()? {
            return Err(StorageError::Locked);
        }
        storage.key = None;
        Ok(storage)
    }

    /// Open a database, unlocking it with a passphrase when at-rest encryption is enabled.
    pub fn open_with_passphrase(path: &Path, passphrase: &str) -> Result<Self, StorageError> {
        let mut storage = Self::open_connection(path)?;
        if storage.is_encrypted()? {
            let salt = storage.load_salt()?;
            let key = EncryptionKey::derive(passphrase, &salt)?;
            storage.verify_key(&key)?;
            storage.key = Some(key);
        }
        Ok(storage)
    }

    pub fn open_in_memory() -> Result<Self, StorageError> {
        Ok(Self {
            conn: Self::init(Connection::open_in_memory()?)?,
            key: None,
        })
    }

    fn open_connection(path: &Path) -> Result<Self, StorageError> {
        let conn = Connection::open(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        }
        Ok(Self {
            conn: Self::init(conn)?,
            key: None,
        })
    }

    fn init(mut conn: Connection) -> Result<Connection, StorageError> {
        conn.pragma_update(None, "foreign_keys", true)?;
        conn.pragma_update(None, "synchronous", "FULL")?;
        // Returns the resulting mode ("wal", or "memory" for in-memory DBs).
        conn.pragma_update_and_check(None, "journal_mode", "WAL", |r| r.get::<_, String>(0))?;
        let found: u32 = conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
        if found > SCHEMA_VERSION {
            return Err(StorageError::SchemaTooNew {
                found,
                supported: SCHEMA_VERSION,
            });
        }
        for (i, sql) in MIGRATIONS.iter().enumerate().skip(found as usize) {
            let tx = conn.transaction()?;
            tx.execute_batch(sql)?;
            tx.pragma_update(None, "user_version", i as u32 + 1)?;
            tx.commit()?;
        }
        Ok(conn)
    }

    pub fn schema_version(&self) -> Result<u32, StorageError> {
        Ok(self
            .conn
            .pragma_query_value(None, "user_version", |r| r.get(0))?)
    }

    // ---------------------------------------------------------------- encryption

    /// Whether the identity seed and message bodies are sealed with a passphrase.
    pub fn is_encrypted(&self) -> Result<bool, StorageError> {
        Ok(self.get_setting(CHECK_KEY)?.is_some())
    }

    /// Read the encryption flag without opening the database for normal use. This does
    /// not run migrations and never needs a passphrase.
    pub fn encryption_status(path: &Path) -> Result<bool, StorageError> {
        let conn = Connection::open(path)?;
        let version: u32 = conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
        if version == 0 {
            return Ok(false);
        }
        Ok(conn
            .query_row(
                "SELECT value FROM settings WHERE key = ?1",
                [CHECK_KEY],
                |r| r.get::<_, String>(0),
            )
            .optional()?
            .is_some())
    }

    fn load_salt(&self) -> Result<[u8; SALT_LEN], StorageError> {
        let encoded = self
            .get_setting(SALT_KEY)?
            .ok_or_else(|| StorageError::Corrupt("missing encryption salt".to_owned()))?;
        let bytes = URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|e| StorageError::Corrupt(format!("invalid encryption salt: {e}")))?;
        bytes
            .as_slice()
            .try_into()
            .map_err(|_| StorageError::Corrupt("encryption salt has the wrong length".to_owned()))
    }

    fn verify_key(&self, key: &EncryptionKey) -> Result<(), StorageError> {
        let encoded = self
            .get_setting(CHECK_KEY)?
            .ok_or_else(|| StorageError::Corrupt("missing encryption check value".to_owned()))?;
        let blob = URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|e| StorageError::Corrupt(format!("invalid encryption check value: {e}")))?;
        if key.open(CHECK_CONTEXT, &blob)? != CHECK_PLAINTEXT {
            return Err(StorageError::WrongPassphrase);
        }
        Ok(())
    }

    /// Seal the identity seed and every message body with a key derived from
    /// `passphrase`, then record the salt and a verifier in `settings`.
    pub fn enable_encryption(&mut self, passphrase: &str) -> Result<(), StorageError> {
        if self.is_encrypted()? {
            return Err(StorageError::AlreadyEncrypted);
        }
        if passphrase.is_empty() {
            return Err(StorageError::Crypto(
                "passphrase must not be empty".to_owned(),
            ));
        }
        let salt = random_salt()?;
        let key = EncryptionKey::derive(passphrase, &salt)?;
        let check = key.seal(CHECK_CONTEXT, CHECK_PLAINTEXT)?;
        let tx = self.conn.transaction()?;

        let seed: Option<Vec<u8>> = tx
            .query_row("SELECT seed FROM identity WHERE id = 1", [], |r| r.get(0))
            .optional()?;
        if let Some(seed) = seed {
            if seed.starts_with(SEED_MAGIC) {
                return Err(StorageError::AlreadyEncrypted);
            }
            let mut sealed = Vec::with_capacity(SEED_MAGIC.len() + NONCE_LEN + seed.len() + 16);
            sealed.extend_from_slice(SEED_MAGIC);
            sealed.extend_from_slice(&key.seal(SEED_CONTEXT, &seed)?);
            tx.execute(
                "UPDATE identity SET seed = ?1 WHERE id = 1",
                [sealed.as_slice()],
            )?;
        }

        for (id, body) in read_message_bodies(&tx)? {
            if body.starts_with(TEXT_PREFIX) {
                return Err(StorageError::AlreadyEncrypted);
            }
            let sealed = format!(
                "{TEXT_PREFIX}{}",
                URL_SAFE_NO_PAD.encode(key.seal(BODY_CONTEXT, body.as_bytes())?)
            );
            tx.execute(
                "UPDATE messages SET body = ?2 WHERE id = ?1",
                params![id, sealed],
            )?;
        }

        set_setting_tx(&tx, SALT_KEY, &URL_SAFE_NO_PAD.encode(salt))?;
        set_setting_tx(&tx, CHECK_KEY, &URL_SAFE_NO_PAD.encode(check))?;
        tx.commit()?;
        self.key = Some(key);
        Ok(())
    }

    /// Remove at-rest encryption. The database must already be unlocked.
    pub fn disable_encryption(&mut self) -> Result<(), StorageError> {
        if !self.is_encrypted()? {
            return Err(StorageError::NotEncrypted);
        }
        let key = self.key.as_ref().ok_or(StorageError::Locked)?;
        let tx = self.conn.transaction()?;

        let seed: Option<Vec<u8>> = tx
            .query_row("SELECT seed FROM identity WHERE id = 1", [], |r| r.get(0))
            .optional()?;
        if let Some(seed) = seed {
            let sealed = seed
                .strip_prefix(SEED_MAGIC.as_slice())
                .ok_or_else(|| StorageError::Corrupt("identity seed is not sealed".to_owned()))?;
            let plain = key.open(SEED_CONTEXT, sealed)?;
            tx.execute("UPDATE identity SET seed = ?1 WHERE id = 1", [plain])?;
        }

        for (id, body) in read_message_bodies(&tx)? {
            let encoded = body.strip_prefix(TEXT_PREFIX).ok_or_else(|| {
                StorageError::Corrupt("unsealed message body in an encrypted database".to_owned())
            })?;
            let blob = URL_SAFE_NO_PAD
                .decode(encoded)
                .map_err(|e| StorageError::Corrupt(format!("invalid encrypted body: {e}")))?;
            let plain = key.open(BODY_CONTEXT, &blob)?;
            let text = String::from_utf8(plain)
                .map_err(|_| StorageError::Corrupt("decrypted body is not UTF-8".to_owned()))?;
            tx.execute(
                "UPDATE messages SET body = ?2 WHERE id = ?1",
                params![id, text],
            )?;
        }

        tx.execute(
            "DELETE FROM settings WHERE key IN (?1, ?2)",
            params![SALT_KEY, CHECK_KEY],
        )?;
        tx.commit()?;
        self.key = None;
        Ok(())
    }

    fn seal_seed(&self, seed: &[u8]) -> Result<Vec<u8>, StorageError> {
        match &self.key {
            Some(key) => {
                let mut out = Vec::with_capacity(SEED_MAGIC.len() + NONCE_LEN + seed.len() + 16);
                out.extend_from_slice(SEED_MAGIC);
                out.extend_from_slice(&key.seal(SEED_CONTEXT, seed)?);
                Ok(out)
            }
            None => Ok(seed.to_vec()),
        }
    }

    fn open_seed(&self, blob: &[u8]) -> Result<Vec<u8>, StorageError> {
        match blob.strip_prefix(SEED_MAGIC.as_slice()) {
            Some(sealed) => {
                let key = self.key.as_ref().ok_or(StorageError::Locked)?;
                key.open(SEED_CONTEXT, sealed)
            }
            None => Ok(blob.to_vec()),
        }
    }

    fn seal_body(&self, body: &str) -> Result<String, StorageError> {
        match &self.key {
            Some(key) => Ok(format!(
                "{TEXT_PREFIX}{}",
                URL_SAFE_NO_PAD.encode(key.seal(BODY_CONTEXT, body.as_bytes())?)
            )),
            None => Ok(body.to_owned()),
        }
    }

    fn open_body(&self, text: &str) -> Result<String, StorageError> {
        match text.strip_prefix(TEXT_PREFIX) {
            Some(encoded) => {
                let key = self.key.as_ref().ok_or(StorageError::Locked)?;
                let blob = URL_SAFE_NO_PAD
                    .decode(encoded)
                    .map_err(|e| StorageError::Corrupt(format!("invalid encrypted body: {e}")))?;
                let plain = key.open(BODY_CONTEXT, &blob)?;
                String::from_utf8(plain)
                    .map_err(|_| StorageError::Corrupt("decrypted body is not UTF-8".to_owned()))
            }
            None => Ok(text.to_owned()),
        }
    }

    // ------------------------------------------------------------------ settings

    pub fn set_setting(&self, key: &str, value: &str) -> Result<(), StorageError> {
        self.conn.execute(
            "INSERT INTO settings (key, value) VALUES (?1, ?2) \
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, value),
        )?;
        Ok(())
    }

    pub fn get_setting(&self, key: &str) -> Result<Option<String>, StorageError> {
        Ok(self
            .conn
            .query_row("SELECT value FROM settings WHERE key = ?1", [key], |r| {
                r.get(0)
            })
            .optional()?)
    }

    // ------------------------------------------------------------------ identity

    /// Store the single local identity. Fails if an identity already exists.
    pub fn save_identity(&self, identity: &StoredIdentity) -> Result<(), StorageError> {
        let seed = self.seal_seed(&identity.seed)?;
        self.conn.execute(
            "INSERT INTO identity (id, public_key, seed, created_at) VALUES (1, ?1, ?2, ?3)",
            params![
                identity.public_key.as_slice(),
                seed,
                to_i64(identity.created_at)?
            ],
        )?;
        Ok(())
    }

    pub fn load_identity(&self) -> Result<Option<StoredIdentity>, StorageError> {
        Ok(self
            .conn
            .query_row(
                "SELECT public_key, seed, created_at FROM identity WHERE id = 1",
                [],
                |row| {
                    let created_at: i64 = row.get(2)?;
                    let seed: Vec<u8> = row.get(1)?;
                    let seed = self.open_seed(&seed).map_err(|e| sql_corrupt(1, e))?;
                    Ok(StoredIdentity {
                        public_key: row.get(0)?,
                        seed,
                        created_at: from_i64(2, created_at)?,
                    })
                },
            )
            .optional()?)
    }

    // ------------------------------------------------------------------ contacts

    /// Insert a contact in the `pending` state. Duplicate fingerprints or public keys
    /// return [`StorageError::ContactExists`].
    #[allow(clippy::too_many_arguments)]
    pub fn insert_contact(
        &self,
        fingerprint: &str,
        public_key: &[u8; 32],
        display_name: &str,
        invitation: Option<&str>,
        peer_id: Option<&str>,
        peer_addr: Option<&str>,
        now: u64,
    ) -> Result<(), StorageError> {
        let now = to_i64(now)?;
        let result = self.conn.execute(
            "INSERT INTO contacts (fingerprint, public_key, display_name, status, invitation, peer_id, peer_addr, created_at, updated_at) \
             VALUES (?1, ?2, ?3, 'pending', ?4, ?5, ?6, ?7, ?7)",
            params![
                fingerprint,
                public_key.as_slice(),
                display_name,
                invitation,
                peer_id,
                peer_addr,
                now
            ],
        );
        match result {
            Ok(_) => Ok(()),
            Err(rusqlite::Error::SqliteFailure(e, _))
                if e.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                Err(StorageError::ContactExists)
            }
            Err(e) => Err(StorageError::Sqlite(e)),
        }
    }

    pub fn get_contact(&self, fingerprint: &str) -> Result<Option<ContactRecord>, StorageError> {
        Ok(self
            .conn
            .query_row(
                "SELECT fingerprint, public_key, display_name, status, invitation, peer_id, peer_addr, verified, verified_at, created_at, updated_at \
                 FROM contacts WHERE fingerprint = ?1",
                [fingerprint],
                contact_from_row,
            )
            .optional()?)
    }

    /// All contacts ordered by display name (case-insensitive), then fingerprint.
    pub fn list_contacts(&self) -> Result<Vec<ContactRecord>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT fingerprint, public_key, display_name, status, invitation, peer_id, peer_addr, verified, verified_at, created_at, updated_at \
             FROM contacts ORDER BY display_name COLLATE NOCASE, fingerprint",
        )?;
        let rows = stmt.query_map([], contact_from_row)?;
        let mut contacts = Vec::new();
        for row in rows {
            contacts.push(row?);
        }
        Ok(contacts)
    }

    /// Update a contact's status. Returns `false` if the fingerprint is unknown.
    pub fn set_contact_status(
        &self,
        fingerprint: &str,
        status: ContactStatus,
        now: u64,
    ) -> Result<bool, StorageError> {
        let changed = self.conn.execute(
            "UPDATE contacts SET status = ?2, updated_at = ?3 WHERE fingerprint = ?1",
            params![fingerprint, status.as_str(), to_i64(now)?],
        )?;
        Ok(changed > 0)
    }

    /// Record (or clear) a successful out-of-band safety-number comparison.
    pub fn set_contact_verified(
        &self,
        fingerprint: &str,
        verified: bool,
        now: u64,
    ) -> Result<bool, StorageError> {
        let now = to_i64(now)?;
        let changed = self.conn.execute(
            "UPDATE contacts SET verified = ?2, \
             verified_at = CASE WHEN ?2 = 1 THEN ?3 ELSE NULL END, updated_at = ?3 \
             WHERE fingerprint = ?1",
            params![fingerprint, verified as i64, now],
        )?;
        Ok(changed > 0)
    }

    /// Delete a contact and every message in its conversation. Returns the number of
    /// removed messages, or `None` if the contact did not exist.
    pub fn delete_contact(&self, fingerprint: &str) -> Result<Option<usize>, StorageError> {
        let tx = self.conn.unchecked_transaction()?;
        let messages = tx.execute(
            "DELETE FROM messages WHERE conversation = ?1",
            [fingerprint],
        )?;
        let contacts = tx.execute("DELETE FROM contacts WHERE fingerprint = ?1", [fingerprint])?;
        tx.commit()?;
        Ok((contacts > 0).then_some(messages))
    }

    // ------------------------------------------------------------------ messages / outbox

    /// Insert a new outgoing message in the `queued` state.
    pub fn insert_outgoing_message(
        &self,
        id: &str,
        conversation: &str,
        body: &str,
        created_at: u64,
    ) -> Result<(), StorageError> {
        let created_at = to_i64(created_at)?;
        let body = self.seal_body(body)?;
        let result = self.conn.execute(
            "INSERT INTO messages (id, conversation, direction, body, created_at, state, attempts) \
             VALUES (?1, ?2, 'outgoing', ?3, ?4, 'queued', 0)",
            params![id, conversation, body, created_at],
        );
        match result {
            Ok(_) => Ok(()),
            Err(rusqlite::Error::SqliteFailure(e, _))
                if e.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                Err(StorageError::MessageIdExists(id.to_owned()))
            }
            Err(e) => Err(StorageError::Sqlite(e)),
        }
    }

    /// Insert an incoming message. Deduplicates by message ID: a second insert with the
    /// same ID changes nothing and returns [`IncomingInsert::Duplicate`].
    pub fn insert_incoming_message(
        &self,
        id: &str,
        conversation: &str,
        body: &str,
        created_at: u64,
    ) -> Result<IncomingInsert, StorageError> {
        let created_at = to_i64(created_at)?;
        let body = self.seal_body(body)?;
        let changed = self.conn.execute(
            "INSERT INTO messages (id, conversation, direction, body, created_at, state, attempts) \
             VALUES (?1, ?2, 'incoming', ?3, ?4, 'received', 0) \
             ON CONFLICT(id) DO NOTHING",
            params![id, conversation, body, created_at],
        )?;
        Ok(if changed == 0 {
            IncomingInsert::Duplicate
        } else {
            IncomingInsert::Inserted
        })
    }

    pub fn get_message(&self, id: &str) -> Result<Option<MessageRecord>, StorageError> {
        Ok(self
            .conn
            .query_row(
                "SELECT id, conversation, direction, body, created_at, state, attempts, last_attempt_at, delivered_at \
                 FROM messages WHERE id = ?1",
                [id],
                |row| self.message_from_row(row),
            )
            .optional()?)
    }

    /// All messages of one conversation (contact fingerprint), oldest first.
    pub fn list_messages(&self, conversation: &str) -> Result<Vec<MessageRecord>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, conversation, direction, body, created_at, state, attempts, last_attempt_at, delivered_at \
             FROM messages WHERE conversation = ?1 ORDER BY created_at, id",
        )?;
        let rows = stmt.query_map([conversation], |row| self.message_from_row(row))?;
        let mut messages = Vec::new();
        for row in rows {
            messages.push(row?);
        }
        Ok(messages)
    }

    /// Conversations ordered by most recent message first.
    pub fn list_conversations(&self) -> Result<Vec<ConversationSummary>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT conversation, COUNT(*), MAX(created_at) FROM messages \
             GROUP BY conversation ORDER BY MAX(created_at) DESC, conversation",
        )?;
        let rows = stmt.query_map([], |row| {
            let count: i64 = row.get(1)?;
            let last: i64 = row.get(2)?;
            Ok(ConversationSummary {
                conversation: row.get(0)?,
                message_count: from_i64(1, count)?,
                last_created_at: from_i64(2, last)?,
            })
        })?;
        let mut summaries = Vec::new();
        for row in rows {
            summaries.push(row?);
        }
        Ok(summaries)
    }

    /// The persistent outbox: outgoing messages still awaiting acknowledgement
    /// (`queued` or `sent`), oldest first.
    pub fn pending_outbox(&self) -> Result<Vec<MessageRecord>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, conversation, direction, body, created_at, state, attempts, last_attempt_at, delivered_at \
             FROM messages WHERE direction = 'outgoing' AND state IN ('queued', 'sent') \
             ORDER BY created_at, id",
        )?;
        let rows = stmt.query_map([], |row| self.message_from_row(row))?;
        let mut messages = Vec::new();
        for row in rows {
            messages.push(row?);
        }
        Ok(messages)
    }

    /// Begin a delivery attempt: increments `attempts` and marks the message `sent`
    /// (transmitted, awaiting acknowledgement). This never marks a message delivered.
    pub fn begin_attempt(&self, id: &str, now: u64) -> Result<u32, StorageError> {
        let changed = self.conn.execute(
            "UPDATE messages SET attempts = attempts + 1, state = 'sent', last_attempt_at = ?2 \
             WHERE id = ?1 AND direction = 'outgoing' AND state IN ('queued', 'sent')",
            params![id, to_i64(now)?],
        )?;
        if changed == 0 {
            return Err(StorageError::MessageNotFound(id.to_owned()));
        }
        let attempts: Option<i64> = self
            .conn
            .query_row("SELECT attempts FROM messages WHERE id = ?1", [id], |r| {
                r.get(0)
            })
            .optional()?;
        let attempts = attempts.ok_or_else(|| StorageError::MessageNotFound(id.to_owned()))?;
        u32::try_from(attempts)
            .map_err(|_| StorageError::Corrupt(format!("attempt counter out of range: {attempts}")))
    }

    /// Mark an outgoing message delivered after an acknowledgement. Returns `false` if
    /// the message does not exist or is not awaiting delivery.
    pub fn mark_delivered(&self, id: &str, now: u64) -> Result<bool, StorageError> {
        let changed = self.conn.execute(
            "UPDATE messages SET state = 'delivered', delivered_at = ?2 \
             WHERE id = ?1 AND direction = 'outgoing' AND state IN ('queued', 'sent')",
            params![id, to_i64(now)?],
        )?;
        Ok(changed > 0)
    }

    /// Permanently mark an outgoing message failed.
    pub fn mark_failed(&self, id: &str) -> Result<bool, StorageError> {
        let changed = self.conn.execute(
            "UPDATE messages SET state = 'failed' \
             WHERE id = ?1 AND direction = 'outgoing' AND state IN ('queued', 'sent')",
            [id],
        )?;
        Ok(changed > 0)
    }

    /// Return a failed or in-flight message to the queue for another attempt.
    pub fn requeue_message(&self, id: &str) -> Result<bool, StorageError> {
        let changed = self.conn.execute(
            "UPDATE messages SET state = 'queued' \
             WHERE id = ?1 AND direction = 'outgoing' AND state IN ('failed', 'sent')",
            [id],
        )?;
        Ok(changed > 0)
    }

    /// Restart recovery: any outgoing message left in `sent` (in-flight when the process
    /// stopped) is returned to `queued`. Attempt counters are preserved. Returns the
    /// number of messages recovered.
    pub fn recover_in_flight(&self) -> Result<usize, StorageError> {
        let changed = self.conn.execute(
            "UPDATE messages SET state = 'queued' WHERE direction = 'outgoing' AND state = 'sent'",
            [],
        )?;
        Ok(changed)
    }

    fn message_from_row(&self, row: &rusqlite::Row<'_>) -> rusqlite::Result<MessageRecord> {
        let direction_text: String = row.get(2)?;
        let direction = Direction::parse(&direction_text).map_err(|e| sql_corrupt(2, e))?;
        let state_text: String = row.get(5)?;
        let state = DeliveryState::parse(&state_text).map_err(|e| sql_corrupt(5, e))?;
        let created_at: i64 = row.get(4)?;
        let attempts: i64 = row.get(6)?;
        let attempts = u32::try_from(attempts).map_err(|_| {
            sql_corrupt(
                6,
                StorageError::Corrupt(format!("attempt counter out of range: {attempts}")),
            )
        })?;
        let last_attempt_at: Option<i64> = row.get(7)?;
        let delivered_at: Option<i64> = row.get(8)?;
        let last_attempt_at = match last_attempt_at {
            Some(v) => Some(from_i64(7, v)?),
            None => None,
        };
        let delivered_at = match delivered_at {
            Some(v) => Some(from_i64(8, v)?),
            None => None,
        };
        let stored_body: String = row.get(3)?;
        let body = self
            .open_body(&stored_body)
            .map_err(|e| sql_corrupt(3, e))?;
        Ok(MessageRecord {
            id: row.get(0)?,
            conversation: row.get(1)?,
            direction,
            body,
            created_at: from_i64(4, created_at)?,
            state,
            attempts,
            last_attempt_at,
            delivered_at,
        })
    }
}

fn set_setting_tx(
    tx: &rusqlite::Transaction<'_>,
    key: &str,
    value: &str,
) -> Result<(), StorageError> {
    tx.execute(
        "INSERT INTO settings (key, value) VALUES (?1, ?2) \
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![key, value],
    )?;
    Ok(())
}

fn read_message_bodies(
    tx: &rusqlite::Transaction<'_>,
) -> Result<Vec<(String, String)>, StorageError> {
    let mut stmt = tx.prepare("SELECT id, body FROM messages")?;
    let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

fn contact_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<ContactRecord> {
    let status_text: String = row.get(3)?;
    let status = ContactStatus::parse(&status_text).map_err(|e| sql_corrupt(3, e))?;
    let verified: i64 = row.get(7)?;
    let verified_at: Option<i64> = row.get(8)?;
    let created_at: i64 = row.get(9)?;
    let updated_at: i64 = row.get(10)?;
    Ok(ContactRecord {
        fingerprint: row.get(0)?,
        public_key: row.get(1)?,
        display_name: row.get(2)?,
        status,
        invitation: row.get(4)?,
        peer_id: row.get(5)?,
        peer_addr: row.get(6)?,
        verified: verified != 0,
        verified_at: match verified_at {
            Some(v) => Some(from_i64(8, v)?),
            None => None,
        },
        created_at: from_i64(9, created_at)?,
        updated_at: from_i64(10, updated_at)?,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn ident(fill: u8) -> StoredIdentity {
        StoredIdentity {
            public_key: vec![fill; 32],
            seed: vec![fill.wrapping_add(1); 32],
            created_at: 100,
        }
    }

    #[test]
    fn migrates_fresh_database_to_latest() {
        let s = Storage::open_in_memory().unwrap();
        assert_eq!(s.schema_version().unwrap(), SCHEMA_VERSION);
        assert_eq!(SCHEMA_VERSION, 4);
    }

    #[test]
    fn settings_roundtrip_and_overwrite() {
        let s = Storage::open_in_memory().unwrap();
        assert_eq!(s.get_setting("k").unwrap(), None);
        s.set_setting("k", "a").unwrap();
        s.set_setting("k", "b").unwrap();
        assert_eq!(s.get_setting("k").unwrap().as_deref(), Some("b"));
    }

    #[test]
    fn data_survives_reopen_and_reopen_does_not_remigrate() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("t.db");
        Storage::open(&p).unwrap().set_setting("k", "v").unwrap();
        let s = Storage::open(&p).unwrap();
        assert_eq!(s.get_setting("k").unwrap().as_deref(), Some("v"));
        assert_eq!(s.schema_version().unwrap(), SCHEMA_VERSION);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let m = std::fs::metadata(&p).unwrap().permissions().mode();
            assert_eq!(m & 0o777, 0o600);
        }
    }

    #[test]
    fn refuses_database_from_newer_version() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("t.db");
        {
            let c = Connection::open(&p).unwrap();
            c.pragma_update(None, "user_version", SCHEMA_VERSION + 1)
                .unwrap();
        }
        assert!(matches!(
            Storage::open(&p),
            Err(StorageError::SchemaTooNew { .. })
        ));
    }

    #[test]
    fn failed_migration_rolls_back() {
        let mut conn = Connection::open_in_memory().unwrap();
        let tx = conn.transaction().unwrap();
        assert!(tx
            .execute_batch("CREATE TABLE a (x); THIS IS NOT SQL;")
            .is_err());
        drop(tx);
        let n: i64 = conn
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE name='a'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(n, 0);
    }

    #[test]
    fn upgrading_a_v1_database_applies_v2_without_losing_settings() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("v1.db");
        {
            let conn = Connection::open(&p).unwrap();
            conn.execute_batch(MIGRATIONS[0]).unwrap();
            conn.pragma_update(None, "user_version", 1).unwrap();
            conn.execute(
                "INSERT INTO settings (key, value) VALUES ('old', 'kept')",
                [],
            )
            .unwrap();
        }
        let s = Storage::open(&p).unwrap();
        assert_eq!(s.schema_version().unwrap(), SCHEMA_VERSION);
        assert_eq!(s.get_setting("old").unwrap().as_deref(), Some("kept"));
        assert!(s.load_identity().unwrap().is_none());
    }

    #[test]
    fn identity_roundtrip_and_single_row_constraint() {
        let s = Storage::open_in_memory().unwrap();
        assert!(s.load_identity().unwrap().is_none());
        s.save_identity(&ident(1)).unwrap();
        assert_eq!(s.load_identity().unwrap(), Some(ident(1)));
        assert!(s.save_identity(&ident(2)).is_err());
        assert_eq!(s.load_identity().unwrap(), Some(ident(1)));
    }

    #[test]
    fn contacts_lifecycle() {
        let s = Storage::open_in_memory().unwrap();
        s.insert_contact(
            &"a".repeat(64),
            &[1u8; 32],
            "Alice",
            Some("invite"),
            Some("12D3KooExample"),
            Some("/ip4/127.0.0.1/tcp/4001"),
            10,
        )
        .unwrap();
        s.insert_contact(&"b".repeat(64), &[2u8; 32], "bob", None, None, None, 11)
            .unwrap();
        assert!(matches!(
            s.insert_contact(&"a".repeat(64), &[3u8; 32], "Dup", None, None, None, 12),
            Err(StorageError::ContactExists)
        ));
        assert!(matches!(
            s.insert_contact(&"c".repeat(64), &[1u8; 32], "DupKey", None, None, None, 12),
            Err(StorageError::ContactExists)
        ));
        let mut list = s.list_contacts().unwrap();
        assert_eq!(list.len(), 2);
        // Case-insensitive ordering: Alice before bob.
        assert_eq!(list[0].display_name, "Alice");
        assert_eq!(list[0].status, ContactStatus::Pending);
        assert_eq!(list[0].invitation.as_deref(), Some("invite"));
        assert_eq!(list[0].peer_id.as_deref(), Some("12D3KooExample"));
        assert_eq!(
            list[0].peer_addr.as_deref(),
            Some("/ip4/127.0.0.1/tcp/4001")
        );
        assert_eq!(list[1].peer_id, None);
        let fp = list.remove(0).fingerprint;
        assert!(s
            .set_contact_status(&fp, ContactStatus::Accepted, 20)
            .unwrap());
        assert!(!s
            .set_contact_status("missing", ContactStatus::Rejected, 21)
            .unwrap());
        let c = s.get_contact(&fp).unwrap().unwrap();
        assert_eq!(c.status, ContactStatus::Accepted);
        assert_eq!(c.updated_at, 20);
        assert_eq!(c.created_at, 10);
    }

    #[test]
    fn outgoing_outbox_state_machine_and_restart_recovery() {
        let s = Storage::open_in_memory().unwrap();
        s.insert_outgoing_message("m1", "alice", "hello", 100)
            .unwrap();
        assert!(matches!(
            s.insert_outgoing_message("m1", "alice", "dup", 101),
            Err(StorageError::MessageIdExists(_))
        ));
        s.insert_outgoing_message("m2", "alice", "second", 101)
            .unwrap();
        let outbox = s.pending_outbox().unwrap();
        assert_eq!(outbox.len(), 2);
        assert_eq!(outbox[0].state, DeliveryState::Queued);
        assert_eq!(outbox[0].attempts, 0);

        // Attempt 1: moves to sent (transmitted, awaiting ack) — never delivered.
        assert_eq!(s.begin_attempt("m1", 110).unwrap(), 1);
        let m1 = s.get_message("m1").unwrap().unwrap();
        assert_eq!(m1.state, DeliveryState::Sent);
        assert_eq!(m1.attempts, 1);
        assert_eq!(m1.last_attempt_at, Some(110));
        assert_eq!(m1.delivered_at, None);
        assert_ne!(m1.state, DeliveryState::Delivered);

        // Simulate crash/restart with m1 in flight: recovery requeues it, keeps attempts.
        assert_eq!(s.recover_in_flight().unwrap(), 1);
        let m1 = s.get_message("m1").unwrap().unwrap();
        assert_eq!(m1.state, DeliveryState::Queued);
        assert_eq!(m1.attempts, 1);

        // Second attempt, failure -> requeue; third -> delivered by explicit ack.
        assert_eq!(s.begin_attempt("m1", 120).unwrap(), 2);
        assert!(s.requeue_message("m1").unwrap());
        assert_eq!(
            s.get_message("m1").unwrap().unwrap().state,
            DeliveryState::Queued
        );
        assert_eq!(s.begin_attempt("m1", 130).unwrap(), 3);
        assert!(s.mark_delivered("m1", 131).unwrap());
        let m1 = s.get_message("m1").unwrap().unwrap();
        assert_eq!(m1.state, DeliveryState::Delivered);
        assert_eq!(m1.delivered_at, Some(131));
        // A delivered message cannot be attempted or marked again.
        assert!(matches!(
            s.begin_attempt("m1", 140),
            Err(StorageError::MessageNotFound(_))
        ));
        assert!(!s.mark_failed("m1").unwrap());
        // Only m2 remains pending.
        let outbox = s.pending_outbox().unwrap();
        assert_eq!(outbox.len(), 1);
        assert_eq!(outbox[0].id, "m2");
    }

    #[test]
    fn failed_state_and_manual_requeue() {
        let s = Storage::open_in_memory().unwrap();
        s.insert_outgoing_message("m1", "alice", "hello", 1)
            .unwrap();
        s.begin_attempt("m1", 2).unwrap();
        assert!(s.mark_failed("m1").unwrap());
        assert_eq!(
            s.get_message("m1").unwrap().unwrap().state,
            DeliveryState::Failed
        );
        assert!(s.pending_outbox().unwrap().is_empty());
        assert!(s.requeue_message("m1").unwrap());
        assert_eq!(s.pending_outbox().unwrap().len(), 1);
    }

    #[test]
    fn incoming_deduplication_and_conversation_listing() {
        let s = Storage::open_in_memory().unwrap();
        assert_eq!(
            s.insert_incoming_message("in1", "alice", "hi", 10).unwrap(),
            IncomingInsert::Inserted
        );
        assert_eq!(
            s.insert_incoming_message("in1", "alice", "hi", 10).unwrap(),
            IncomingInsert::Duplicate
        );
        assert_eq!(
            s.insert_incoming_message("in1", "bob", "different", 11)
                .unwrap(),
            IncomingInsert::Duplicate
        );
        s.insert_outgoing_message("out1", "alice", "reply", 12)
            .unwrap();
        s.insert_incoming_message("in2", "bob", "yo", 13).unwrap();
        let alice = s.list_messages("alice").unwrap();
        assert_eq!(alice.len(), 2);
        assert_eq!(alice[0].direction, Direction::Incoming);
        assert_eq!(alice[0].state, DeliveryState::Received);
        assert_eq!(alice[1].direction, Direction::Outgoing);
        let convs = s.list_conversations().unwrap();
        assert_eq!(convs.len(), 2);
        assert_eq!(convs[0].conversation, "bob");
        assert_eq!(convs[0].message_count, 1);
        assert_eq!(convs[1].conversation, "alice");
        assert_eq!(convs[1].message_count, 2);
        assert_eq!(convs[1].last_created_at, 12);
    }

    #[test]
    fn contact_verification_and_forget() {
        let s = Storage::open_in_memory().unwrap();
        s.insert_contact(&"a".repeat(64), &[1u8; 32], "Alice", None, None, None, 10)
            .unwrap();
        let contact = s.get_contact(&"a".repeat(64)).unwrap().unwrap();
        assert!(!contact.verified);
        assert_eq!(contact.verified_at, None);

        assert!(s.set_contact_verified(&"a".repeat(64), true, 20).unwrap());
        let contact = s.get_contact(&"a".repeat(64)).unwrap().unwrap();
        assert!(contact.verified);
        assert_eq!(contact.verified_at, Some(20));
        assert_eq!(contact.updated_at, 20);
        assert!(!s
            .set_contact_verified(&"missing".repeat(10), true, 21)
            .unwrap());

        s.insert_outgoing_message("m1", &"a".repeat(64), "hello", 30)
            .unwrap();
        s.insert_incoming_message("m2", &"a".repeat(64), "hi", 31)
            .unwrap();
        s.insert_outgoing_message("other", "bob", "keep", 32)
            .unwrap();
        assert_eq!(
            s.delete_contact(&"a".repeat(64)).unwrap(),
            Some(2),
            "both messages of the conversation are removed"
        );
        assert!(s.get_contact(&"a".repeat(64)).unwrap().is_none());
        assert!(s.list_messages(&"a".repeat(64)).unwrap().is_empty());
        assert_eq!(s.list_messages("bob").unwrap().len(), 1);
        assert_eq!(s.delete_contact("missing").unwrap(), None);
    }

    #[test]
    fn encryption_roundtrip_hides_seed_and_bodies() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("locked.db");
        let identity = ident(7);
        let passphrase = "correct horse battery staple";

        {
            let mut s = Storage::open(&path).unwrap();
            s.save_identity(&identity).unwrap();
            s.insert_outgoing_message("m1", "alice", "top secret body", 10)
                .unwrap();
            s.insert_incoming_message("m2", "alice", "another secret", 11)
                .unwrap();
            assert!(!s.is_encrypted().unwrap());
            s.enable_encryption(passphrase).unwrap();
            assert!(s.is_encrypted().unwrap());
            assert!(matches!(
                s.enable_encryption(passphrase),
                Err(StorageError::AlreadyEncrypted)
            ));
            // The API still returns plaintext while the database is unlocked.
            assert_eq!(s.load_identity().unwrap(), Some(identity.clone()));
            assert_eq!(s.list_messages("alice").unwrap()[0].body, "top secret body");

            // On disk, both values are sealed.
            let raw_seed: Vec<u8> = s
                .conn
                .query_row("SELECT seed FROM identity WHERE id = 1", [], |r| r.get(0))
                .unwrap();
            assert!(raw_seed.starts_with(SEED_MAGIC));
            assert_ne!(raw_seed, identity.seed);
            let raw_body: String = s
                .conn
                .query_row("SELECT body FROM messages WHERE id = 'm1'", [], |r| {
                    r.get(0)
                })
                .unwrap();
            assert!(raw_body.starts_with(TEXT_PREFIX));
            assert!(!raw_body.contains("secret"));
        }

        assert!(matches!(Storage::open(&path), Err(StorageError::Locked)));
        assert!(Storage::encryption_status(&path).unwrap());
        assert!(matches!(
            Storage::open_with_passphrase(&path, "wrong passphrase"),
            Err(StorageError::WrongPassphrase)
        ));

        {
            let mut s = Storage::open_with_passphrase(&path, passphrase).unwrap();
            assert_eq!(s.load_identity().unwrap(), Some(identity.clone()));
            let messages = s.list_messages("alice").unwrap();
            assert_eq!(messages.len(), 2);
            assert_eq!(messages[0].body, "top secret body");
            assert_eq!(messages[1].body, "another secret");

            s.disable_encryption().unwrap();
            assert!(!s.is_encrypted().unwrap());
            assert!(matches!(
                s.disable_encryption(),
                Err(StorageError::NotEncrypted)
            ));
            let raw_seed: Vec<u8> = s
                .conn
                .query_row("SELECT seed FROM identity WHERE id = 1", [], |r| r.get(0))
                .unwrap();
            assert_eq!(raw_seed, identity.seed);
            let raw_body: String = s
                .conn
                .query_row("SELECT body FROM messages WHERE id = 'm1'", [], |r| {
                    r.get(0)
                })
                .unwrap();
            assert_eq!(raw_body, "top secret body");
        }

        // After `lock off` the database opens without a passphrase again.
        let s = Storage::open(&path).unwrap();
        assert!(!s.is_encrypted().unwrap());
        assert_eq!(s.load_identity().unwrap(), Some(identity));
    }
}
