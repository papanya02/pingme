//! Local-first SQLite storage with versioned migrations.
//!
//! Schema history (append-only [`MIGRATIONS`]):
//! * v1 — `settings` key/value table.
//! * v2 — `identity` (single row: Ed25519 public key + secret seed), `contacts`
//!   (pending / accepted / rejected), `messages` (incoming history and the persistent
//!   outgoing outbox with explicit delivery states, attempt counters and deduplication
//!   by primary-key message ID).
//!
//! # Encryption at rest
//!
//! **The database is NOT encrypted at rest.** The identity seed is stored with
//! owner-only file permissions (0600 on Unix; the user profile ACL on Windows).
//! This limitation is documented in `docs/SECURITY.md` and `docs/STORAGE.md`; at-rest
//! encryption must be added before claiming protection against a local attacker.

use std::path::Path;

use rusqlite::{params, Connection, OptionalExtension};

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
}

impl Storage {
    pub fn open(path: &Path) -> Result<Self, StorageError> {
        let conn = Connection::open(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        }
        Self::init(conn)
    }

    pub fn open_in_memory() -> Result<Self, StorageError> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(mut conn: Connection) -> Result<Self, StorageError> {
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
        Ok(Storage { conn })
    }

    pub fn schema_version(&self) -> Result<u32, StorageError> {
        Ok(self
            .conn
            .pragma_query_value(None, "user_version", |r| r.get(0))?)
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
        self.conn.execute(
            "INSERT INTO identity (id, public_key, seed, created_at) VALUES (1, ?1, ?2, ?3)",
            params![
                identity.public_key.as_slice(),
                identity.seed.as_slice(),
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
                    Ok(StoredIdentity {
                        public_key: row.get(0)?,
                        seed: row.get(1)?,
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
                "SELECT fingerprint, public_key, display_name, status, invitation, peer_id, peer_addr, created_at, updated_at \
                 FROM contacts WHERE fingerprint = ?1",
                [fingerprint],
                contact_from_row,
            )
            .optional()?)
    }

    /// All contacts ordered by display name (case-insensitive), then fingerprint.
    pub fn list_contacts(&self) -> Result<Vec<ContactRecord>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT fingerprint, public_key, display_name, status, invitation, peer_id, peer_addr, created_at, updated_at \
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
                message_from_row,
            )
            .optional()?)
    }

    /// All messages of one conversation (contact fingerprint), oldest first.
    pub fn list_messages(&self, conversation: &str) -> Result<Vec<MessageRecord>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, conversation, direction, body, created_at, state, attempts, last_attempt_at, delivered_at \
             FROM messages WHERE conversation = ?1 ORDER BY created_at, id",
        )?;
        let rows = stmt.query_map([conversation], message_from_row)?;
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
        let rows = stmt.query_map([], message_from_row)?;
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
}

fn contact_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<ContactRecord> {
    let status_text: String = row.get(3)?;
    let status = ContactStatus::parse(&status_text).map_err(|e| sql_corrupt(3, e))?;
    let created_at: i64 = row.get(7)?;
    let updated_at: i64 = row.get(8)?;
    Ok(ContactRecord {
        fingerprint: row.get(0)?,
        public_key: row.get(1)?,
        display_name: row.get(2)?,
        status,
        invitation: row.get(4)?,
        peer_id: row.get(5)?,
        peer_addr: row.get(6)?,
        created_at: from_i64(7, created_at)?,
        updated_at: from_i64(8, updated_at)?,
    })
}

fn message_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<MessageRecord> {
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
    Ok(MessageRecord {
        id: row.get(0)?,
        conversation: row.get(1)?,
        direction,
        body: row.get(3)?,
        created_at: from_i64(4, created_at)?,
        state,
        attempts,
        last_attempt_at,
        delivered_at,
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
        assert_eq!(SCHEMA_VERSION, 2);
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
        assert_eq!(s.schema_version().unwrap(), 2);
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
}
