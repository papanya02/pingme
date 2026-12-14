//! PINGME delivery engine: persistent outbox, acknowledgement-gated delivery, retries,
//! deduplication and restart recovery.
//!
//! Delivery states for outgoing messages (see [`pingme_storage::DeliveryState`]):
//!
//! * `queued` — persisted in the outbox, not currently in flight.
//! * `sent` — an attempt is in flight (or the transport returned without an
//!   acknowledgement). **`sent` is never treated as delivered.**
//! * `delivered` — the recipient returned an explicit acknowledgement; set only by
//!   [`confirm_delivered`].
//! * `failed` — retries exhausted (`attempts >= MAX_ATTEMPTS`) or rejected.
//!
//! On process restart, [`recover_in_flight`] moves every outgoing `sent` message back to
//! `queued` so it is retried; attempt counters are preserved.

use pingme_messaging::{new_message_id, validate_body, validate_message_id, MessagingError};
use pingme_storage::{DeliveryState, IncomingInsert, MessageRecord, Storage, StorageError};

/// Maximum number of delivery attempts before a message is marked `failed`.
pub const MAX_ATTEMPTS: u32 = 5;

#[derive(Debug, thiserror::Error)]
pub enum DeliveryError {
    #[error(transparent)]
    Messaging(#[from] MessagingError),
    #[error(transparent)]
    Storage(#[from] StorageError),
}

/// Result of recording an incoming message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IncomingDisposition {
    /// New message, stored locally.
    Stored,
    /// A message with this ID already existed; nothing was changed (deduplicated).
    Duplicate,
}

/// What happened after a failed delivery attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureDisposition {
    /// Attempts remain: the message is back in the outbox as `queued`.
    RetryQueued { attempts: u32 },
    /// Attempt limit reached: the message is marked `failed`.
    PermanentlyFailed { attempts: u32 },
}

/// Create a new outgoing message, persist it in the outbox as `queued`, and return it.
pub fn enqueue_outgoing(
    storage: &Storage,
    conversation: &str,
    body: &str,
    now: u64,
) -> Result<MessageRecord, DeliveryError> {
    validate_body(body)?;
    let id = new_message_id()?;
    storage.insert_outgoing_message(&id, conversation, body, now)?;
    storage
        .get_message(&id)?
        .ok_or_else(|| StorageError::MessageNotFound(id).into())
}

/// Record an incoming message with deduplication by message ID.
/// Returns [`IncomingDisposition::Duplicate`] when the ID was already stored.
pub fn record_incoming(
    storage: &Storage,
    sender_fingerprint: &str,
    message_id: &str,
    body: &str,
    created_at: u64,
) -> Result<IncomingDisposition, DeliveryError> {
    validate_message_id(message_id)?;
    validate_body(body)?;
    let outcome =
        storage.insert_incoming_message(message_id, sender_fingerprint, body, created_at)?;
    Ok(match outcome {
        IncomingInsert::Inserted => IncomingDisposition::Stored,
        IncomingInsert::Duplicate => IncomingDisposition::Duplicate,
    })
}

/// Record the start of a delivery attempt: increments the attempt counter and sets the
/// state to `sent` (in flight, awaiting acknowledgement).
pub fn begin_attempt(storage: &Storage, message_id: &str, now: u64) -> Result<u32, DeliveryError> {
    Ok(storage.begin_attempt(message_id, now)?)
}

/// Confirm delivery after receiving an explicit acknowledgement. This is the only way an
/// outgoing message becomes `delivered`.
pub fn confirm_delivered(
    storage: &Storage,
    message_id: &str,
    now: u64,
) -> Result<(), DeliveryError> {
    if storage.mark_delivered(message_id, now)? {
        Ok(())
    } else {
        Err(StorageError::MessageNotFound(message_id.to_owned()).into())
    }
}

/// Record a failed attempt (transport error, timeout, rejected ack, or protocol error).
/// Requeues the message while attempts remain, otherwise marks it `failed`.
pub fn record_failed_attempt(
    storage: &Storage,
    message_id: &str,
) -> Result<FailureDisposition, DeliveryError> {
    let message = storage
        .get_message(message_id)?
        .ok_or_else(|| StorageError::MessageNotFound(message_id.to_owned()))?;
    if message.direction != pingme_storage::Direction::Outgoing {
        return Err(StorageError::MessageNotFound(message_id.to_owned()).into());
    }
    if message.attempts >= MAX_ATTEMPTS {
        storage.mark_failed(message_id)?;
        Ok(FailureDisposition::PermanentlyFailed {
            attempts: message.attempts,
        })
    } else {
        storage.requeue_message(message_id)?;
        Ok(FailureDisposition::RetryQueued {
            attempts: message.attempts,
        })
    }
}

/// Restart recovery: move in-flight (`sent`) outgoing messages back to `queued`.
pub fn recover_in_flight(storage: &Storage) -> Result<usize, DeliveryError> {
    Ok(storage.recover_in_flight()?)
}

/// Snapshot of the persistent outbox (outgoing `queued` / `sent` messages, oldest first).
pub fn pending_outbox(storage: &Storage) -> Result<Vec<MessageRecord>, DeliveryError> {
    Ok(storage.pending_outbox()?)
}

/// Human-readable delivery state name.
pub fn state_name(state: DeliveryState) -> &'static str {
    state.as_str()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use pingme_storage::Direction;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn unique_fingerprint() -> String {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        format!("{n:064x}")
    }

    #[test]
    fn enqueue_persists_a_queued_message() {
        let s = Storage::open_in_memory().unwrap();
        let conversation = unique_fingerprint();
        let msg = enqueue_outgoing(&s, &conversation, "hello", 100).unwrap();
        assert_eq!(msg.state, DeliveryState::Queued);
        assert_eq!(msg.direction, Direction::Outgoing);
        assert_eq!(msg.attempts, 0);
        assert_eq!(msg.body, "hello");
        assert_eq!(pending_outbox(&s).unwrap().len(), 1);
        assert!(enqueue_outgoing(&s, &conversation, "   ", 101).is_err());
        assert!(enqueue_outgoing(&s, &conversation, &"x".repeat(16 * 1024 + 1), 101).is_err());
    }

    #[test]
    fn bytes_sent_are_not_delivery_until_ack_is_confirmed() {
        let s = Storage::open_in_memory().unwrap();
        let conversation = unique_fingerprint();
        let msg = enqueue_outgoing(&s, &conversation, "hello", 100).unwrap();
        // Transmitting (starting an attempt) marks the message sent — not delivered.
        let attempts = begin_attempt(&s, &msg.id, 110).unwrap();
        assert_eq!(attempts, 1);
        let after_send = s.get_message(&msg.id).unwrap().unwrap();
        assert_eq!(after_send.state, DeliveryState::Sent);
        assert_eq!(after_send.delivered_at, None);
        assert_eq!(pending_outbox(&s).unwrap().len(), 1);
        // Only an explicit acknowledgement confirmation marks it delivered.
        confirm_delivered(&s, &msg.id, 111).unwrap();
        let delivered = s.get_message(&msg.id).unwrap().unwrap();
        assert_eq!(delivered.state, DeliveryState::Delivered);
        assert_eq!(delivered.delivered_at, Some(111));
        assert!(pending_outbox(&s).unwrap().is_empty());
        // Confirming twice fails: it is no longer awaiting delivery.
        assert!(confirm_delivered(&s, &msg.id, 112).is_err());
    }

    #[test]
    fn failed_attempts_requeue_then_fail_permanently_at_limit() {
        let s = Storage::open_in_memory().unwrap();
        let conversation = unique_fingerprint();
        let msg = enqueue_outgoing(&s, &conversation, "hello", 100).unwrap();
        for attempt in 1..MAX_ATTEMPTS {
            begin_attempt(&s, &msg.id, 100 + u64::from(attempt)).unwrap();
            let outcome = record_failed_attempt(&s, &msg.id).unwrap();
            assert_eq!(
                outcome,
                FailureDisposition::RetryQueued { attempts: attempt }
            );
            let record = s.get_message(&msg.id).unwrap().unwrap();
            assert_eq!(record.state, DeliveryState::Queued);
            assert_eq!(record.attempts, attempt);
        }
        begin_attempt(&s, &msg.id, 200).unwrap();
        let outcome = record_failed_attempt(&s, &msg.id).unwrap();
        assert_eq!(
            outcome,
            FailureDisposition::PermanentlyFailed {
                attempts: MAX_ATTEMPTS
            }
        );
        let record = s.get_message(&msg.id).unwrap().unwrap();
        assert_eq!(record.state, DeliveryState::Failed);
        assert!(pending_outbox(&s).unwrap().is_empty());
        // A failed message cannot be attempted again without an explicit requeue.
        assert!(begin_attempt(&s, &msg.id, 201).is_err());
    }

    #[test]
    fn incoming_messages_are_deduplicated() {
        let s = Storage::open_in_memory().unwrap();
        let fp = unique_fingerprint();
        let id = new_message_id().unwrap();
        assert_eq!(
            record_incoming(&s, &fp, &id, "hello", 50).unwrap(),
            IncomingDisposition::Stored
        );
        assert_eq!(
            record_incoming(&s, &fp, &id, "hello", 50).unwrap(),
            IncomingDisposition::Duplicate
        );
        let messages = s.list_messages(&fp).unwrap();
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].state, DeliveryState::Received);
        assert!(record_incoming(&s, &fp, "bad-id", "hello", 50).is_err());
        assert!(record_incoming(&s, &fp, &new_message_id().unwrap(), "", 50).is_err());
    }

    #[test]
    fn restart_recovery_requeues_in_flight_messages_and_keeps_attempts() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("delivery.db");
        let fp = unique_fingerprint();
        let msg = {
            let s = Storage::open(&path).unwrap();
            let msg = enqueue_outgoing(&s, &fp, "survive restart", 100).unwrap();
            begin_attempt(&s, &msg.id, 110).unwrap();
            assert_eq!(
                s.get_message(&msg.id).unwrap().unwrap().state,
                DeliveryState::Sent
            );
            msg
        };
        // Reopen the database as a fresh process would.
        let s = Storage::open(&path).unwrap();
        assert_eq!(
            s.get_message(&msg.id).unwrap().unwrap().state,
            DeliveryState::Sent
        );
        assert_eq!(recover_in_flight(&s).unwrap(), 1);
        let recovered = s.get_message(&msg.id).unwrap().unwrap();
        assert_eq!(recovered.state, DeliveryState::Queued);
        assert_eq!(recovered.attempts, 1);
        assert_eq!(recovered.body, "survive restart");
        assert_eq!(pending_outbox(&s).unwrap().len(), 1);
        // Recovery is idempotent.
        assert_eq!(recover_in_flight(&s).unwrap(), 0);
        // And the message can be delivered after restart.
        begin_attempt(&s, &msg.id, 120).unwrap();
        confirm_delivered(&s, &msg.id, 121).unwrap();
        assert_eq!(
            s.get_message(&msg.id).unwrap().unwrap().state,
            DeliveryState::Delivered
        );
    }
}
