//! PINGME message model and wire protocol types.
//!
//! Application frames ([`SecureFrame`]) are serialized to JSON and encrypted by
//! `pingme-crypto` (Noise transport session) before they are placed in the base64 `data`
//! field of [`WireRequest::Secure`] / [`WireResponse::Secure`]. Handshake frames carry
//! raw Noise handshake messages in the same way. Nothing here performs I/O.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};

/// libp2p request-response protocol identifier.
pub const PROTOCOL_NAME: &str = "/pingme/1";
/// Maximum plaintext message body size in bytes (UTF-8).
pub const MAX_BODY_BYTES: usize = 16 * 1024;
/// Message IDs are 16 random bytes rendered as 32 lowercase hex characters.
pub const MESSAGE_ID_BYTES: usize = 16;
pub const MESSAGE_ID_HEX_LEN: usize = MESSAGE_ID_BYTES * 2;
/// Upper bound for an incoming creation timestamp (year ~5138); values beyond are rejected.
pub const MAX_TIMESTAMP: u64 = 99_999_999_999;

#[derive(Debug, thiserror::Error)]
pub enum MessagingError {
    #[error("message body is empty")]
    EmptyBody,
    #[error("message body is {size} bytes; the maximum is {max} bytes")]
    BodyTooLarge { size: usize, max: usize },
    #[error("invalid message id '{0}' (expected 32 lowercase hex characters)")]
    InvalidMessageId(String),
    #[error("invalid sender fingerprint '{0}' (expected 64 lowercase hex characters)")]
    InvalidSender(String),
    #[error("timestamp {0} is out of the accepted range")]
    InvalidTimestamp(u64),
    #[error("wire encoding error: {0}")]
    Wire(String),
    #[error("the operating system random number generator failed")]
    Rng,
}

/// Validate a message body: non-blank, at most [`MAX_BODY_BYTES`] bytes of UTF-8.
pub fn validate_body(body: &str) -> Result<(), MessagingError> {
    if body.trim().is_empty() {
        return Err(MessagingError::EmptyBody);
    }
    if body.len() > MAX_BODY_BYTES {
        return Err(MessagingError::BodyTooLarge {
            size: body.len(),
            max: MAX_BODY_BYTES,
        });
    }
    Ok(())
}

/// Validate a message ID: exactly 32 lowercase hex characters.
pub fn validate_message_id(id: &str) -> Result<(), MessagingError> {
    if id.len() == MESSAGE_ID_HEX_LEN
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        Ok(())
    } else {
        Err(MessagingError::InvalidMessageId(id.to_owned()))
    }
}

/// Validate a contact fingerprint as transmitted on the wire: 64 lowercase hex characters.
pub fn validate_sender_fingerprint(fingerprint: &str) -> Result<(), MessagingError> {
    if fingerprint.len() == 64
        && fingerprint
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        Ok(())
    } else {
        Err(MessagingError::InvalidSender(fingerprint.to_owned()))
    }
}

/// Validate a message frame's fields before it is stored or acknowledged.
pub fn validate_message_fields(
    id: &str,
    sender: &str,
    body: &str,
    created_at: u64,
) -> Result<(), MessagingError> {
    validate_message_id(id)?;
    validate_sender_fingerprint(sender)?;
    validate_body(body)?;
    if created_at > MAX_TIMESTAMP {
        return Err(MessagingError::InvalidTimestamp(created_at));
    }
    Ok(())
}

/// Generate a fresh random message ID (128 bits from the OS CSPRNG).
pub fn new_message_id() -> Result<String, MessagingError> {
    let mut bytes = [0u8; MESSAGE_ID_BYTES];
    OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|_| MessagingError::Rng)?;
    Ok(hex::encode(bytes))
}

/// Encode binary data (handshake message, ciphertext) for transport inside JSON.
pub fn encode_data(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn decode_data(data: &str) -> Result<Vec<u8>, MessagingError> {
    URL_SAFE_NO_PAD
        .decode(data)
        .map_err(|e| MessagingError::Wire(format!("base64: {e}")))
}

/// Requests sent over the `/pingme/1` libp2p request-response protocol.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case", deny_unknown_fields)]
pub enum WireRequest {
    /// A Noise XX handshake message (message 1 or 3 from initiator to responder).
    Handshake { data: String },
    /// An encrypted [`SecureFrame`] (initiator to responder).
    Secure { data: String },
}

/// Responses sent over the `/pingme/1` libp2p request-response protocol.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case", deny_unknown_fields)]
pub enum WireResponse {
    /// A Noise XX handshake message (message 2 from responder to initiator).
    Handshake { data: String },
    /// Handshake accepted; carries the responder's Ed25519 public key (base64url).
    Ready { identity: String },
    /// An encrypted [`SecureFrame`] (responder to initiator, e.g. an acknowledgement).
    Secure { data: String },
    /// A plaintext protocol error (never carries message content).
    Error { code: String },
}

/// Frames exchanged inside an established Noise session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case", deny_unknown_fields)]
pub enum SecureFrame {
    /// A chat message.
    Message {
        id: String,
        sender: String,
        body: String,
        created_at: u64,
    },
    /// Explicit acknowledgement that a message was persisted by the recipient.
    Ack { message_id: String },
    /// An error inside an established session (never carries message content).
    Error { code: String },
}

impl WireRequest {
    pub fn to_json(&self) -> Result<String, MessagingError> {
        serde_json::to_string(self).map_err(|e| MessagingError::Wire(e.to_string()))
    }

    pub fn from_json(json: &str) -> Result<Self, MessagingError> {
        serde_json::from_str(json).map_err(|e| MessagingError::Wire(e.to_string()))
    }
}

impl WireResponse {
    pub fn to_json(&self) -> Result<String, MessagingError> {
        serde_json::to_string(self).map_err(|e| MessagingError::Wire(e.to_string()))
    }

    pub fn from_json(json: &str) -> Result<Self, MessagingError> {
        serde_json::from_str(json).map_err(|e| MessagingError::Wire(e.to_string()))
    }
}

impl SecureFrame {
    pub fn to_bytes(&self) -> Result<Vec<u8>, MessagingError> {
        serde_json::to_vec(self).map_err(|e| MessagingError::Wire(e.to_string()))
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, MessagingError> {
        serde_json::from_slice(bytes).map_err(|e| MessagingError::Wire(e.to_string()))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn message_ids_are_unique_and_valid() {
        let a = new_message_id().unwrap();
        let b = new_message_id().unwrap();
        assert_ne!(a, b);
        assert_eq!(a.len(), 32);
        assert!(validate_message_id(&a).is_ok());
        assert!(validate_message_id("short").is_err());
        assert!(validate_message_id(&"A".repeat(32)).is_err());
        assert!(validate_message_id(&"g".repeat(32)).is_err());
    }

    #[test]
    fn body_validation_enforces_bounds() {
        assert!(matches!(validate_body(""), Err(MessagingError::EmptyBody)));
        assert!(matches!(
            validate_body("   \n\t "),
            Err(MessagingError::EmptyBody)
        ));
        assert!(validate_body("hello").is_ok());
        let at_limit = "x".repeat(MAX_BODY_BYTES);
        assert!(validate_body(&at_limit).is_ok());
        let over = "x".repeat(MAX_BODY_BYTES + 1);
        assert!(matches!(
            validate_body(&over),
            Err(MessagingError::BodyTooLarge { .. })
        ));
    }

    #[test]
    fn frame_json_roundtrips_and_rejects_unknown_fields() {
        let frame = SecureFrame::Message {
            id: new_message_id().unwrap(),
            sender: "a".repeat(64),
            body: "hello".to_owned(),
            created_at: 1_700_000_000,
        };
        let bytes = frame.to_bytes().unwrap();
        assert_eq!(SecureFrame::from_bytes(&bytes).unwrap(), frame);

        let ack = SecureFrame::Ack {
            message_id: new_message_id().unwrap(),
        };
        assert_eq!(
            SecureFrame::from_bytes(&ack.to_bytes().unwrap()).unwrap(),
            ack
        );

        let req = WireRequest::Handshake {
            data: encode_data(b"noise message"),
        };
        let json = req.to_json().unwrap();
        assert_eq!(WireRequest::from_json(&json).unwrap(), req);
        assert_eq!(decode_data(&encode_data(b"abc")).unwrap(), b"abc".to_vec());
        assert!(WireRequest::from_json(r#"{"t":"handshake","data":"x","extra":1}"#).is_err());
        assert!(WireRequest::from_json(r#"{"t":"unknown"}"#).is_err());
        assert!(SecureFrame::from_bytes(b"not json").is_err());
    }

    #[test]
    fn message_field_validation() {
        let id = new_message_id().unwrap();
        let sender = "0123456789abcdef".repeat(4);
        assert!(validate_message_fields(&id, &sender, "hi", 42).is_ok());
        assert!(validate_message_fields(&id, &sender, "hi", MAX_TIMESTAMP + 1).is_err());
        assert!(validate_message_fields(&id, "abcd", "hi", 42).is_err());
        assert!(validate_message_fields(&id, &sender, " ", 42).is_err());
    }
}
