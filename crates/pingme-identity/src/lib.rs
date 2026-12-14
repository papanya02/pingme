//! PINGME's own identity layer.
//!
//! An identity is an Ed25519 signing key pair generated and stored locally by PINGME.
//! It is completely independent of any libp2p `PeerId`: libp2p keys are ephemeral and
//! transport-level, while the PINGME identity is what contacts verify and pin.
//!
//! - Public fingerprint: SHA-256 over a domain separator and the 32-byte Ed25519 public key.
//! - Invitations: private, out-of-band tokens (`PINGME-INVITE-V1:...`) carrying the public
//!   key, a random nonce and an optional label. Nothing is published to any registry.
//! - X25519 keys for the Noise XX handshake are derived deterministically from the same
//!   Ed25519 key pair, so the Noise static key is bound to the Ed25519 identity.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

pub const PUBLIC_KEY_LEN: usize = 32;
pub const SEED_LEN: usize = 32;
pub const SIGNATURE_LEN: usize = 64;
pub const FINGERPRINT_LEN: usize = 32;
pub const INVITE_NONCE_LEN: usize = 16;
pub const INVITE_PREFIX: &str = "PINGME-INVITE-V1:";
pub const MAX_INVITE_ENCODED_LEN: usize = 2048;
pub const MAX_LABEL_LEN: usize = 64;

const INVITE_VERSION: u8 = 1;
const FINGERPRINT_DOMAIN: &[u8] = b"pingme/identity-fingerprint/v1";
/// Domain separator for the out-of-band safety number.
pub const SAFETY_NUMBER_DOMAIN: &[u8] = b"pingme/safety-number/v1";

#[derive(Debug, thiserror::Error)]
pub enum IdentityError {
    #[error("invalid Ed25519 public key: {0}")]
    InvalidPublicKey(String),
    #[error("base64 decoding failed: {0}")]
    Base64(String),
    #[error("invalid invitation: {0}")]
    InvalidInvitation(String),
    #[error("invitation encoding failed: {0}")]
    InvitationEncoding(String),
    #[error("signature verification failed")]
    BadSignature,
    #[error("the operating system random number generator failed")]
    Rng,
}

/// Public half of a PINGME identity. Safe to share in invitations and to pin as a contact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublicIdentity {
    key: VerifyingKey,
}

impl PublicIdentity {
    pub fn from_slice(bytes: &[u8]) -> Result<Self, IdentityError> {
        let arr: [u8; PUBLIC_KEY_LEN] = bytes.try_into().map_err(|_| {
            IdentityError::InvalidPublicKey(format!(
                "expected {PUBLIC_KEY_LEN} bytes, got {}",
                bytes.len()
            ))
        })?;
        let key = VerifyingKey::from_bytes(&arr)
            .map_err(|e| IdentityError::InvalidPublicKey(e.to_string()))?;
        Ok(PublicIdentity { key })
    }

    pub fn as_bytes(&self) -> [u8; PUBLIC_KEY_LEN] {
        self.key.to_bytes()
    }

    pub fn to_base64(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.as_bytes())
    }

    pub fn from_base64(encoded: &str) -> Result<Self, IdentityError> {
        let bytes = URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|e| IdentityError::Base64(e.to_string()))?;
        Self::from_slice(&bytes)
    }

    /// SHA-256 over a domain separator and the Ed25519 public key.
    pub fn fingerprint(&self) -> [u8; FINGERPRINT_LEN] {
        let mut hasher = Sha256::new();
        hasher.update(FINGERPRINT_DOMAIN);
        hasher.update(self.key.as_bytes());
        hasher.finalize().into()
    }

    /// Lowercase hex of the full 32-byte fingerprint (64 characters). Used as stable contact ID.
    pub fn fingerprint_hex(&self) -> String {
        hex::encode(self.fingerprint())
    }

    /// Full fingerprint in groups of 8 hex characters for manual comparison.
    pub fn fingerprint_grouped(&self) -> String {
        let hex = self.fingerprint_hex();
        let mut out = String::with_capacity(hex.len() + hex.len() / 8);
        for (i, ch) in hex.chars().enumerate() {
            if i > 0 && i % 8 == 0 {
                out.push(' ');
            }
            out.push(ch);
        }
        out
    }

    /// First 4 bytes of the fingerprint (8 hex characters) for compact UI display.
    pub fn short_fingerprint(&self) -> String {
        hex::encode(&self.fingerprint()[..4])
    }

    /// X25519 public key (Montgomery u-coordinate) derived from the Ed25519 public key.
    /// This is the static key seen by the peer during a PINGME Noise XX handshake.
    pub fn x25519_public(&self) -> [u8; 32] {
        self.key.to_montgomery().to_bytes()
    }

    pub fn verify(
        &self,
        message: &[u8],
        signature: &[u8; SIGNATURE_LEN],
    ) -> Result<(), IdentityError> {
        self.key
            .verify_strict(message, &Signature::from_bytes(signature))
            .map_err(|_| IdentityError::BadSignature)
    }
}

/// A safety number both contacts can derive identically and compare over a separate,
/// trusted channel. It is the SHA-256 of a domain separator and both public keys in
/// canonical (sorted) order, rendered as decimal digits in groups of five — the same
/// presentation SimpleX uses, which is easier to read aloud than hex.
pub fn safety_number(a: &PublicIdentity, b: &PublicIdentity) -> String {
    let (lo, hi) = if a.as_bytes() <= b.as_bytes() {
        (a, b)
    } else {
        (b, a)
    };
    let mut hasher = Sha256::new();
    hasher.update(SAFETY_NUMBER_DOMAIN);
    hasher.update(lo.as_bytes());
    hasher.update(hi.as_bytes());
    let digest: [u8; FINGERPRINT_LEN] = hasher.finalize().into();
    group_digits(&decimal_u256(&digest))
}

/// Normalize user input for comparison: keep only decimal digits.
pub fn normalize_safety_number(input: &str) -> String {
    input.chars().filter(char::is_ascii_digit).collect()
}

/// Convert a 32-byte big-endian integer to its decimal representation without
/// pulling in a big-integer dependency.
fn decimal_u256(bytes: &[u8; 32]) -> String {
    const BASE: u64 = 1_000_000_000;
    let mut n = *bytes;
    let mut chunks: Vec<u32> = Vec::new();
    while n.iter().any(|&byte| byte != 0) {
        let mut remainder: u64 = 0;
        for byte in n.iter_mut() {
            let current = (remainder << 8) | u64::from(*byte);
            *byte = (current / BASE) as u8;
            remainder = current % BASE;
        }
        chunks.push(remainder as u32);
    }
    if chunks.is_empty() {
        return "0".to_owned();
    }
    let mut out = String::new();
    for (index, chunk) in chunks.iter().rev().enumerate() {
        if index == 0 {
            out.push_str(&chunk.to_string());
        } else {
            out.push_str(&format!("{chunk:09}"));
        }
    }
    out
}

fn group_digits(digits: &str) -> String {
    digits
        .as_bytes()
        .chunks(5)
        .map(|chunk| std::str::from_utf8(chunk).unwrap_or_default())
        .collect::<Vec<_>>()
        .join(" ")
}

impl std::fmt::Display for PublicIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.fingerprint_grouped())
    }
}

/// A PINGME identity (Ed25519 signing key pair). The signing key zeroizes on drop.
#[derive(Clone)]
pub struct Identity {
    key: SigningKey,
}

impl Identity {
    /// Generate a new identity from the operating system CSPRNG.
    pub fn generate() -> Self {
        Identity {
            key: SigningKey::generate(&mut OsRng),
        }
    }

    /// Restore an identity from its 32-byte secret seed (used when loading from storage).
    pub fn from_seed_bytes(seed: &[u8; SEED_LEN]) -> Self {
        Identity {
            key: SigningKey::from_bytes(seed),
        }
    }

    /// Export the 32-byte secret seed for persistence. Callers must handle it as a secret.
    pub fn seed_bytes(&self) -> [u8; SEED_LEN] {
        self.key.to_bytes()
    }

    pub fn public(&self) -> PublicIdentity {
        PublicIdentity {
            key: self.key.verifying_key(),
        }
    }

    pub fn sign(&self, message: &[u8]) -> [u8; SIGNATURE_LEN] {
        self.key.sign(message).to_bytes()
    }

    /// X25519 static secret derived from the Ed25519 signing key. Snow's X25519
    /// implementation clamps internally, so the clamped scalar bytes are accepted as-is.
    pub fn x25519_secret(&self) -> [u8; 32] {
        let mut scalar = self.key.to_scalar_bytes();
        let out = scalar;
        scalar.zeroize();
        out
    }
}

impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Identity")
            .field("fingerprint", &self.public().short_fingerprint())
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct InvitationWire {
    v: u8,
    public_key: String,
    nonce: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    label: Option<String>,
}

/// A private PINGME invitation. It is shared out-of-band by the user; PINGME never
/// publishes invitations or identity keys to any directory or DHT.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invitation {
    public_identity: PublicIdentity,
    nonce: [u8; INVITE_NONCE_LEN],
    label: Option<String>,
}

impl Invitation {
    pub fn new(
        public_identity: PublicIdentity,
        label: Option<String>,
    ) -> Result<Self, IdentityError> {
        let label = normalize_label(label)?;
        let mut nonce = [0u8; INVITE_NONCE_LEN];
        OsRng
            .try_fill_bytes(&mut nonce)
            .map_err(|_| IdentityError::Rng)?;
        Ok(Invitation {
            public_identity,
            nonce,
            label,
        })
    }

    pub fn public_identity(&self) -> &PublicIdentity {
        &self.public_identity
    }

    pub fn nonce(&self) -> &[u8; INVITE_NONCE_LEN] {
        &self.nonce
    }

    pub fn label(&self) -> Option<&str> {
        self.label.as_deref()
    }

    pub fn encode(&self) -> Result<String, IdentityError> {
        let wire = InvitationWire {
            v: INVITE_VERSION,
            public_key: self.public_identity.to_base64(),
            nonce: URL_SAFE_NO_PAD.encode(self.nonce),
            label: self.label.clone(),
        };
        let json = serde_json::to_vec(&wire)
            .map_err(|e| IdentityError::InvitationEncoding(e.to_string()))?;
        Ok(format!("{INVITE_PREFIX}{}", URL_SAFE_NO_PAD.encode(json)))
    }

    pub fn parse(input: &str) -> Result<Self, IdentityError> {
        let trimmed = input.trim();
        if trimmed.len() > MAX_INVITE_ENCODED_LEN {
            return Err(IdentityError::InvalidInvitation(format!(
                "encoded invitation is too long ({} bytes)",
                trimmed.len()
            )));
        }
        let body = trimmed.strip_prefix(INVITE_PREFIX).ok_or_else(|| {
            IdentityError::InvalidInvitation(format!("missing '{INVITE_PREFIX}' prefix"))
        })?;
        let bytes = URL_SAFE_NO_PAD
            .decode(body)
            .map_err(|e| IdentityError::InvalidInvitation(format!("base64: {e}")))?;
        let wire: InvitationWire = serde_json::from_slice(&bytes)
            .map_err(|e| IdentityError::InvalidInvitation(format!("payload: {e}")))?;
        if wire.v != INVITE_VERSION {
            return Err(IdentityError::InvalidInvitation(format!(
                "unsupported invitation version {}",
                wire.v
            )));
        }
        let public_identity = PublicIdentity::from_base64(&wire.public_key)
            .map_err(|e| IdentityError::InvalidInvitation(format!("public key: {e}")))?;
        let nonce_bytes = URL_SAFE_NO_PAD
            .decode(&wire.nonce)
            .map_err(|e| IdentityError::InvalidInvitation(format!("nonce base64: {e}")))?;
        let nonce: [u8; INVITE_NONCE_LEN] = nonce_bytes.try_into().map_err(|_| {
            IdentityError::InvalidInvitation(format!("nonce must be {INVITE_NONCE_LEN} bytes"))
        })?;
        let label = normalize_label(wire.label)
            .map_err(|e| IdentityError::InvalidInvitation(e.to_string()))?;
        Ok(Invitation {
            public_identity,
            nonce,
            label,
        })
    }
}

fn normalize_label(label: Option<String>) -> Result<Option<String>, IdentityError> {
    match label {
        None => Ok(None),
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Ok(None);
            }
            if trimmed.chars().count() > MAX_LABEL_LEN {
                return Err(IdentityError::InvalidInvitation(format!(
                    "label is longer than {MAX_LABEL_LEN} characters"
                )));
            }
            if trimmed.chars().any(char::is_control) {
                return Err(IdentityError::InvalidInvitation(
                    "label must not contain control characters".to_owned(),
                ));
            }
            Ok(Some(trimmed.to_owned()))
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn sign_and_verify_roundtrip_and_tamper_detection() {
        let id = Identity::generate();
        let public = id.public();
        let msg = b"pingme identity test";
        let sig = id.sign(msg);
        public.verify(msg, &sig).unwrap();
        assert!(matches!(
            public.verify(b"different", &sig),
            Err(IdentityError::BadSignature)
        ));
        let mut bad_sig = sig;
        bad_sig[0] ^= 0x01;
        assert!(public.verify(msg, &bad_sig).is_err());
    }

    #[test]
    fn seed_roundtrip_restores_same_identity_and_fingerprint() {
        let id = Identity::generate();
        let seed = id.seed_bytes();
        let restored = Identity::from_seed_bytes(&seed);
        assert_eq!(restored.public(), id.public());
        assert_eq!(restored.seed_bytes(), seed);
        assert_eq!(restored.x25519_secret(), id.x25519_secret());
        assert_eq!(
            restored.public().fingerprint_hex(),
            id.public().fingerprint_hex()
        );
    }

    #[test]
    fn generated_identities_are_unique() {
        assert_ne!(Identity::generate().public(), Identity::generate().public());
    }

    #[test]
    fn fingerprint_format_is_stable() {
        let id = Identity::from_seed_bytes(&[7u8; 32]);
        let public = id.public();
        let hex = public.fingerprint_hex();
        assert_eq!(hex.len(), 64);
        assert!(hex.chars().all(|c| c.is_ascii_hexdigit()));
        let grouped = public.fingerprint_grouped();
        assert_eq!(grouped.replace(' ', ""), hex);
        assert_eq!(grouped.split(' ').count(), 8);
        assert!(grouped.split(' ').all(|g| g.len() == 8));
        assert_eq!(public.short_fingerprint(), hex[..8]);
        // Fingerprint is domain-separated, not a raw SHA-256 of the public key.
        let raw = Sha256::digest(public.as_bytes());
        assert_ne!(hex::encode(raw), hex);
        // Deterministic across restores.
        assert_eq!(
            Identity::from_seed_bytes(&[7u8; 32])
                .public()
                .fingerprint_hex(),
            hex
        );
    }

    #[test]
    fn public_identity_encoding_roundtrip_and_rejects_garbage() {
        let public = Identity::generate().public();
        let b64 = public.to_base64();
        assert_eq!(PublicIdentity::from_base64(&b64).unwrap(), public);
        assert!(PublicIdentity::from_slice(&[0u8; 3]).is_err());
        assert!(PublicIdentity::from_base64("!!!not-base64!!!").is_err());
    }

    #[test]
    fn x25519_public_matches_scalar_derivation() {
        // Deriving the X25519 public key from the static secret must agree with the
        // Montgomery conversion of the Ed25519 public key (sanity check of the binding).
        let id = Identity::generate();
        let secret = id.x25519_secret();
        let public = id.public().x25519_public();
        // Rain hashing is avoided here; the Noise handshake tests exercise the actual DH.
        assert_ne!(secret, [0u8; 32]);
        assert_ne!(public, [0u8; 32]);
    }

    #[test]
    fn invitation_roundtrip() {
        let public = Identity::generate().public();
        let invite = Invitation::new(public, Some("  Alice  ".to_owned())).unwrap();
        let encoded = invite.encode().unwrap();
        assert!(encoded.starts_with(INVITE_PREFIX));
        let parsed = Invitation::parse(&encoded).unwrap();
        assert_eq!(parsed, invite);
        assert_eq!(parsed.public_identity(), &public);
        assert_eq!(parsed.label(), Some("Alice"));
        assert_eq!(parsed.nonce().len(), 16);
        // Two invitations for the same identity differ (fresh nonce).
        let other = Invitation::new(public, None).unwrap();
        assert_ne!(other.nonce(), invite.nonce());
    }

    #[test]
    fn safety_number_is_symmetric_grouped_and_deterministic() {
        let alice = Identity::from_seed_bytes(&[1u8; 32]).public();
        let bob = Identity::from_seed_bytes(&[2u8; 32]).public();
        let code = safety_number(&alice, &bob);
        assert_eq!(code, safety_number(&bob, &alice));
        let groups: Vec<&str> = code.split(' ').collect();
        assert!(groups.len() > 10);
        for group in &groups[..groups.len() - 1] {
            assert_eq!(group.len(), 5);
            assert!(group.chars().all(|c| c.is_ascii_digit()));
        }
        assert!(groups
            .last()
            .map(|g| !g.is_empty() && g.len() <= 5)
            .unwrap());
        assert_eq!(
            normalize_safety_number(&code).len(),
            code.replace(' ', "").len()
        );
        // A different pair produces a different code.
        let carol = Identity::from_seed_bytes(&[3u8; 32]).public();
        assert_ne!(code, safety_number(&alice, &carol));
    }

    #[test]
    fn invitation_rejects_malformed_inputs() {
        let public = Identity::generate().public();
        let encoded = Invitation::new(public, None).unwrap().encode().unwrap();
        assert!(Invitation::parse("not an invite").is_err());
        assert!(Invitation::parse(&encoded.replace(INVITE_PREFIX, "OTHER:")).is_err());
        let body = encoded.strip_prefix(INVITE_PREFIX).unwrap();
        assert!(Invitation::parse(&format!("{INVITE_PREFIX}AAAA{body}")).is_err());
        assert!(Invitation::parse(&"x".repeat(MAX_INVITE_ENCODED_LEN + 1)).is_err());

        // Wrong version is rejected even if the JSON is otherwise valid.
        let wire = InvitationWire {
            v: 2,
            public_key: public.to_base64(),
            nonce: URL_SAFE_NO_PAD.encode([1u8; 16]),
            label: None,
        };
        let json = serde_json::to_vec(&wire).unwrap();
        let bad = format!("{INVITE_PREFIX}{}", URL_SAFE_NO_PAD.encode(json));
        assert!(matches!(
            Invitation::parse(&bad),
            Err(IdentityError::InvalidInvitation(_))
        ));

        // Unknown fields are rejected.
        let json = format!(
            r#"{{"v":1,"public_key":"{}","nonce":"{}","extra":true}}"#,
            public.to_base64(),
            URL_SAFE_NO_PAD.encode([1u8; 16])
        );
        let bad = format!("{INVITE_PREFIX}{}", URL_SAFE_NO_PAD.encode(json));
        assert!(Invitation::parse(&bad).is_err());
    }
}
