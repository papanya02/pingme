//! At-rest encryption primitives for PINGME storage.
//!
//! * Key derivation: Argon2id (64 MiB, 3 iterations, 1 lane) over the user's passphrase
//!   and a random 16-byte salt.
//! * Authenticated encryption: XChaCha20-Poly1305 with a fresh 24-byte nonce per value.
//! * Associated data: `pingme/at-rest/v1:<context>` binds a ciphertext to its purpose
//!   (identity seed vs. message body), so blobs cannot be swapped between roles.
//!
//! This protects the identity seed and message bodies stored on disk. It is not a
//! substitute for full-database encryption: metadata (contact names, timestamps,
//! delivery states) remains visible in SQLite. See `docs/SECURITY.md`.

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand_core::{OsRng, RngCore};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::StorageError;

pub const SALT_LEN: usize = 16;
pub const NONCE_LEN: usize = 24;
const KEY_LEN: usize = 32;
const AAD_PREFIX: &[u8] = b"pingme/at-rest/v1:";
/// Magic prefix for an encrypted identity seed stored as a BLOB.
pub const SEED_MAGIC: &[u8; 4] = b"PME1";
/// Text prefix for an encrypted value stored in a TEXT column.
pub const TEXT_PREFIX: &str = "enc:v1:";

/// Argon2id cost: 64 MiB memory, 3 iterations, 1 lane.
const ARGON_M_COST_KIB: u32 = 64 * 1024;
const ARGON_T_COST: u32 = 3;
const ARGON_P_COST: u32 = 1;

/// A symmetric key derived from the user's passphrase. Zeroized on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct EncryptionKey([u8; KEY_LEN]);

impl EncryptionKey {
    /// Derive a key from a passphrase and salt using Argon2id.
    pub fn derive(passphrase: &str, salt: &[u8; SALT_LEN]) -> Result<Self, StorageError> {
        let params = Params::new(ARGON_M_COST_KIB, ARGON_T_COST, ARGON_P_COST, Some(KEY_LEN))
            .map_err(|e| StorageError::Crypto(format!("invalid Argon2 parameters: {e}")))?;
        let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut key = [0u8; KEY_LEN];
        argon
            .hash_password_into(passphrase.as_bytes(), salt, &mut key)
            .map_err(|e| StorageError::Crypto(format!("key derivation failed: {e}")))?;
        Ok(EncryptionKey(key))
    }

    /// Encrypt `plaintext` bound to `context`. Output is `nonce || ciphertext`.
    pub fn seal(&self, context: &str, plaintext: &[u8]) -> Result<Vec<u8>, StorageError> {
        let cipher = XChaCha20Poly1305::new_from_slice(&self.0)
            .map_err(|_| StorageError::Crypto("invalid key length".to_owned()))?;
        let mut nonce = [0u8; NONCE_LEN];
        OsRng
            .try_fill_bytes(&mut nonce)
            .map_err(|_| StorageError::Crypto("random number generator failed".to_owned()))?;
        let aad = AadBuffer::new(context);
        let ciphertext = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad: aad.as_slice(),
                },
            )
            .map_err(|_| StorageError::Crypto("encryption failed".to_owned()))?;
        let mut out = Vec::with_capacity(NONCE_LEN + ciphertext.len());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    /// Decrypt `blob` (`nonce || ciphertext`) bound to `context`.
    pub fn open(&self, context: &str, blob: &[u8]) -> Result<Vec<u8>, StorageError> {
        if blob.len() < NONCE_LEN + 16 {
            return Err(StorageError::Corrupt(
                "encrypted value is truncated".to_owned(),
            ));
        }
        let cipher = XChaCha20Poly1305::new_from_slice(&self.0)
            .map_err(|_| StorageError::Crypto("invalid key length".to_owned()))?;
        let (nonce, ciphertext) = blob.split_at(NONCE_LEN);
        let aad = AadBuffer::new(context);
        cipher
            .decrypt(
                XNonce::from_slice(nonce),
                Payload {
                    msg: ciphertext,
                    aad: aad.as_slice(),
                },
            )
            .map_err(|_| StorageError::WrongPassphrase)
    }
}

/// Fixed-size associated-data buffer (prefix + context ≤ 64 bytes).
struct AadBuffer {
    bytes: [u8; 64],
    len: usize,
}

impl AadBuffer {
    fn new(context: &str) -> Self {
        let mut bytes = [0u8; 64];
        let prefix = AAD_PREFIX;
        let context_bytes = context.as_bytes();
        let context_len = context_bytes.len().min(64 - prefix.len());
        bytes[..prefix.len()].copy_from_slice(prefix);
        bytes[prefix.len()..prefix.len() + context_len]
            .copy_from_slice(&context_bytes[..context_len]);
        AadBuffer {
            bytes,
            len: prefix.len() + context_len,
        }
    }

    fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

/// Generate a random salt.
pub fn random_salt() -> Result<[u8; SALT_LEN], StorageError> {
    let mut salt = [0u8; SALT_LEN];
    OsRng
        .try_fill_bytes(&mut salt)
        .map_err(|_| StorageError::Crypto("random number generator failed".to_owned()))?;
    Ok(salt)
}
