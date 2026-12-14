//! PINGME end-to-end encryption built on the vendored upstream **Snow** crate.
//!
//! # Protocol
//!
//! * Noise pattern: `Noise_XX_25519_ChaChaPoly_BLAKE2s`
//!   (mutual authentication, forward secrecy, identity hiding; XX is the standard
//!   pattern for unknown, mutually authenticating peers).
//! * Prologue: `pingme/noise-xx/v1` (binds the handshake to this protocol version).
//! * Static keys: X25519 keys derived deterministically from each party's Ed25519
//!   PINGME identity (see `pingme-identity`).
//!
//! # Identity binding
//!
//! * The **initiator** pins the responder's Ed25519 identity before dialing: after
//!   message 2 it requires the Noise remote static key to equal the X25519 key derived
//!   from the expected contact's Ed25519 public key. A mismatch aborts the handshake.
//! * The **responder** learns the initiator's X25519 static key from message 3, but an
//!   X25519 key cannot be reversed into an Ed25519 key. Message 3 therefore carries an
//!   [`IdentityProof`]: the initiator's Ed25519 public key and an Ed25519 signature over
//!   `pingme/identity-proof/v1 || initiator_x25519 || responder_x25519`. The responder
//!   checks the signature and that the X25519 key derived from the proven Ed25519 key
//!   equals the Noise remote static key.
//!
//! After the handshake, [`SecureSession`] encrypts/decrypts application messages with
//! Snow's transport state (ChaCha20-Poly1305, BLAKE2s, per-direction nonces).

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use pingme_identity::{Identity, IdentityError, PublicIdentity, SIGNATURE_LEN};
use serde::{Deserialize, Serialize};
use snow::{Builder, HandshakeState, TransportState};

/// Noise pattern used for every PINGME end-to-end session.
pub const NOISE_PATTERN: &str = "Noise_XX_25519_ChaChaPoly_BLAKE2s";
/// Handshake prologue (domain separation for this protocol revision).
pub const PROTOCOL_PROLOGUE: &[u8] = b"pingme/noise-xx/v1";
/// Maximum size of a single Noise handshake or transport message (spec limit 65535).
pub const MAX_NOISE_MESSAGE: usize = 65_535;
/// Domain separator for the Ed25519 identity proof carried in handshake message 3.
pub const IDENTITY_PROOF_DOMAIN: &[u8] = b"pingme/identity-proof/v1";

#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    #[error("noise protocol error: {0}")]
    Noise(String),
    #[error("identity error: {0}")]
    Identity(#[from] IdentityError),
    #[error("peer presented an identity that does not match the expected contact")]
    PeerIdentityMismatch,
    #[error("handshake is not finished")]
    HandshakeNotFinished,
    #[error("peer identity has not been verified yet")]
    PeerNotVerified,
    #[error("message is too large ({size} bytes; the Noise limit is {MAX_NOISE_MESSAGE} bytes)")]
    MessageTooLarge { size: usize },
    #[error("invalid identity proof: {0}")]
    InvalidProof(String),
}

fn noise_err(err: snow::Error) -> CryptoError {
    CryptoError::Noise(err.to_string())
}

/// Signed proof of an initiator's Ed25519 identity, carried in Noise XX message 3.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityProof {
    /// Base64url (no padding) of the 32-byte Ed25519 public key.
    public_key: String,
    /// Base64url (no padding) of the 64-byte Ed25519 signature.
    signature: String,
}

fn identity_proof_message(initiator_x25519: &[u8; 32], responder_x25519: &[u8; 32]) -> Vec<u8> {
    let mut message = Vec::with_capacity(IDENTITY_PROOF_DOMAIN.len() + 64);
    message.extend_from_slice(IDENTITY_PROOF_DOMAIN);
    message.extend_from_slice(initiator_x25519);
    message.extend_from_slice(responder_x25519);
    message
}

impl IdentityProof {
    /// Create a proof for the initiator identity, bound to both parties' X25519 keys.
    pub fn create(identity: &Identity, responder_x25519: &[u8; 32]) -> Self {
        let public_identity = identity.public();
        let message = identity_proof_message(&public_identity.x25519_public(), responder_x25519);
        let signature = identity.sign(&message);
        IdentityProof {
            public_key: URL_SAFE_NO_PAD.encode(public_identity.as_bytes()),
            signature: URL_SAFE_NO_PAD.encode(signature),
        }
    }

    /// Verify the proof and return the proven Ed25519 identity.
    /// `responder_x25519` is the verifier's own X25519 static public key.
    pub fn verify(&self, responder_x25519: &[u8; 32]) -> Result<PublicIdentity, CryptoError> {
        let public_bytes = URL_SAFE_NO_PAD
            .decode(&self.public_key)
            .map_err(|e| CryptoError::InvalidProof(format!("public key base64: {e}")))?;
        let public = PublicIdentity::from_slice(&public_bytes)?;
        let signature_bytes = URL_SAFE_NO_PAD
            .decode(&self.signature)
            .map_err(|e| CryptoError::InvalidProof(format!("signature base64: {e}")))?;
        let signature: [u8; SIGNATURE_LEN] = signature_bytes.try_into().map_err(|_| {
            CryptoError::InvalidProof("signature must be exactly 64 bytes".to_owned())
        })?;
        let message = identity_proof_message(&public.x25519_public(), responder_x25519);
        public
            .verify(&message, &signature)
            .map_err(|e| CryptoError::InvalidProof(e.to_string()))?;
        Ok(public)
    }
}

/// One end of a Noise XX handshake.
///
/// Message order:
/// * initiator: `write` (msg1) -> `read` (msg2) -> `write` (msg3, carries [`IdentityProof`])
/// * responder: `read` (msg1) -> `write` (msg2) -> `read` (msg3) -> [`Handshake::verify_initiator`]
pub struct Handshake {
    state: HandshakeState,
    local_x25519_public: [u8; 32],
    /// Expected remote static key (initiator only, pinned from the contact's Ed25519 key).
    expected_peer: Option<[u8; 32]>,
    /// Remote static key learned during the handshake.
    remote_static: Option<[u8; 32]>,
    /// Proven peer Ed25519 identity, set only after successful verification.
    peer_identity: Option<PublicIdentity>,
    verified: bool,
    finished: bool,
}

impl Handshake {
    /// Start a handshake as initiator to a known contact. The responder's identity is
    /// pinned by `expected_peer`; any other responder key aborts the handshake.
    pub fn new_initiator(
        identity: &Identity,
        expected_peer: &PublicIdentity,
    ) -> Result<Self, CryptoError> {
        let secret = identity.x25519_secret();
        let params = NOISE_PATTERN
            .parse()
            .map_err(|e: snow::Error| noise_err(e))?;
        let state = Builder::new(params)
            .local_private_key(&secret)
            .map_err(noise_err)?
            .prologue(PROTOCOL_PROLOGUE)
            .map_err(noise_err)?
            .build_initiator()
            .map_err(noise_err)?;
        Ok(Handshake {
            state,
            local_x25519_public: identity.public().x25519_public(),
            expected_peer: Some(expected_peer.x25519_public()),
            remote_static: None,
            peer_identity: Some(*expected_peer),
            verified: false,
            finished: false,
        })
    }

    /// Start a handshake as responder. The initiator's identity is verified from the
    /// [`IdentityProof`] in message 3 via [`Handshake::verify_initiator`].
    pub fn new_responder(identity: &Identity) -> Result<Self, CryptoError> {
        let secret = identity.x25519_secret();
        let params = NOISE_PATTERN
            .parse()
            .map_err(|e: snow::Error| noise_err(e))?;
        let state = Builder::new(params)
            .local_private_key(&secret)
            .map_err(noise_err)?
            .prologue(PROTOCOL_PROLOGUE)
            .map_err(noise_err)?
            .build_responder()
            .map_err(noise_err)?;
        Ok(Handshake {
            state,
            local_x25519_public: identity.public().x25519_public(),
            expected_peer: None,
            remote_static: None,
            peer_identity: None,
            verified: false,
            finished: false,
        })
    }

    /// This party's X25519 static public key (the "responder key" in the proof message).
    pub fn local_x25519_public(&self) -> &[u8; 32] {
        &self.local_x25519_public
    }

    /// The remote party's X25519 static public key, once revealed by the handshake.
    pub fn remote_static_x25519(&self) -> Option<[u8; 32]> {
        self.remote_static
    }

    pub fn is_finished(&self) -> bool {
        self.finished
    }

    pub fn is_verified(&self) -> bool {
        self.verified
    }

    /// The verified peer identity, if authentication has completed.
    pub fn peer_identity(&self) -> Option<PublicIdentity> {
        if self.verified {
            self.peer_identity
        } else {
            None
        }
    }

    fn refresh(&mut self) -> Result<(), CryptoError> {
        if let Some(remote) = self.state.get_remote_static() {
            let remote: [u8; 32] = remote.try_into().map_err(|_| {
                CryptoError::Noise("remote static key has an unexpected length".to_owned())
            })?;
            match self.expected_peer {
                Some(expected) => {
                    if expected != remote {
                        return Err(CryptoError::PeerIdentityMismatch);
                    }
                    self.remote_static = Some(remote);
                    self.verified = true;
                }
                None => {
                    if let Some(previous) = self.remote_static {
                        if previous != remote {
                            return Err(CryptoError::PeerIdentityMismatch);
                        }
                    } else {
                        self.remote_static = Some(remote);
                    }
                }
            }
        }
        self.finished = self.state.is_handshake_finished();
        Ok(())
    }

    /// Write the next handshake message with the given payload.
    pub fn write_message(&mut self, payload: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if payload.len() > MAX_NOISE_MESSAGE {
            return Err(CryptoError::MessageTooLarge {
                size: payload.len(),
            });
        }
        let mut buffer = vec![0u8; MAX_NOISE_MESSAGE];
        let written = self
            .state
            .write_message(payload, &mut buffer)
            .map_err(noise_err)?;
        buffer.truncate(written);
        self.refresh()?;
        Ok(buffer)
    }

    /// Read the next handshake message and return its payload.
    /// Fails with [`CryptoError::PeerIdentityMismatch`] if the responder's static key
    /// does not match the pinned contact (initiator side).
    pub fn read_message(&mut self, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if message.len() > MAX_NOISE_MESSAGE {
            return Err(CryptoError::MessageTooLarge {
                size: message.len(),
            });
        }
        let mut payload = vec![0u8; message.len()];
        let read = self
            .state
            .read_message(message, &mut payload)
            .map_err(noise_err)?;
        payload.truncate(read);
        self.refresh()?;
        Ok(payload)
    }

    /// Responder only: authenticate the initiator using the proof from message 3.
    /// Requires the handshake to be finished (message 3 read) and the proof's Ed25519
    /// key to derive the Noise remote static X25519 key observed in the handshake.
    pub fn verify_initiator(
        &mut self,
        proof: &IdentityProof,
    ) -> Result<PublicIdentity, CryptoError> {
        if self.expected_peer.is_some() {
            return Err(CryptoError::InvalidProof(
                "verify_initiator is only valid on the responder side".to_owned(),
            ));
        }
        if !self.finished {
            return Err(CryptoError::HandshakeNotFinished);
        }
        let remote = self.remote_static.ok_or(CryptoError::PeerNotVerified)?;
        let identity = proof.verify(&self.local_x25519_public)?;
        if identity.x25519_public() != remote {
            return Err(CryptoError::PeerIdentityMismatch);
        }
        self.peer_identity = Some(identity);
        self.verified = true;
        Ok(identity)
    }

    /// Finish the handshake and return the transport-mode session.
    /// Requires both a finished handshake and a verified peer identity.
    pub fn into_session(self) -> Result<SecureSession, CryptoError> {
        let Handshake {
            state,
            remote_static,
            verified,
            finished,
            ..
        } = self;
        if !finished {
            return Err(CryptoError::HandshakeNotFinished);
        }
        if !verified {
            return Err(CryptoError::PeerNotVerified);
        }
        let remote_static = remote_static.ok_or(CryptoError::PeerNotVerified)?;
        let transport = state.into_transport_mode().map_err(noise_err)?;
        Ok(SecureSession {
            transport,
            remote_static,
        })
    }
}

/// An established Noise transport session for one peer. Messages are encrypted and
/// decrypted in order; replay, reordering, and tampering are rejected by Noise.
pub struct SecureSession {
    transport: TransportState,
    remote_static: [u8; 32],
}

impl SecureSession {
    pub fn remote_static_x25519(&self) -> &[u8; 32] {
        &self.remote_static
    }

    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if plaintext.len() + 16 > MAX_NOISE_MESSAGE {
            return Err(CryptoError::MessageTooLarge {
                size: plaintext.len(),
            });
        }
        let mut buffer = vec![0u8; plaintext.len() + 16];
        let written = self
            .transport
            .write_message(plaintext, &mut buffer)
            .map_err(noise_err)?;
        buffer.truncate(written);
        Ok(buffer)
    }

    pub fn decrypt(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if ciphertext.len() > MAX_NOISE_MESSAGE {
            return Err(CryptoError::MessageTooLarge {
                size: ciphertext.len(),
            });
        }
        let mut buffer = vec![0u8; ciphertext.len()];
        let read = self
            .transport
            .read_message(ciphertext, &mut buffer)
            .map_err(noise_err)?;
        buffer.truncate(read);
        Ok(buffer)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    struct Finished {
        initiator_session: SecureSession,
        responder_session: SecureSession,
        initiator: Identity,
        responder: Identity,
    }

    /// Run a complete honest XX handshake + identity proof between two identities.
    fn complete_handshake() -> Finished {
        let initiator = Identity::generate();
        let responder = Identity::generate();
        let mut hs_i = Handshake::new_initiator(&initiator, &responder.public()).unwrap();
        let mut hs_r = Handshake::new_responder(&responder).unwrap();

        let m1 = hs_i.write_message(&[]).unwrap();
        assert!(hs_r.read_message(&m1).unwrap().is_empty());
        assert!(!hs_r.is_finished());
        let m2 = hs_r.write_message(&[]).unwrap();
        assert!(hs_i.read_message(&m2).unwrap().is_empty());

        // Initiator pins the responder's expected static key.
        assert!(hs_i.is_verified());
        assert_eq!(
            hs_i.remote_static_x25519(),
            Some(responder.public().x25519_public())
        );
        assert_eq!(hs_i.peer_identity(), Some(responder.public()));

        let proof = IdentityProof::create(&initiator, &hs_i.remote_static_x25519().unwrap());
        let payload = serde_json::to_vec(&proof).unwrap();
        let m3 = hs_i.write_message(&payload).unwrap();
        assert!(hs_i.is_finished());
        let payload_r = hs_r.read_message(&m3).unwrap();
        assert!(hs_r.is_finished());
        assert!(!hs_r.is_verified());

        let received: IdentityProof = serde_json::from_slice(&payload_r).unwrap();
        let proven = hs_r.verify_initiator(&received).unwrap();
        assert_eq!(proven, initiator.public());
        assert_eq!(hs_r.peer_identity(), Some(initiator.public()));

        let initiator_session = hs_i.into_session().unwrap();
        let responder_session = hs_r.into_session().unwrap();
        Finished {
            initiator_session,
            responder_session,
            initiator,
            responder,
        }
    }

    #[test]
    fn noise_xx_handshake_and_bidirectional_transport() {
        let mut f = complete_handshake();
        assert_eq!(
            f.initiator_session.remote_static_x25519(),
            &f.responder.public().x25519_public()
        );
        assert_eq!(
            f.responder_session.remote_static_x25519(),
            &f.initiator.public().x25519_public()
        );

        let c1 = f.initiator_session.encrypt(b"hello bob").unwrap();
        assert_ne!(c1, b"hello bob");
        assert_eq!(f.responder_session.decrypt(&c1).unwrap(), b"hello bob");

        let c2 = f.responder_session.encrypt(b"hello alice").unwrap();
        assert_ne!(c2, b"hello alice");
        assert_eq!(f.initiator_session.decrypt(&c2).unwrap(), b"hello alice");

        // Several messages in sequence (nonce progression both directions).
        for i in 0..8u8 {
            let msg = [i; 64];
            let c = f.initiator_session.encrypt(&msg).unwrap();
            assert_eq!(f.responder_session.decrypt(&c).unwrap(), msg);
            let r = f.responder_session.encrypt(&msg).unwrap();
            assert_eq!(f.initiator_session.decrypt(&r).unwrap(), msg);
        }
    }

    #[test]
    fn tampered_ciphertext_is_rejected() {
        let mut f = complete_handshake();
        let mut c = f.initiator_session.encrypt(b"secret").unwrap();
        let last = c.len() - 1;
        c[last] ^= 0x01;
        assert!(f.responder_session.decrypt(&c).is_err());
    }

    #[test]
    fn initiator_rejects_responder_with_unexpected_identity() {
        let alice = Identity::generate();
        let bob = Identity::generate();
        let mallory = Identity::generate();
        // Alice expects Mallory, but Bob answers.
        let mut hs_i = Handshake::new_initiator(&alice, &mallory.public()).unwrap();
        let mut hs_r = Handshake::new_responder(&bob).unwrap();
        let m1 = hs_i.write_message(&[]).unwrap();
        hs_r.read_message(&m1).unwrap();
        let m2 = hs_r.write_message(&[]).unwrap();
        assert!(matches!(
            hs_i.read_message(&m2),
            Err(CryptoError::PeerIdentityMismatch)
        ));
        assert!(!hs_i.is_verified());
        assert!(matches!(
            hs_i.into_session(),
            Err(CryptoError::PeerNotVerified) | Err(CryptoError::HandshakeNotFinished)
        ));
    }

    #[test]
    fn responder_rejects_forged_initiator_proof() {
        let alice = Identity::generate();
        let bob = Identity::generate();
        let mallory = Identity::generate();
        let mut hs_i = Handshake::new_initiator(&alice, &bob.public()).unwrap();
        let mut hs_r = Handshake::new_responder(&bob).unwrap();
        let m1 = hs_i.write_message(&[]).unwrap();
        hs_r.read_message(&m1).unwrap();
        let m2 = hs_r.write_message(&[]).unwrap();
        hs_i.read_message(&m2).unwrap();
        // Mallory signs a proof with her own key while the Noise static key is Alice's.
        let forged = IdentityProof::create(&mallory, &hs_i.remote_static_x25519().unwrap());
        let m3 = hs_i
            .write_message(&serde_json::to_vec(&forged).unwrap())
            .unwrap();
        let payload = hs_r.read_message(&m3).unwrap();
        let received: IdentityProof = serde_json::from_slice(&payload).unwrap();
        assert!(matches!(
            hs_r.verify_initiator(&received),
            Err(CryptoError::PeerIdentityMismatch)
        ));
        assert!(!hs_r.is_verified());
        assert!(matches!(
            hs_r.into_session(),
            Err(CryptoError::PeerNotVerified)
        ));
    }

    #[test]
    fn responder_cannot_finish_session_before_verifying_initiator() {
        let alice = Identity::generate();
        let bob = Identity::generate();
        let mut hs_i = Handshake::new_initiator(&alice, &bob.public()).unwrap();
        let mut hs_r = Handshake::new_responder(&bob).unwrap();
        let m1 = hs_i.write_message(&[]).unwrap();
        hs_r.read_message(&m1).unwrap();
        let m2 = hs_r.write_message(&[]).unwrap();
        hs_i.read_message(&m2).unwrap();
        let proof = IdentityProof::create(&alice, &hs_i.remote_static_x25519().unwrap());
        let m3 = hs_i
            .write_message(&serde_json::to_vec(&proof).unwrap())
            .unwrap();
        hs_r.read_message(&m3).unwrap();
        assert!(hs_r.is_finished());
        assert!(matches!(
            hs_r.into_session(),
            Err(CryptoError::PeerNotVerified)
        ));
    }

    #[test]
    fn proof_is_bound_to_the_responder_key() {
        let alice = Identity::generate();
        let bob = Identity::generate();
        let other_key = Identity::generate().public().x25519_public();
        let proof = IdentityProof::create(&alice, &bob.public().x25519_public());
        // The proof was made for Bob's key, so it must not verify against another key.
        assert!(proof.verify(&other_key).is_err());
        assert_eq!(
            proof.verify(&bob.public().x25519_public()).unwrap(),
            alice.public()
        );
        // And the proven key must be bound to the Noise static key, checked by verify_initiator.
        let hs = Handshake::new_initiator(&alice, &bob.public()).unwrap();
        assert_eq!(hs.local_x25519_public(), &alice.public().x25519_public());
    }
}
