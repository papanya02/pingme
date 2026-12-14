//! PINGME network manager: a real libp2p node with a PINGME end-to-end session layer.
//!
//! # Transport stack (direct mode only)
//!
//! * libp2p `Swarm` over TCP (`libp2p-tcp`), upgraded with libp2p Noise
//!   (`libp2p-noise`) and multiplexed with Yamux (`libp2p-yamux`), built through
//!   `libp2p::SwarmBuilder` with tokio.
//! * `libp2p-identify` for peer metadata.
//! * `libp2p-request-response` JSON codec on protocol `/pingme/1`.
//!
//! The direct transport is only ever started when
//! `pingme_transport::ensure_direct_libp2p_allowed` accepts the configured policy
//! (`network_mode = direct-p2p` **and** `direct_p2p_opt_in = true`). Nothing here
//! silently falls back from Tor/I2P/Maximum Privacy to a direct connection.
//!
//! # End-to-end session protocol (on top of libp2p)
//!
//! libp2p Noise protects each hop; PINGME additionally runs its own Noise XX handshake
//! using the vendored Snow crate (`pingme-crypto`) between PINGME identities:
//!
//! 1. Initiator -> responder: `Handshake { msg1 }`; responder replies `Handshake { msg2 }`.
//!    The initiator verifies that the responder's Noise static key matches the X25519 key
//!    derived from the expected contact's Ed25519 identity.
//! 2. Initiator -> responder: `Handshake { msg3 }` carrying the initiator's signed
//!    `IdentityProof`; responder verifies it, installs the session and replies
//!    `Ready { identity }`.
//! 3. Initiator -> responder: `Secure { ciphertext(SecureFrame::Message) }`.
//!    The responder verifies the sender fingerprint, invokes the persistence handler,
//!    and replies `Secure { ciphertext(SecureFrame::Ack) }`.
//!
//! The initiator treats a message as delivered only when it decrypts a matching `Ack`.
//!
//! The libp2p key pair is generated randomly per process and is deliberately **not**
//! derived from the PINGME identity, so the libp2p `PeerId` is independent of the
//! long-term PINGME identity.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use futures::StreamExt;
use libp2p::request_response::{self, json, ProtocolSupport};
use libp2p::swarm::{NetworkBehaviour, SwarmEvent};
use libp2p::{
    identify, identity::Keypair, noise, tcp, yamux, Multiaddr, PeerId, StreamProtocol, Swarm,
    SwarmBuilder,
};
use pingme_config::NetworkMode;
use pingme_crypto::{CryptoError, Handshake, IdentityProof, SecureSession};
use pingme_identity::{Identity, PublicIdentity};
use pingme_messaging::{
    decode_data, encode_data, validate_message_fields, MessagingError, SecureFrame, WireRequest,
    WireResponse, PROTOCOL_NAME,
};
use pingme_transport::TransportError;
use tokio::sync::{mpsc, oneshot};

/// Maximum accepted JSON wire payload (request or response), in bytes.
pub const MAX_WIRE_BYTES: usize = 128 * 1024;
/// Per-request timeout for the request-response protocol.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Upper bound on half-finished inbound handshakes kept in memory.
pub const MAX_PENDING_HANDSHAKES: usize = 64;
/// Stop answering a transport peer after this many failed handshakes or decryptions.
/// The counter is in memory only and is cleared when the connection closes.
pub const MAX_AUTH_FAILURES: u32 = 10;
/// Identify protocol version string.
const IDENTIFY_PROTOCOL: &str = "/pingme/1";

#[derive(Debug, thiserror::Error)]
pub enum NetworkError {
    #[error("network policy: {0}")]
    Transport(#[from] TransportError),
    #[error("failed to build libp2p node: {0}")]
    Build(String),
    #[error("libp2p error: {0}")]
    Libp2p(String),
    #[error("cryptographic error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("messaging error: {0}")]
    Messaging(#[from] MessagingError),
    #[error("peer rejected the message: {0}")]
    Rejected(String),
    #[error("protocol violation: {0}")]
    Protocol(String),
    #[error("the network task stopped unexpectedly")]
    TaskStopped,
    #[error("invalid peer id: {0}")]
    InvalidPeerId(String),
    #[error("invalid multiaddr: {0}")]
    InvalidMultiaddr(String),
}

/// Parse a libp2p `PeerId` from its textual form.
pub fn parse_peer_id(text: &str) -> Result<PeerId, NetworkError> {
    text.trim()
        .parse()
        .map_err(|e| NetworkError::InvalidPeerId(format!("{e}")))
}

/// Parse a libp2p multiaddress such as `/ip4/127.0.0.1/tcp/4001`.
pub fn parse_multiaddr(text: &str) -> Result<Multiaddr, NetworkError> {
    text.trim()
        .parse()
        .map_err(|e| NetworkError::InvalidMultiaddr(format!("{e}")))
}

/// Format a listen address with the node's `/p2p/<peer-id>` suffix.
pub fn format_listen_addr(addr: &Multiaddr, peer_id: PeerId) -> String {
    format!("{addr}/p2p/{peer_id}")
}

/// A decrypted incoming message handed to the persistence callback **before** it is
/// acknowledged. If the callback returns an error, no acknowledgement is sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncomingMessage {
    pub id: String,
    /// SHA-256 fingerprint (hex) of the authenticated sender identity.
    pub sender_fingerprint: String,
    pub body: String,
    pub created_at: u64,
}

/// Persistence/validation callback invoked for every authenticated incoming message.
/// It runs inside the network task, synchronously (keep it short, e.g. a SQLite write).
pub type IncomingHandler = Arc<dyn Fn(IncomingMessage) -> Result<(), String> + Send + Sync>;

/// Configuration for starting a node.
pub struct NodeConfig {
    /// The local PINGME identity (Ed25519); independent from libp2p keys.
    pub identity: Identity,
    /// Configured network privacy mode.
    pub mode: NetworkMode,
    /// Whether the user explicitly opted in to direct connections.
    pub direct_p2p_opt_in: bool,
    /// Callback that persists/validates incoming messages before acknowledgement.
    pub handler: IncomingHandler,
}

/// Acknowledgement for a delivered message (returned only after the peer persisted it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ack {
    pub message_id: String,
}

/// An outgoing message to deliver to a contact at a libp2p peer.
pub struct SendRequest {
    pub peer: PeerId,
    /// Optional dial address. Required unless the peer is already connected.
    pub addr: Option<Multiaddr>,
    /// The expected contact identity (Ed25519 public key). Pinned in the handshake.
    pub contact: PublicIdentity,
    pub message_id: String,
    pub body: String,
    pub created_at: u64,
}

enum Command {
    Listen {
        addr: Multiaddr,
        reply: oneshot::Sender<Result<Multiaddr, NetworkError>>,
    },
    Send {
        // Boxed so the channel message stays small (`SendRequest` is ~368 bytes).
        request: Box<SendRequest>,
        reply: oneshot::Sender<Result<Ack, NetworkError>>,
    },
}

/// Handle to a running PINGME libp2p node. Dropping it stops the network task.
pub struct Node {
    peer_id: PeerId,
    cmd_tx: mpsc::Sender<Command>,
}

#[derive(NetworkBehaviour)]
struct Behaviour {
    pingme: json::Behaviour<WireRequest, WireResponse>,
    identify: identify::Behaviour,
}

struct SessionEntry {
    session: SecureSession,
    identity: PublicIdentity,
}

struct PendingSend {
    request: SendRequest,
    reply: oneshot::Sender<Result<Ack, NetworkError>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    /// Sent handshake message 1; awaiting message 2.
    HandshakeMsg1,
    /// Sent handshake message 3 + identity proof; awaiting `Ready`.
    HandshakeMsg3,
    /// Sent the encrypted message frame; awaiting the encrypted acknowledgement.
    SecureSent,
}

struct OutboundOp {
    request: SendRequest,
    reply: oneshot::Sender<Result<Ack, NetworkError>>,
    stage: Stage,
    request_id: Option<request_response::OutboundRequestId>,
    handshake: Option<Handshake>,
}

struct NodeState {
    identity: Identity,
    handler: IncomingHandler,
    sessions: HashMap<PeerId, SessionEntry>,
    inbound_pending: HashMap<PeerId, Handshake>,
    auth_failures: HashMap<PeerId, u32>,
    outbound: Option<OutboundOp>,
    queue: VecDeque<PendingSend>,
    pending_listen: Option<oneshot::Sender<Result<Multiaddr, NetworkError>>>,
}

impl Node {
    /// Start a libp2p node. Fails with [`NetworkError::Transport`] unless the configured
    /// policy explicitly permits the direct libp2p transport.
    pub async fn start(config: NodeConfig) -> Result<Self, NetworkError> {
        // Policy is enforced before any socket is opened.
        pingme_transport::ensure_direct_libp2p_allowed(config.mode, config.direct_p2p_opt_in)?;

        // Ephemeral libp2p identity, independent of the PINGME Ed25519 identity.
        let keypair = Keypair::generate_ed25519();
        let peer_id = keypair.public().to_peer_id();

        let mut swarm = SwarmBuilder::with_existing_identity(keypair)
            .with_tokio()
            .with_tcp(
                tcp::Config::default(),
                noise::Config::new,
                yamux::Config::default,
            )
            .map_err(|e| NetworkError::Build(e.to_string()))?
            .with_behaviour(|key| {
                let pingme = request_response::Behaviour::with_codec(
                    json::codec::Codec::<WireRequest, WireResponse>::default()
                        .set_request_size_maximum(MAX_WIRE_BYTES as u64)
                        .set_response_size_maximum(MAX_WIRE_BYTES as u64),
                    [(StreamProtocol::new(PROTOCOL_NAME), ProtocolSupport::Full)],
                    request_response::Config::default().with_request_timeout(REQUEST_TIMEOUT),
                );
                let identify = identify::Behaviour::new(identify::Config::new(
                    IDENTIFY_PROTOCOL.to_owned(),
                    key.public(),
                ));
                Behaviour { pingme, identify }
            })
            // `with_behaviour` only fails with `Infallible` (the constructor returns a
            // behaviour, not a `Result`), so this cannot fail at runtime.
            .unwrap_or_else(|infallible| match infallible {})
            .with_swarm_config(|cfg| cfg.with_idle_connection_timeout(Duration::from_secs(300)))
            .build();

        // The listen address is registered when `Node::listen` is called.
        let _ = swarm.behaviour_mut();

        let (cmd_tx, cmd_rx) = mpsc::channel(16);
        let state = NodeState {
            identity: config.identity,
            handler: config.handler,
            sessions: HashMap::new(),
            inbound_pending: HashMap::new(),
            auth_failures: HashMap::new(),
            outbound: None,
            queue: VecDeque::new(),
            pending_listen: None,
        };
        tokio::spawn(run(swarm, state, cmd_rx));
        Ok(Node { peer_id, cmd_tx })
    }

    /// The node's libp2p `PeerId` (independent of the PINGME identity fingerprint).
    pub fn peer_id(&self) -> PeerId {
        self.peer_id
    }

    /// Start listening on `addr` and return the concrete bound address (for port 0 the
    /// operating system picks a port and that actual address is returned).
    pub async fn listen(&self, addr: Multiaddr) -> Result<Multiaddr, NetworkError> {
        let (reply, response) = oneshot::channel();
        self.cmd_tx
            .send(Command::Listen { addr, reply })
            .await
            .map_err(|_| NetworkError::TaskStopped)?;
        response.await.map_err(|_| NetworkError::TaskStopped)?
    }

    /// Deliver a message to a contact and wait for its explicit acknowledgement.
    /// Returns `Ok(Ack)` only after the recipient confirmed persistence.
    pub async fn send_message(&self, request: SendRequest) -> Result<Ack, NetworkError> {
        let (reply, response) = oneshot::channel();
        self.cmd_tx
            .send(Command::Send {
                request: Box::new(request),
                reply,
            })
            .await
            .map_err(|_| NetworkError::TaskStopped)?;
        response.await.map_err(|_| NetworkError::TaskStopped)?
    }
}

async fn run(
    mut swarm: Swarm<Behaviour>,
    mut state: NodeState,
    mut cmd_rx: mpsc::Receiver<Command>,
) {
    loop {
        tokio::select! {
            event = swarm.select_next_some() => handle_swarm_event(&mut swarm, &mut state, event),
            command = cmd_rx.recv() => match command {
                Some(command) => handle_command(&mut swarm, &mut state, command),
                None => break,
            }
        }
    }
}

fn error_response(code: &str) -> WireResponse {
    WireResponse::Error {
        code: code.to_owned(),
    }
}

fn handle_command(swarm: &mut Swarm<Behaviour>, state: &mut NodeState, command: Command) {
    match command {
        Command::Listen { addr, reply } => match swarm.listen_on(addr) {
            Ok(_listener_id) => state.pending_listen = Some(reply),
            Err(e) => {
                let _ = reply.send(Err(NetworkError::Libp2p(format!("listen failed: {e}"))));
            }
        },
        Command::Send { request, reply } => {
            state.queue.push_back(PendingSend {
                request: *request,
                reply,
            });
            start_next_send(swarm, state);
        }
    }
}

fn handle_swarm_event(
    swarm: &mut Swarm<Behaviour>,
    state: &mut NodeState,
    event: SwarmEvent<BehaviourEvent>,
) {
    match event {
        SwarmEvent::NewListenAddr { address, .. } => {
            if let Some(reply) = state.pending_listen.take() {
                let _ = reply.send(Ok(address));
            }
        }
        SwarmEvent::ConnectionClosed { peer_id, .. } => {
            state.inbound_pending.remove(&peer_id);
            state.auth_failures.remove(&peer_id);
        }
        SwarmEvent::Behaviour(BehaviourEvent::Pingme(event)) => match event {
            request_response::Event::Message { peer, message, .. } => match message {
                request_response::Message::Request {
                    request, channel, ..
                } => {
                    let response = handle_inbound_request(state, peer, request);
                    let _ = swarm
                        .behaviour_mut()
                        .pingme
                        .send_response(channel, response);
                }
                request_response::Message::Response {
                    request_id,
                    response,
                } => handle_response(swarm, state, request_id, response),
            },
            request_response::Event::OutboundFailure {
                peer,
                request_id,
                error,
                ..
            } => {
                let matches = state
                    .outbound
                    .as_ref()
                    .is_some_and(|op| op.request.peer == peer && op.request_id == Some(request_id));
                if matches {
                    fail_outbound(
                        swarm,
                        state,
                        NetworkError::Libp2p(format!("outbound request failed: {error}")),
                    );
                }
            }
            request_response::Event::InboundFailure { peer, .. } => {
                state.inbound_pending.remove(&peer);
            }
            request_response::Event::ResponseSent { .. } => {}
        },
        _ => {}
    }
}

// ---------------------------------------------------------------------------
// Inbound request handling
// ---------------------------------------------------------------------------

fn handle_inbound_request(
    state: &mut NodeState,
    peer: PeerId,
    request: WireRequest,
) -> WireResponse {
    if state.auth_failures.get(&peer).copied().unwrap_or(0) >= MAX_AUTH_FAILURES {
        return error_response("too_many_failures");
    }
    let response = match request {
        WireRequest::Handshake { data } => handle_inbound_handshake(state, peer, &data),
        WireRequest::Secure { data } => handle_inbound_secure(state, peer, &data),
    };
    match &response {
        WireResponse::Error { code } if code != "busy" => {
            let failures = state.auth_failures.entry(peer).or_insert(0);
            *failures = failures.saturating_add(1);
        }
        WireResponse::Error { .. } => {}
        _ => {
            state.auth_failures.remove(&peer);
        }
    }
    response
}

fn handle_inbound_handshake(state: &mut NodeState, peer: PeerId, data: &str) -> WireResponse {
    let bytes = match decode_data(data) {
        Ok(bytes) => bytes,
        Err(_) => return error_response("bad_encoding"),
    };

    // If a half-finished handshake exists, this is probably message 3. If it does not
    // parse as message 3 (for example an initiator retrying after a timeout), fall back
    // to treating the payload as a fresh message 1.
    if let Some(mut handshake) = state.inbound_pending.remove(&peer) {
        if let Ok(payload) = handshake.read_message(&bytes) {
            return finish_inbound_handshake(state, peer, handshake, &payload);
        }
    }
    start_inbound_handshake(state, peer, &bytes)
}

/// First handshake request from a peer: Noise XX message 1 -> reply message 2.
fn start_inbound_handshake(state: &mut NodeState, peer: PeerId, bytes: &[u8]) -> WireResponse {
    if state.inbound_pending.len() >= MAX_PENDING_HANDSHAKES {
        return error_response("busy");
    }
    let mut handshake = match Handshake::new_responder(&state.identity) {
        Ok(h) => h,
        Err(_) => return error_response("handshake_failed"),
    };
    if handshake.read_message(bytes).is_err() {
        return error_response("handshake_failed");
    }
    let message2 = match handshake.write_message(&[]) {
        Ok(m) => m,
        Err(_) => return error_response("handshake_failed"),
    };
    state.inbound_pending.insert(peer, handshake);
    WireResponse::Handshake {
        data: encode_data(&message2),
    }
}

/// Second handshake request: message 3 with the initiator's identity proof.
fn finish_inbound_handshake(
    state: &mut NodeState,
    peer: PeerId,
    mut handshake: Handshake,
    payload: &[u8],
) -> WireResponse {
    let proof: IdentityProof = match serde_json::from_slice(payload) {
        Ok(proof) => proof,
        Err(_) => return error_response("handshake_failed"),
    };
    let identity = match handshake.verify_initiator(&proof) {
        Ok(identity) => identity,
        Err(_) => return error_response("identity_verification_failed"),
    };
    if let Some(existing) = state.sessions.get(&peer) {
        if existing.identity != identity {
            return error_response("identity_conflict");
        }
    }
    let session = match handshake.into_session() {
        Ok(session) => session,
        Err(_) => return error_response("handshake_failed"),
    };
    state
        .sessions
        .insert(peer, SessionEntry { session, identity });
    // Tell the initiator *our* identity so it can pin it against the expected contact.
    // (`identity` above is the initiator's identity proven by the handshake.)
    WireResponse::Ready {
        identity: state.identity.public().to_base64(),
    }
}

fn handle_inbound_secure(state: &mut NodeState, peer: PeerId, data: &str) -> WireResponse {
    let Some(entry) = state.sessions.get_mut(&peer) else {
        return error_response("no_session");
    };
    let frame = match decode_frame(entry, data) {
        Ok(frame) => frame,
        Err(_) => return error_response("decrypt_failed"),
    };
    let authenticated_sender = entry.identity.fingerprint_hex();
    match frame {
        SecureFrame::Message {
            id,
            sender,
            body,
            created_at,
        } => {
            // The sender claimed in the frame must be the identity authenticated by Noise.
            if sender != authenticated_sender {
                return error_response("sender_mismatch");
            }
            if validate_message_fields(&id, &sender, &body, created_at).is_err() {
                return error_response("invalid_message");
            }
            let incoming = IncomingMessage {
                id: id.clone(),
                sender_fingerprint: sender,
                body,
                created_at,
            };
            // Persist/validate *before* acknowledging. Handler error => no ack.
            match (state.handler)(incoming) {
                Ok(()) => {
                    let Some(entry) = state.sessions.get_mut(&peer) else {
                        return error_response("no_session");
                    };
                    let ack = SecureFrame::Ack { message_id: id };
                    match encode_frame(entry, &ack) {
                        Ok(data) => WireResponse::Secure { data },
                        Err(_) => error_response("encrypt_failed"),
                    }
                }
                Err(code) => error_response(&sanitize_error_code(&code)),
            }
        }
        _ => error_response("unexpected_frame"),
    }
}

/// Error codes returned to peers are short ASCII identifiers, never free-form text.
fn sanitize_error_code(code: &str) -> String {
    let cleaned: String = code
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .take(32)
        .collect();
    if cleaned.is_empty() {
        "rejected".to_owned()
    } else {
        cleaned
    }
}

fn encode_frame(entry: &mut SessionEntry, frame: &SecureFrame) -> Result<String, NetworkError> {
    let plaintext = frame.to_bytes()?;
    let ciphertext = entry.session.encrypt(&plaintext)?;
    Ok(encode_data(&ciphertext))
}

fn decode_frame(entry: &mut SessionEntry, data: &str) -> Result<SecureFrame, NetworkError> {
    let ciphertext = decode_data(data)?;
    let plaintext = entry.session.decrypt(&ciphertext)?;
    Ok(SecureFrame::from_bytes(&plaintext)?)
}

// ---------------------------------------------------------------------------
// Outbound delivery state machine
// ---------------------------------------------------------------------------

fn message_frame(identity: &Identity, request: &SendRequest) -> SecureFrame {
    SecureFrame::Message {
        id: request.message_id.clone(),
        sender: identity.public().fingerprint_hex(),
        body: request.body.clone(),
        created_at: request.created_at,
    }
}

fn send_request(
    swarm: &mut Swarm<Behaviour>,
    request: &SendRequest,
    wire: WireRequest,
) -> request_response::OutboundRequestId {
    let addresses = match &request.addr {
        Some(addr) => vec![addr.clone()],
        None => Vec::new(),
    };
    swarm
        .behaviour_mut()
        .pingme
        .send_request_with_addresses(&request.peer, wire, addresses)
}

fn start_next_send(swarm: &mut Swarm<Behaviour>, state: &mut NodeState) {
    while state.outbound.is_none() {
        let Some(PendingSend { request, reply }) = state.queue.pop_front() else {
            return;
        };
        let frame = message_frame(&state.identity, &request);
        match begin_send(swarm, state, &request, &frame) {
            Ok((stage, request_id, handshake)) => {
                state.outbound = Some(OutboundOp {
                    request,
                    reply,
                    stage,
                    request_id: Some(request_id),
                    handshake,
                });
                return;
            }
            Err(e) => {
                let _ = reply.send(Err(e));
            }
        }
    }
}

type SendStart = (
    Stage,
    request_response::OutboundRequestId,
    Option<Handshake>,
);

fn begin_send(
    swarm: &mut Swarm<Behaviour>,
    state: &mut NodeState,
    request: &SendRequest,
    frame: &SecureFrame,
) -> Result<SendStart, NetworkError> {
    let peer = request.peer;

    // If a session exists for this libp2p peer it must belong to the expected contact.
    if let Some(entry) = state.sessions.get(&peer) {
        if entry.identity != request.contact {
            return Err(NetworkError::Protocol(
                "this libp2p peer is already bound to a different PINGME identity".to_owned(),
            ));
        }
    }
    if let Some(entry) = state.sessions.get_mut(&peer) {
        let data = encode_frame(entry, frame)?;
        let request_id = send_request(swarm, request, WireRequest::Secure { data });
        return Ok((Stage::SecureSent, request_id, None));
    }

    // No session yet: start a Noise XX handshake as initiator.
    let mut handshake = Handshake::new_initiator(&state.identity, &request.contact)?;
    let message1 = handshake.write_message(&[])?;
    let request_id = send_request(
        swarm,
        request,
        WireRequest::Handshake {
            data: encode_data(&message1),
        },
    );
    Ok((Stage::HandshakeMsg1, request_id, Some(handshake)))
}

/// Initiator received handshake message 2: verify the responder (done by
/// `read_message`), sign the identity proof bound to both static keys, and produce
/// message 3.
fn advance_handshake_msg1(
    op: &mut OutboundOp,
    identity: &Identity,
    data: &str,
) -> Result<Vec<u8>, NetworkError> {
    let bytes = decode_data(data)?;
    let handshake = op
        .handshake
        .as_mut()
        .ok_or_else(|| NetworkError::Protocol("missing initiator handshake state".to_owned()))?;
    handshake.read_message(&bytes)?;
    let responder_x25519 = handshake.remote_static_x25519().ok_or_else(|| {
        NetworkError::Protocol("handshake message 2 did not reveal the responder key".to_owned())
    })?;
    let proof = IdentityProof::create(identity, &responder_x25519);
    let payload = serde_json::to_vec(&proof).map_err(|e| NetworkError::Protocol(e.to_string()))?;
    Ok(handshake.write_message(&payload)?)
}

/// Initiator received `Ready`: check the responder identity and activate the session.
fn finish_handshake(
    op: &mut OutboundOp,
    responder_identity_base64: &str,
) -> Result<(SecureSession, PublicIdentity), NetworkError> {
    let responder_identity = PublicIdentity::from_base64(responder_identity_base64)
        .map_err(|e| NetworkError::Protocol(format!("invalid responder identity: {e}")))?;
    if responder_identity != op.request.contact {
        return Err(CryptoError::PeerIdentityMismatch.into());
    }
    let handshake = op
        .handshake
        .take()
        .ok_or_else(|| NetworkError::Protocol("missing initiator handshake state".to_owned()))?;
    if let Some(remote) = handshake.remote_static_x25519() {
        if remote != responder_identity.x25519_public() {
            return Err(CryptoError::PeerIdentityMismatch.into());
        }
    }
    let session = handshake.into_session()?;
    Ok((session, responder_identity))
}

fn unexpected_response(expected: &str, response: &WireResponse) -> NetworkError {
    match response {
        WireResponse::Error { code } => NetworkError::Rejected(format!(
            "peer returned error '{code}' (expected {expected})"
        )),
        _ => NetworkError::Protocol(format!("expected {expected} from peer")),
    }
}

fn handle_response(
    swarm: &mut Swarm<Behaviour>,
    state: &mut NodeState,
    request_id: request_response::OutboundRequestId,
    response: WireResponse,
) {
    let Some(mut op) = state.outbound.take() else {
        return;
    };
    if op.request_id != Some(request_id) {
        state.outbound = Some(op);
        return;
    }
    let peer = op.request.peer;

    match op.stage {
        Stage::HandshakeMsg1 => match response {
            WireResponse::Handshake { data } => {
                match advance_handshake_msg1(&mut op, &state.identity, &data) {
                    Ok(message3) => {
                        let wire = WireRequest::Handshake {
                            data: encode_data(&message3),
                        };
                        let new_id = send_request(swarm, &op.request, wire);
                        op.stage = Stage::HandshakeMsg3;
                        op.request_id = Some(new_id);
                        state.outbound = Some(op);
                    }
                    Err(e) => {
                        let _ = op.reply.send(Err(e));
                        start_next_send(swarm, state);
                    }
                }
            }
            other => {
                let _ = op
                    .reply
                    .send(Err(unexpected_response("handshake message 2", &other)));
                start_next_send(swarm, state);
            }
        },
        Stage::HandshakeMsg3 => match response {
            WireResponse::Ready { identity } => match finish_handshake(&mut op, &identity) {
                Ok((session, responder_identity)) => {
                    state.sessions.insert(
                        peer,
                        SessionEntry {
                            session,
                            identity: responder_identity,
                        },
                    );
                    let frame = message_frame(&state.identity, &op.request);
                    let encoded = match state.sessions.get_mut(&peer) {
                        Some(entry) => encode_frame(entry, &frame),
                        None => Err(NetworkError::Protocol("session disappeared".to_owned())),
                    };
                    match encoded {
                        Ok(data) => {
                            let new_id =
                                send_request(swarm, &op.request, WireRequest::Secure { data });
                            op.stage = Stage::SecureSent;
                            op.request_id = Some(new_id);
                            state.outbound = Some(op);
                        }
                        Err(e) => {
                            let _ = op.reply.send(Err(e));
                            start_next_send(swarm, state);
                        }
                    }
                }
                Err(e) => {
                    let _ = op.reply.send(Err(e));
                    start_next_send(swarm, state);
                }
            },
            other => {
                let _ = op.reply.send(Err(unexpected_response("ready", &other)));
                start_next_send(swarm, state);
            }
        },
        Stage::SecureSent => match response {
            WireResponse::Secure { data } => {
                let decoded = match state.sessions.get_mut(&peer) {
                    Some(entry) if entry.identity == op.request.contact => {
                        decode_frame(entry, &data)
                    }
                    Some(_) => Err(NetworkError::Protocol(
                        "session identity changed".to_owned(),
                    )),
                    None => Err(NetworkError::Protocol("no session for response".to_owned())),
                };
                let outcome = match decoded {
                    Ok(SecureFrame::Ack { message_id }) if message_id == op.request.message_id => {
                        Ok(Ack { message_id })
                    }
                    Ok(SecureFrame::Ack { .. }) => Err(NetworkError::Protocol(
                        "acknowledgement was for a different message".to_owned(),
                    )),
                    Ok(SecureFrame::Error { code }) => Err(NetworkError::Rejected(code)),
                    Ok(_) => Err(NetworkError::Protocol(
                        "unexpected frame type in acknowledgement".to_owned(),
                    )),
                    Err(e) => Err(e),
                };
                match outcome {
                    Ok(ack) => {
                        let _ = op.reply.send(Ok(ack));
                        start_next_send(swarm, state);
                    }
                    Err(e) => {
                        let _ = op.reply.send(Err(e));
                        start_next_send(swarm, state);
                    }
                }
            }
            other => {
                let _ = op
                    .reply
                    .send(Err(unexpected_response("secure response", &other)));
                start_next_send(swarm, state);
            }
        },
    }
}

fn fail_outbound(swarm: &mut Swarm<Behaviour>, state: &mut NodeState, error: NetworkError) {
    if let Some(op) = state.outbound.take() {
        let _ = op.reply.send(Err(error));
    }
    start_next_send(swarm, state);
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use tokio::time::timeout;

    fn direct_config(identity: Identity, received: Arc<Mutex<Vec<IncomingMessage>>>) -> NodeConfig {
        NodeConfig {
            identity,
            mode: NetworkMode::DirectP2p,
            direct_p2p_opt_in: true,
            handler: Arc::new(move |message| {
                received
                    .lock()
                    .map_err(|_| "lock".to_owned())?
                    .push(message);
                Ok(())
            }),
        }
    }

    fn send_request(
        peer: PeerId,
        addr: Option<Multiaddr>,
        contact: PublicIdentity,
        id: &str,
        body: &str,
    ) -> SendRequest {
        SendRequest {
            peer,
            addr,
            contact,
            message_id: id.to_owned(),
            body: body.to_owned(),
            created_at: 1_700_000_000,
        }
    }

    async fn listen_local(node: &Node) -> Multiaddr {
        timeout(
            Duration::from_secs(10),
            node.listen("/ip4/127.0.0.1/tcp/0".parse().unwrap()),
        )
        .await
        .unwrap()
        .unwrap()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn two_nodes_exchange_authenticated_encrypted_messages() {
        let alice = Identity::generate();
        let bob = Identity::generate();
        let bob_received = Arc::new(Mutex::new(Vec::new()));
        let bob_node = Node::start(direct_config(bob.clone(), Arc::clone(&bob_received)))
            .await
            .unwrap();
        let bob_addr = listen_local(&bob_node).await;

        let alice_received = Arc::new(Mutex::new(Vec::new()));
        let alice_node = Node::start(direct_config(alice.clone(), Arc::clone(&alice_received)))
            .await
            .unwrap();

        // 1) First message: full Noise XX handshake + identity proof + encrypted frame + ack.
        let first_id = pingme_messaging::new_message_id().unwrap();
        let ack = timeout(
            Duration::from_secs(30),
            alice_node.send_message(send_request(
                bob_node.peer_id(),
                Some(bob_addr.clone()),
                bob.public(),
                &first_id,
                "hello over libp2p + snow",
            )),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(ack.message_id, first_id);

        let received = bob_received.lock().unwrap().clone();
        assert_eq!(received.len(), 1);
        assert_eq!(received[0].id, first_id);
        assert_eq!(received[0].body, "hello over libp2p + snow");
        assert_eq!(
            received[0].sender_fingerprint,
            alice.public().fingerprint_hex()
        );

        // 2) Second message: reuses the established end-to-end session.
        let second_id = pingme_messaging::new_message_id().unwrap();
        let ack2 = timeout(
            Duration::from_secs(20),
            alice_node.send_message(send_request(
                bob_node.peer_id(),
                None,
                bob.public(),
                &second_id,
                "second message",
            )),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(ack2.message_id, second_id);
        let received = bob_received.lock().unwrap().clone();
        assert_eq!(received.len(), 2);
        assert_eq!(received[1].body, "second message");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn initiator_rejects_a_responder_with_the_wrong_identity() {
        let alice = Identity::generate();
        let bob = Identity::generate();
        let mallory = Identity::generate();
        let bob_received = Arc::new(Mutex::new(Vec::new()));
        let bob_node = Node::start(direct_config(bob, Arc::clone(&bob_received)))
            .await
            .unwrap();
        let bob_addr = listen_local(&bob_node).await;
        let alice_node = Node::start(direct_config(alice, Arc::new(Mutex::new(Vec::new()))))
            .await
            .unwrap();

        // Alice pins Mallory's identity, but Bob answers at the dialed address.
        let result = timeout(
            Duration::from_secs(30),
            alice_node.send_message(send_request(
                bob_node.peer_id(),
                Some(bob_addr),
                mallory.public(),
                &pingme_messaging::new_message_id().unwrap(),
                "must not be delivered",
            )),
        )
        .await
        .unwrap();
        assert!(result.is_err(), "handshake must fail on identity mismatch");
        // The responder never received an application message.
        assert!(bob_received.lock().unwrap().is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn responder_rejection_prevents_acknowledgement() {
        let alice = Identity::generate();
        let bob = Identity::generate();
        // Bob's handler refuses every message (e.g. unknown/unaccepted contact).
        let bob_node = Node::start(NodeConfig {
            identity: bob.clone(),
            mode: NetworkMode::DirectP2p,
            direct_p2p_opt_in: true,
            handler: Arc::new(|_| Err("unknown_contact".to_owned())),
        })
        .await
        .unwrap();
        let bob_addr = listen_local(&bob_node).await;
        let alice_node = Node::start(direct_config(alice, Arc::new(Mutex::new(Vec::new()))))
            .await
            .unwrap();
        let result = timeout(
            Duration::from_secs(30),
            alice_node.send_message(send_request(
                bob_node.peer_id(),
                Some(bob_addr),
                bob.public(),
                &pingme_messaging::new_message_id().unwrap(),
                "rejected",
            )),
        )
        .await
        .unwrap();
        assert!(matches!(result, Err(NetworkError::Rejected(_))));
    }

    #[tokio::test]
    async fn direct_transport_is_refused_unless_direct_p2p_is_opted_in() {
        let cases = [
            (NetworkMode::MaximumPrivacy, false),
            (NetworkMode::MaximumPrivacy, true),
            (NetworkMode::TorOnly, false),
            (NetworkMode::TorOnly, true),
            (NetworkMode::I2pOnly, false),
            (NetworkMode::I2pOnly, true),
            (NetworkMode::TorAndI2p, false),
            (NetworkMode::TorAndI2p, true),
            (NetworkMode::DirectP2p, false),
        ];
        for (mode, opt_in) in cases {
            let result = Node::start(NodeConfig {
                identity: Identity::generate(),
                mode,
                direct_p2p_opt_in: opt_in,
                handler: Arc::new(|_| Ok(())),
            })
            .await;
            assert!(
                matches!(result, Err(NetworkError::Transport(_))),
                "mode {mode} opt_in={opt_in} must be refused"
            );
        }
    }

    #[test]
    fn repeated_auth_failures_are_capped_per_peer() {
        let peer = Keypair::generate_ed25519().public().to_peer_id();
        let mut state = NodeState {
            identity: Identity::generate(),
            handler: Arc::new(|_: IncomingMessage| Ok(())),
            sessions: HashMap::new(),
            inbound_pending: HashMap::new(),
            auth_failures: HashMap::new(),
            outbound: None,
            queue: VecDeque::new(),
            pending_listen: None,
        };
        let bad = || WireRequest::Secure {
            data: "not-a-frame".to_owned(),
        };
        for _ in 0..MAX_AUTH_FAILURES {
            let response = handle_inbound_request(&mut state, peer, bad());
            assert!(matches!(response, WireResponse::Error { .. }));
        }
        let response = handle_inbound_request(&mut state, peer, bad());
        assert!(
            matches!(&response, WireResponse::Error { code } if code == "too_many_failures"),
            "peer must be cut off after {MAX_AUTH_FAILURES} failures"
        );

        // A valid handshake step from another peer does not inherit the failure count.
        let good_peer = Keypair::generate_ed25519().public().to_peer_id();
        let expected = Identity::generate().public();
        let mut initiator = Handshake::new_initiator(&Identity::generate(), &expected).unwrap();
        let message1 = initiator.write_message(&[]).unwrap();
        let response = handle_inbound_request(
            &mut state,
            good_peer,
            WireRequest::Handshake {
                data: encode_data(&message1),
            },
        );
        assert!(matches!(response, WireResponse::Handshake { .. }));
        assert!(!state.auth_failures.contains_key(&good_peer));
    }
}
