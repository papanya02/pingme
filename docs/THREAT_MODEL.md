# Threat model

## Assets

- The Ed25519 identity secret seed (impersonation if stolen).
- Message bodies and contact list (confidentiality).
- Contact identities and fingerprints (social graph).
- IP addresses and connection timing of users.
- Delivery state and outbox contents.

## Adversaries considered

### 1. Passive network observer

Sees TCP connections, IP addresses, ports, timing, packet sizes and libp2p handshake
metadata. In direct mode, PINGME does **not** hide who talks to whom.

Mitigations: message bodies and PINGME frames are encrypted end-to-end; identities are not
sent in cleartext on the wire (XX pattern).

Not mitigated: traffic analysis, endpoint identification, correlation.

### 2. Active network attacker (MITM)

Can modify, drop, replay or reorder packets.

Mitigations: libp2p Noise authenticates the transport; PINGME Noise XX authenticates
long-term identities and binds them with an Ed25519 proof; tampering is rejected.

Residual risk: denial of service and traffic analysis.

### 3. Malicious peer

Has a valid identity and may have an invitation.

Mitigations: a peer must be an accepted contact before messages are stored; sender
fingerprint must match the Noise-authenticated identity; message size and format are
validated; duplicate IDs are ignored; a libp2p peer already bound to another PINGME identity
is refused.

Residual risk: a malicious accepted contact can send spam, lie about timestamps, or
withhold acknowledgements.

### 4. Server / relay operator

There is no server, relay, DHT or store-and-forward component in this build. Tor/I2P
adapters are not implemented, so no third-party anonymity operator exists yet.

### 5. Local attacker with file access

Can read the SQLite database, including contact metadata. With `pingme lock on`, the
identity seed and message bodies are sealed with a passphrase-derived key, so the attacker
cannot read them without the passphrase. Metadata (names, timestamps, delivery states,
addresses) remains visible, and an attacker who can observe the passphrase or a running
unlocked session can still read everything.

Mitigation: owner-only file permissions on Unix, the opt-in passphrase lock, and
full-disk encryption (outside PINGME). **Not sufficient** against malware, backups, sync
tools or an administrator.

### 6. Malicious local process / compromised endpoint

Out of scope. PINGME cannot protect a compromised machine.

### 7. Supply chain

Cargo dependencies are pinned in `Cargo.lock`; the vendored Snow tree is hash-verified
against its pinned upstream submodule by `scripts/verify-vendor.sh`. Upstream submodules
are pinned.

Residual risk: no reproducible-build verification, no dependency audit, no signature
verification of crates.io packages.

## Scenarios explicitly not protected

- Hiding that a user runs PINGME or is online.
- Hiding IP addresses in direct mode.
- Protecting against an adversary who can observe the whole network.
- Protecting messages after the endpoint is compromised.
- Forward secrecy across identity compromise (the long-term Ed25519 key is not rotated).
- Coercion/duress, deniability, or secure deletion.
- Group messaging metadata (groups are not implemented).

## Privacy modes

| Mode | Behaviour in this build |
|---|---|
| `maximum-privacy` | refuses to start networking: no anonymizing transport exists |
| `tor-only` | refuses: Arti adapter not implemented |
| `i2p-only` | refuses: Emissary adapter not implemented |
| `tor-and-i2p` | refuses: both adapters not implemented |
| `direct-p2p` | starts TCP/IP libp2p only with explicit opt-in; reveals IP |

There is no automatic fallback from an anonymizing mode to direct mode. This is enforced
and covered by tests in `pingme-transport` and `pingme-network`.
