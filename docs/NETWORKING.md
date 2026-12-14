# Networking

## Transport policy

`pingme-transport` maps the configured privacy mode to an explicit plan:

| Mode | Transport plan |
|---|---|
| `direct-p2p` + `direct_p2p_opt_in = true` | direct libp2p (TCP + Noise + Yamux) |
| `direct-p2p` without opt-in | error `DirectWithoutOptIn` |
| `maximum-privacy` | error: Tor/I2P adapters not implemented; no direct fallback |
| `tor-only` | error: Arti adapter not implemented; no direct fallback |
| `i2p-only` | error: Emissary adapter not implemented; no direct fallback |
| `tor-and-i2p` | error: both adapters not implemented; no direct fallback |

The check runs before any listener or dialer is created. Direct mode reveals the user's IP
address to the peer and is therefore opt-in only.

## libp2p stack

- TCP (`libp2p-tcp`)
- transport Noise (`libp2p-noise`) with a fresh Ed25519 libp2p key per process
- Yamux (`libp2p-yamux`)
- Identify (`libp2p-identify`)
- request-response with the JSON codec (`libp2p-request-response`)

Protocol ID: `/pingme/1`. Maximum JSON payload: 128 KiB per direction; request timeout:
30 seconds.

The libp2p PeerId is derived from an ephemeral transport key and is **not** the PINGME
identity. Contacts pin the PINGME Ed25519 identity; the PeerId is only an address.

## Wire types

```text
WireRequest  = { "t": "handshake", "data": "<base64url noise bytes>" }
             | { "t": "secure",    "data": "<base64url ciphertext>" }

WireResponse = { "t": "handshake", "data": "<base64url noise bytes>" }   // msg 2
             | { "t": "ready", "identity": "<base64url ed25519 public key>" }
             | { "t": "secure",    "data": "<base64url ciphertext>" }
             | { "t": "error",     "code": "<short ascii code>" }

SecureFrame  = { "t": "message", "id": "<32 hex>", "sender": "<64 hex fingerprint>",
                 "body": "...", "created_at": <u64> }
             | { "t": "ack", "message_id": "<32 hex>" }
             | { "t": "error", "code": "<short ascii code>" }
```

All JSON uses `deny_unknown_fields`; unknown fields and unknown variants are rejected.
Error codes are short ASCII identifiers and never contain message content.

## Session flow

```text
Initiator (Alice)                                     Responder (Bob)
-----------------                                     ---------------
Handshake{msg1}  ----------------------------------->
                                                      verify msg1, build responder
                 <-----------------------------------  Handshake{msg2}
read msg2, require Bob's Noise static key
== X25519(Ed25519_Bob), require PeerId identity
build IdentityProof(Alice, Bob_x25519), msg3
Handshake{msg3}  ----------------------------------->
                                                      read msg3, verify Ed25519 proof
                                                      and static-key binding
                 <-----------------------------------  Ready{Bob identity}
verify Ready identity == pinned contact
Secure{enc(Message)}  ------------------------------>
                                                      decrypt, validate sender
                                                      fingerprint, persist BEFORE ack
                 <-----------------------------------  Secure{enc(Ack)}
decrypt ack, require ack.message_id == sent id
mark delivered
```

Subsequent messages reuse the established session (one Snow transport state per peer per
process). The responder discards half-finished handshakes when the connection closes and
caps them at 64.

## Delivery and failure semantics

- A message is persisted before transmission and only marked `delivered` after a matching,
  decryptable `Ack`.
- `sent` means “bytes were handed to the transport”; it is never shown as delivered.
- A timeout or transport error is retried automatically up to five attempts with a short
  delay; a rejected response, malformed ack or identity mismatch fails the attempt without
  being retried. A message that is not delivered stays `queued` (or becomes `failed` when
  attempts are exhausted) and is never displayed as delivered.
- Incoming messages are deduplicated by message ID in SQLite (`ON CONFLICT DO NOTHING`).
  Duplicates are acknowledged without creating a second row.
- The receiver rejects messages from senders that are not an accepted contact
  (`unknown_contact` / `contact_not_accepted`) and returns no ack.

## Addressing

`pingme listen` prints:

```
PeerId      : 12D3KooW...
Listening on: /ip4/0.0.0.0/tcp/54321/p2p/12D3KooW...
```

Peers must exchange their dialable address out-of-band alongside PINGME invitations. There
is no rendezvous, relay, DHT or automatic discovery in this build. The address bound to
`0.0.0.0` is not directly dialable; advertise the machine's reachable IP and the actual
port.

## What is not hidden

- The direct transport exposes IP addresses and connection timing to the peer and to the
  network path.
- Message sizes and timing are visible on the wire; bodies are encrypted.
- The libp2p Identify exchange reveals the libp2p protocol version and agent version.
- There is no cover traffic, padding, batching or traffic-analysis defence.
