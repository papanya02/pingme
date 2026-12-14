# Privacy

PINGME is designed not to need a service provider, but this build makes no anonymity claim.

## What this build does

- Stores identity, contacts and messages locally in SQLite; no telemetry, analytics or
  crash reporting.
- Creates invitations locally and shares them only through the user's chosen channel.
- Uses end-to-end Noise XX encryption between PINGME identities.
- Lets both sides compare the same safety number out-of-band and marks contacts as
  verified or unverified.
- Starts networking only in `direct-p2p` mode with explicit opt-in.
- Refuses to start when an anonymizing mode is selected, because Tor and I2P adapters are
  not implemented. There is no silent direct fallback.
- Optionally encrypts the identity seed and message bodies at rest (`pingme lock on`) with
  a passphrase-derived Argon2id key and XChaCha20-Poly1305.
- Exposes libp2p PeerIds and listen addresses so users can exchange them out-of-band. These
  are transport identifiers, not identities.

## What this build does not do

- It does not hide IP addresses. `direct-p2p` reveals them to the peer and the network.
- It does not encrypt metadata (contact names, timestamps, delivery states) or the SQLite
  file as a whole, even when `pingme lock on` is enabled.
- It does not pad, batch or delay traffic.
- It does not provide plausible deniability, disappearing messages or secure deletion.
- It does not hide the fact that PINGME is running or that a peer is online.
- It does not use a DHT, rendezvous server, relay or push service.

## Network modes

The default is `maximum-privacy`. In this build, `maximum-privacy`, `tor-only`, `i2p-only`
and `tor-and-i2p` cannot start networking; the CLI/TUI prints the reason. Users who
explicitly want direct connections must run:

```bash
pingme net direct
```

(which asks you to type `yes`, or use `--yes` / `pingme net set direct-p2p --allow-direct`
in scripts). This is a deliberate, visible choice. See [THREAT_MODEL.md](THREAT_MODEL.md)
and [NETWORKING.md](NETWORKING.md).
