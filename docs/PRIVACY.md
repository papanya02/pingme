# Privacy (Phase 1 facts only)

- No network connections, listeners, background services, telemetry or analytics.
- Default network policy is `maximum-privacy`; `direct-p2p` requires an explicit opt-in flag.
- Policy is recorded in `config.toml` but not enforced yet, because no transport exists.
- Diagnostics contain no paths, keys, identities or addresses.
- No anonymity claim is made. Tor/I2P are not implemented, and the threat model is not written yet.
