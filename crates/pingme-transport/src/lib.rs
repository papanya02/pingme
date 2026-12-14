//! PINGME transport policy enforcement.
//!
//! The network privacy mode determines which transports may be used. This crate turns a
//! mode into an explicit transport plan and reports honestly which transports exist in
//! this build:
//!
//! * `direct-p2p` (with explicit `direct_p2p_opt_in`) -> the direct libp2p transport
//!   (TCP + Noise + Yamux). This is the only implemented transport in this release.
//! * `maximum-privacy`, `tor-only`, `i2p-only`, `tor-and-i2p` -> no transport is available
//!   yet, because the Arti (Tor) and Emissary (I2P) adapters are not implemented.
//!
//! The planner **never** returns the direct transport for any mode other than
//! `direct-p2p`, and never for `direct-p2p` without opt-in. There is no silent fallback:
//! if the selected privacy mode has no implemented transport, startup fails with a typed
//! error explaining why.

use pingme_config::{Config, NetworkMode};

/// Transports PINGME knows how to reason about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Transport {
    /// Direct libp2p transport: TCP + Noise + Yamux, PINGME E2E Noise XX on top.
    DirectLibp2p,
    /// Tor via an Arti adapter (not implemented in this build).
    Tor,
    /// I2P via an Emissary adapter or separate process (not implemented in this build).
    I2p,
}

impl Transport {
    pub fn as_str(self) -> &'static str {
        match self {
            Transport::DirectLibp2p => "direct-libp2p",
            Transport::Tor => "tor",
            Transport::I2p => "i2p",
        }
    }
}

/// Capability report for one transport in this build.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransportSupport {
    pub transport: Transport,
    pub implemented: bool,
    pub reason: &'static str,
}

pub const DIRECT_LIBP2P: TransportSupport = TransportSupport {
    transport: Transport::DirectLibp2p,
    implemented: true,
    reason: "libp2p TCP + Noise + Yamux; only with network_mode = direct-p2p and direct_p2p_opt_in = true",
};

pub const TOR: TransportSupport = TransportSupport {
    transport: Transport::Tor,
    implemented: false,
    reason: "Tor adapter (Arti) is not implemented in this build (Phase 6); no fallback to a direct connection",
};

pub const I2P: TransportSupport = TransportSupport {
    transport: Transport::I2p,
    implemented: false,
    reason: "I2P adapter (Emissary) is not implemented in this build (Phase 6); no fallback to a direct connection",
};

pub fn support(transport: Transport) -> TransportSupport {
    match transport {
        Transport::DirectLibp2p => DIRECT_LIBP2P,
        Transport::Tor => TOR,
        Transport::I2p => I2P,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TransportError {
    #[error("direct-p2p requires explicit opt-in (direct_p2p_opt_in = true); refusing to expose your IP address")]
    DirectWithoutOptIn,
    #[error("network mode '{mode}' has no implemented transport in this build ({detail}); refusing to fall back to a direct connection")]
    NoTransportAvailable {
        mode: NetworkMode,
        detail: &'static str,
    },
    #[error("network mode '{mode}' does not allow the direct libp2p transport; refusing to fall back to a direct connection")]
    DirectNotAllowed { mode: NetworkMode },
}

fn unavailable_detail(mode: NetworkMode) -> &'static str {
    match mode {
        NetworkMode::MaximumPrivacy => {
            "Maximum Privacy forbids direct connections, and the Tor and I2P adapters are not implemented"
        }
        NetworkMode::TorOnly => {
            "the Arti Tor adapter is not implemented; a direct connection is never substituted"
        }
        NetworkMode::I2pOnly => {
            "the Emissary I2P adapter is not implemented; a direct connection is never substituted"
        }
        NetworkMode::TorAndI2p => {
            "the Arti Tor and Emissary I2P adapters are not implemented; a direct connection is never substituted"
        }
        NetworkMode::DirectP2p => {
            "direct-p2p is permitted only with explicit opt-in"
        }
    }
}

/// Resolve the explicit transport plan for a network mode.
///
/// Returns the transports that may be started, in order. An empty plan is never
/// manufactured by substituting a direct transport: unavailable modes return an error.
pub fn plan_for(mode: NetworkMode, direct_opt_in: bool) -> Result<Vec<Transport>, TransportError> {
    match mode {
        NetworkMode::DirectP2p => {
            if !direct_opt_in {
                return Err(TransportError::DirectWithoutOptIn);
            }
            Ok(vec![Transport::DirectLibp2p])
        }
        other => Err(TransportError::NoTransportAvailable {
            mode: other,
            detail: unavailable_detail(other),
        }),
    }
}

/// Plan for a loaded configuration.
pub fn plan_for_config(config: &Config) -> Result<Vec<Transport>, TransportError> {
    plan_for(config.network_mode, config.direct_p2p_opt_in)
}

/// Guard used by the network manager before opening any direct libp2p listener or dialer.
/// Succeeds only for `direct-p2p` with explicit opt-in.
pub fn ensure_direct_libp2p_allowed(
    mode: NetworkMode,
    direct_opt_in: bool,
) -> Result<(), TransportError> {
    match mode {
        NetworkMode::DirectP2p if direct_opt_in => Ok(()),
        NetworkMode::DirectP2p => Err(TransportError::DirectWithoutOptIn),
        other => Err(TransportError::DirectNotAllowed { mode: other }),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn only_direct_p2p_with_opt_in_plans_the_direct_transport() {
        for mode in NetworkMode::ALL {
            for opt_in in [false, true] {
                let plan = plan_for(mode, opt_in);
                if mode == NetworkMode::DirectP2p && opt_in {
                    assert_eq!(plan.unwrap(), vec![Transport::DirectLibp2p]);
                } else if mode == NetworkMode::DirectP2p {
                    assert_eq!(plan, Err(TransportError::DirectWithoutOptIn));
                } else {
                    match plan {
                        Err(TransportError::NoTransportAvailable { mode: m, .. }) => {
                            assert_eq!(m, mode)
                        }
                        other => panic!("unexpected plan for {mode} opt_in={opt_in}: {other:?}"),
                    }
                }
            }
        }
    }

    #[test]
    fn anonymizing_modes_never_fall_back_to_direct() {
        for mode in [
            NetworkMode::MaximumPrivacy,
            NetworkMode::TorOnly,
            NetworkMode::I2pOnly,
            NetworkMode::TorAndI2p,
        ] {
            for opt_in in [false, true] {
                assert!(plan_for(mode, opt_in).is_err());
                assert!(ensure_direct_libp2p_allowed(mode, opt_in).is_err());
            }
        }
    }

    #[test]
    fn tor_and_i2p_are_reported_as_not_implemented() {
        assert!(!support(Transport::Tor).implemented);
        assert!(!support(Transport::I2p).implemented);
        assert!(support(Transport::DirectLibp2p).implemented);
    }

    #[test]
    fn config_plan_matches_explicit_plan() {
        let mut config = Config::new(std::path::PathBuf::from("/nonexistent"));
        assert!(plan_for_config(&config).is_err());
        config.network_mode = NetworkMode::DirectP2p;
        assert_eq!(
            plan_for_config(&config),
            Err(TransportError::DirectWithoutOptIn)
        );
        config.direct_p2p_opt_in = true;
        assert_eq!(
            plan_for_config(&config).unwrap(),
            vec![Transport::DirectLibp2p]
        );
    }
}
