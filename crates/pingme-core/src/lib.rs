//! Application core shared by every client (CLI, TUI, future GUI).
//! Contains no UI code and no networking: no transport exists in this build.

use std::time::{SystemTime, UNIX_EPOCH};

pub use pingme_config::{Config, ConfigError, NetworkMode};
pub use pingme_events::{Event, EventBus};
use pingme_storage::{Storage, StorageError};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
const CREATED_AT_KEY: &str = "created_at_unix";

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error(transparent)]
    Storage(#[from] StorageError),
    #[error("PINGME is not initialized in this data directory; run `pingme init`")]
    NotInitialized,
    #[error("PINGME is already initialized in this data directory; refusing to overwrite it")]
    AlreadyInitialized,
    #[error("system clock is before the Unix epoch")]
    Clock,
    #[error("stored setting '{0}' is corrupt")]
    CorruptSetting(&'static str),
}

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    pub version: &'static str,
    pub schema_version: u32,
    pub network_mode: NetworkMode,
    pub direct_p2p_opt_in: bool,
    pub created_at_unix: u64,
    /// Always false until the network manager exists (Phase 4+/6).
    pub network_active: bool,
}

/// Deliberately contains no paths, keys, identities or addresses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostics {
    pub version: &'static str,
    pub os: &'static str,
    pub arch: &'static str,
    pub schema_version: u32,
    pub database_encrypted_at_rest: bool,
    pub network_mode: NetworkMode,
    pub network_components_active: bool,
}

pub struct App {
    config: Config,
    storage: Storage,
    events: EventBus,
}

impl App {
    pub fn is_initialized(config: &Config) -> bool {
        config.db_path().exists()
    }

    /// Create a new data directory and database. Never overwrites existing data.
    pub fn init(config: Config) -> Result<Self> {
        if Self::is_initialized(&config) {
            return Err(Error::AlreadyInitialized);
        }
        config.validate()?;
        pingme_config::create_private_dir(&config.data_dir)?;
        let storage = Storage::open(&config.db_path())?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::Clock)?
            .as_secs();
        storage.set_setting(CREATED_AT_KEY, &now.to_string())?;
        config.save()?;
        let app = App {
            config,
            storage,
            events: EventBus::new(),
        };
        app.events.publish(Event::Initialized);
        Ok(app)
    }

    pub fn open(config: Config) -> Result<Self> {
        if !Self::is_initialized(&config) {
            return Err(Error::NotInitialized);
        }
        config.validate()?;
        let storage = Storage::open(&config.db_path())?;
        let events = EventBus::new();
        events.publish(Event::Opened {
            schema_version: storage.schema_version()?,
        });
        Ok(App {
            config,
            storage,
            events,
        })
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    pub fn events(&self) -> &EventBus {
        &self.events
    }

    pub fn status(&self) -> Result<Status> {
        let created_at_unix = self
            .storage
            .get_setting(CREATED_AT_KEY)?
            .and_then(|v| v.parse().ok())
            .ok_or(Error::CorruptSetting(CREATED_AT_KEY))?;
        Ok(Status {
            version: VERSION,
            schema_version: self.storage.schema_version()?,
            network_mode: self.config.network_mode,
            direct_p2p_opt_in: self.config.direct_p2p_opt_in,
            created_at_unix,
            network_active: false,
        })
    }

    pub fn diagnostics(&self) -> Result<Diagnostics> {
        Ok(Diagnostics {
            version: VERSION,
            os: std::env::consts::OS,
            arch: std::env::consts::ARCH,
            schema_version: self.storage.schema_version()?,
            database_encrypted_at_rest: false,
            network_mode: self.config.network_mode,
            network_components_active: false,
        })
    }

    /// Record a new network policy. Selecting `direct-p2p` requires `allow_direct`.
    /// This only persists the policy; nothing enforces it until a network manager exists.
    pub fn set_network_mode(&mut self, mode: NetworkMode, allow_direct: bool) -> Result<()> {
        let mut next = self.config.clone();
        next.network_mode = mode;
        next.direct_p2p_opt_in = mode.allows_direct() && allow_direct;
        next.save()?;
        self.config = next;
        self.events.publish(Event::NetworkModeChanged { mode });
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn cfg(dir: &tempfile::TempDir) -> Config {
        Config::new(dir.path().join("data"))
    }

    #[test]
    fn open_before_init_fails() {
        let d = tempfile::tempdir().unwrap();
        assert!(matches!(App::open(cfg(&d)), Err(Error::NotInitialized)));
    }

    #[test]
    fn init_then_reopen_persists_state() {
        let d = tempfile::tempdir().unwrap();
        let created = App::init(cfg(&d))
            .unwrap()
            .status()
            .unwrap()
            .created_at_unix;
        let again = App::open(Config::load(d.path().join("data")).unwrap()).unwrap();
        let s = again.status().unwrap();
        assert_eq!(s.created_at_unix, created);
        assert_eq!(s.network_mode, NetworkMode::MaximumPrivacy);
        assert!(!s.network_active);
    }

    #[test]
    fn init_refuses_to_overwrite() {
        let d = tempfile::tempdir().unwrap();
        App::init(cfg(&d)).unwrap();
        assert!(matches!(App::init(cfg(&d)), Err(Error::AlreadyInitialized)));
    }

    #[test]
    fn direct_mode_needs_opt_in_and_failure_changes_nothing() {
        let d = tempfile::tempdir().unwrap();
        let mut app = App::init(cfg(&d)).unwrap();
        assert!(app.set_network_mode(NetworkMode::DirectP2p, false).is_err());
        assert_eq!(app.config().network_mode, NetworkMode::MaximumPrivacy);
        app.set_network_mode(NetworkMode::DirectP2p, true).unwrap();
        let reloaded = Config::load(d.path().join("data")).unwrap();
        assert_eq!(reloaded.network_mode, NetworkMode::DirectP2p);
        assert!(reloaded.direct_p2p_opt_in);
        app.set_network_mode(NetworkMode::TorOnly, true).unwrap();
        assert!(!app.config().direct_p2p_opt_in);
    }

    #[test]
    fn mode_change_emits_event() {
        let d = tempfile::tempdir().unwrap();
        let mut app = App::init(cfg(&d)).unwrap();
        let mut rx = app.events().subscribe();
        app.set_network_mode(NetworkMode::I2pOnly, false).unwrap();
        assert_eq!(
            rx.try_recv().ok(),
            Some(Event::NetworkModeChanged {
                mode: NetworkMode::I2pOnly
            })
        );
    }

    #[test]
    fn diagnostics_report_no_encryption_and_no_network() {
        let d = tempfile::tempdir().unwrap();
        let diag = App::init(cfg(&d)).unwrap().diagnostics().unwrap();
        assert!(!diag.database_encrypted_at_rest);
        assert!(!diag.network_components_active);
    }
}
