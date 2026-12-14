//! Configuration and explicit network policy for PINGME.
//!
//! The configuration records policy; `pingme-transport` and `pingme-network` enforce it.
//! Only `direct-p2p` (with explicit opt-in) has an implemented transport in this build;
//! every other mode fails explicitly and never falls back to a direct connection.

use std::fmt;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use serde::{Deserialize, Serialize};

pub const CONFIG_FILE: &str = "config.toml";
pub const DB_FILE: &str = "pingme.db";
pub const DATA_DIR_ENV: &str = "PINGME_DATA_DIR";

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("could not determine a default data directory; pass --data-dir or set {DATA_DIR_ENV}")]
    NoDataDir,
    #[error("I/O error on {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid configuration file {path}: {message}")]
    Parse { path: PathBuf, message: String },
    #[error("could not serialize configuration: {0}")]
    Serialize(String),
    #[error("unknown network mode '{0}' (expected one of: maximum-privacy, tor-only, i2p-only, tor-and-i2p, direct-p2p)")]
    UnknownMode(String),
    #[error("direct-p2p exposes your IP address to peers and requires explicit opt-in")]
    DirectWithoutOptIn,
    #[error("direct_p2p_opt_in is only meaningful with network_mode = \"direct-p2p\"")]
    StrayOptIn,
}

/// Network privacy policy. The default is the most restrictive mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NetworkMode {
    #[default]
    MaximumPrivacy,
    TorOnly,
    I2pOnly,
    TorAndI2p,
    DirectP2p,
}

impl NetworkMode {
    pub const ALL: [NetworkMode; 5] = [
        NetworkMode::MaximumPrivacy,
        NetworkMode::TorOnly,
        NetworkMode::I2pOnly,
        NetworkMode::TorAndI2p,
        NetworkMode::DirectP2p,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            NetworkMode::MaximumPrivacy => "maximum-privacy",
            NetworkMode::TorOnly => "tor-only",
            NetworkMode::I2pOnly => "i2p-only",
            NetworkMode::TorAndI2p => "tor-and-i2p",
            NetworkMode::DirectP2p => "direct-p2p",
        }
    }

    /// Whether this policy ever permits a direct (non-anonymized) connection.
    pub fn allows_direct(self) -> bool {
        matches!(self, NetworkMode::DirectP2p)
    }

    pub fn description(self) -> &'static str {
        match self {
            NetworkMode::MaximumPrivacy => {
                "Anonymizing transports only; never a direct connection (strictest policy)"
            }
            NetworkMode::TorOnly => "Tor only; failure is an error, never a direct connection",
            NetworkMode::I2pOnly => "I2P only; failure is an error, never a direct connection",
            NetworkMode::TorAndI2p => "Tor and I2P; never a direct connection",
            NetworkMode::DirectP2p => {
                "Direct peer-to-peer; reveals your IP address to peers (explicit opt-in)"
            }
        }
    }
}

impl fmt::Display for NetworkMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for NetworkMode {
    type Err = ConfigError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        NetworkMode::ALL
            .into_iter()
            .find(|m| m.as_str() == s)
            .ok_or_else(|| ConfigError::UnknownMode(s.to_owned()))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigFile {
    network_mode: NetworkMode,
    direct_p2p_opt_in: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub data_dir: PathBuf,
    pub network_mode: NetworkMode,
    pub direct_p2p_opt_in: bool,
}

impl Config {
    pub fn new(data_dir: PathBuf) -> Self {
        Config {
            data_dir,
            network_mode: NetworkMode::default(),
            direct_p2p_opt_in: false,
        }
    }

    /// Explicit path wins, then `PINGME_DATA_DIR`, then the platform default.
    pub fn resolve_data_dir(explicit: Option<PathBuf>) -> Result<PathBuf, ConfigError> {
        if let Some(p) = explicit {
            return Ok(p);
        }
        if let Some(p) = std::env::var_os(DATA_DIR_ENV).filter(|v| !v.is_empty()) {
            return Ok(PathBuf::from(p));
        }
        directories::ProjectDirs::from("", "", "pingme")
            .map(|d| d.data_dir().to_path_buf())
            .ok_or(ConfigError::NoDataDir)
    }

    pub fn config_path(&self) -> PathBuf {
        self.data_dir.join(CONFIG_FILE)
    }

    pub fn db_path(&self) -> PathBuf {
        self.data_dir.join(DB_FILE)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        match (self.network_mode, self.direct_p2p_opt_in) {
            (NetworkMode::DirectP2p, false) => Err(ConfigError::DirectWithoutOptIn),
            (m, true) if !m.allows_direct() => Err(ConfigError::StrayOptIn),
            _ => Ok(()),
        }
    }

    /// Load `config.toml` from `data_dir`; a missing file yields the strict defaults.
    pub fn load(data_dir: PathBuf) -> Result<Self, ConfigError> {
        let mut cfg = Config::new(data_dir);
        let path = cfg.config_path();
        match fs::read_to_string(&path) {
            Ok(text) => {
                let f: ConfigFile = toml::from_str(&text).map_err(|e| ConfigError::Parse {
                    path: path.clone(),
                    message: e.to_string(),
                })?;
                cfg.network_mode = f.network_mode;
                cfg.direct_p2p_opt_in = f.direct_p2p_opt_in;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(source) => return Err(ConfigError::Io { path, source }),
        }
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validate, then atomically write `config.toml` with owner-only permissions.
    pub fn save(&self) -> Result<(), ConfigError> {
        self.validate()?;
        let text = toml::to_string_pretty(&ConfigFile {
            network_mode: self.network_mode,
            direct_p2p_opt_in: self.direct_p2p_opt_in,
        })
        .map_err(|e| ConfigError::Serialize(e.to_string()))?;
        create_private_dir(&self.data_dir)?;
        write_private_atomic(&self.config_path(), text.as_bytes())
    }
}

fn io_err(path: &Path) -> impl FnOnce(std::io::Error) -> ConfigError + '_ {
    move |source| ConfigError::Io {
        path: path.to_path_buf(),
        source,
    }
}

/// Create a directory (and parents) readable only by the owner on Unix.
pub fn create_private_dir(path: &Path) -> Result<(), ConfigError> {
    let mut b = fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    b.create(path).map_err(io_err(path))
}

fn write_private_atomic(path: &Path, bytes: &[u8]) -> Result<(), ConfigError> {
    let tmp = path.with_extension("tmp");
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp).map_err(io_err(&tmp))?;
    f.write_all(bytes).map_err(io_err(&tmp))?;
    f.sync_all().map_err(io_err(&tmp))?;
    drop(f);
    // `rename` replaces an existing destination atomically on Unix. On Windows it fails
    // when the destination exists, so fall back to removing the old file first. The
    // fallback is not atomic, but the configuration file contains no secrets.
    match fs::rename(&tmp, path) {
        Ok(()) => Ok(()),
        Err(first) => {
            if path.exists() {
                fs::remove_file(path).map_err(io_err(path))?;
                fs::rename(&tmp, path).map_err(io_err(path))
            } else {
                Err(io_err(path)(first))
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn default_is_maximum_privacy_and_valid() {
        let c = Config::new(PathBuf::from("/x"));
        assert_eq!(c.network_mode, NetworkMode::MaximumPrivacy);
        assert!(c.validate().is_ok());
        assert!(!c.network_mode.allows_direct());
    }

    #[test]
    fn direct_requires_opt_in() {
        let mut c = Config::new(PathBuf::from("/x"));
        c.network_mode = NetworkMode::DirectP2p;
        assert!(matches!(c.validate(), Err(ConfigError::DirectWithoutOptIn)));
        c.direct_p2p_opt_in = true;
        assert!(c.validate().is_ok());
        c.network_mode = NetworkMode::TorOnly;
        assert!(matches!(c.validate(), Err(ConfigError::StrayOptIn)));
    }

    #[test]
    fn mode_parse_roundtrip() {
        for m in NetworkMode::ALL {
            assert_eq!(m.as_str().parse::<NetworkMode>().unwrap_or_default(), m);
        }
        assert!("tor".parse::<NetworkMode>().is_err());
    }

    #[test]
    fn save_load_roundtrip_and_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let mut c = Config::new(dir.path().join("d"));
        c.network_mode = NetworkMode::TorOnly;
        c.save().unwrap();
        let loaded = Config::load(c.data_dir.clone()).unwrap();
        assert_eq!(loaded, c);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let m = fs::metadata(c.config_path()).unwrap().permissions().mode();
            assert_eq!(m & 0o777, 0o600);
            let m = fs::metadata(&c.data_dir).unwrap().permissions().mode();
            assert_eq!(m & 0o777, 0o700);
        }
    }

    #[test]
    fn unknown_fields_and_invalid_combinations_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join(CONFIG_FILE);
        fs::write(
            &p,
            "network_mode = \"tor-only\"\ndirect_p2p_opt_in = false\nextra = 1\n",
        )
        .unwrap();
        assert!(matches!(
            Config::load(dir.path().to_path_buf()),
            Err(ConfigError::Parse { .. })
        ));
        fs::write(
            &p,
            "network_mode = \"direct-p2p\"\ndirect_p2p_opt_in = false\n",
        )
        .unwrap();
        assert!(matches!(
            Config::load(dir.path().to_path_buf()),
            Err(ConfigError::DirectWithoutOptIn)
        ));
    }
}
