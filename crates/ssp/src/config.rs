//! Configuration file (TOML). Unknown keys are errors.

use std::{fmt, net::SocketAddr, path::Path, str::FromStr, time::Duration};

use serde::{Deserialize, Deserializer, de};
use ss2022::{Method, Psk};

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("read {path}: {source}")]
    Read {
        path: String,
        source: std::io::Error,
    },
    #[error("parse: {0}")]
    Parse(#[from] toml::de::Error),
    #[error("{0}")]
    Invalid(String),
}

/// Validated configuration.
#[derive(Debug)]
pub struct Config {
    /// Each address serves TCP and UDP.
    pub listen: Vec<SocketAddr>,
    pub psk: Psk,
    pub tcp: TcpConfig,
    pub udp: UdpConfig,
    pub limits: Limits,
    pub log: LogConfig,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct TcpConfig {
    /// Time allowed to receive the complete request header.
    pub handshake_timeout: Secs,
    /// How long a failed handshake is kept open, silently draining, before
    /// the RST (SIP022 3.1.4); measured from accept.
    pub reject_hold: Secs,
    pub connect_timeout: Secs,
    /// 0 disables keepalive.
    pub keepalive: Secs,
    pub keepalive_interval: Secs,
    pub keepalive_retries: u32,
    /// 0 disables the idle timeout; keepalive still reaps dead peers.
    pub idle_timeout: Secs,
    /// Idle limit once one direction has closed.
    pub half_close_timeout: Secs,
    /// TCP Fast Open queue on listeners; 0 disables.
    pub fast_open: u32,
}

impl Default for TcpConfig {
    fn default() -> Self {
        Self {
            handshake_timeout: Secs::from_secs(10),
            reject_hold: Secs::from_secs(60),
            connect_timeout: Secs::from_secs(5),
            keepalive: Secs::from_secs(60),
            keepalive_interval: Secs::from_secs(15),
            keepalive_retries: 4,
            idle_timeout: Secs::from_secs(0),
            half_close_timeout: Secs::from_secs(60),
            fast_open: 256,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct UdpConfig {
    pub enabled: bool,
    /// Outbound socket idle timeout for traffic without a shorter protocol default.
    pub timeout: Secs,
}

impl Default for UdpConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            timeout: Secs::from_secs(300),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Limits {
    /// Open TCP connections, including handshakes and rejected ones being held.
    pub max_connections: usize,
    pub max_udp_sessions: usize,
    /// Salts remembered for replay protection (60 to 120 s each).
    pub salt_pool: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_connections: 4096,
            max_udp_sessions: 4096,
            salt_pool: 100_000,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct LogConfig {
    pub level: LogLevel,
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            level: LogLevel::Info,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Error,
    Warn,
    Info,
    Debug,
    Trace,
}

/// A duration written as `500ms`, `10s`, `5m` or `1h`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Secs(Duration);

impl Secs {
    #[must_use]
    pub const fn from_secs(secs: u64) -> Self {
        Self(Duration::from_secs(secs))
    }

    #[must_use]
    pub const fn get(self) -> Duration {
        self.0
    }

    /// `None` for zero, which means "off" where the field allows it.
    #[must_use]
    pub const fn nonzero(self) -> Option<Duration> {
        if self.0.is_zero() { None } else { Some(self.0) }
    }
}

impl FromStr for Secs {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let split = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
        let (number, unit) = s.split_at(split);
        let n: u64 = number.parse().map_err(|_| format!("bad duration {s:?}"))?;
        let duration = match unit {
            "ms" => Duration::from_millis(n),
            "s" => Duration::from_secs(n),
            "m" => Duration::from_secs(n * 60),
            "h" => Duration::from_secs(n * 3600),
            "" if n == 0 => Duration::ZERO,
            _ => return Err(format!("bad duration {s:?}: use ms, s, m or h")),
        };
        Ok(Self(duration))
    }
}

impl fmt::Display for Secs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self.0)
    }
}

impl<'de> Deserialize<'de> for Secs {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(de::Error::custom)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    listen: Vec<SocketAddr>,
    method: String,
    psk: Option<String>,
    psk_file: Option<String>,
    #[serde(default)]
    tcp: TcpConfig,
    #[serde(default)]
    udp: UdpConfig,
    #[serde(default)]
    limits: Limits,
    #[serde(default)]
    log: LogConfig,
}

impl Config {
    /// Reads and validates a configuration file.
    ///
    /// # Errors
    /// The file or the PSK file cannot be read, or the content is invalid.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = read(path)?;
        Self::parse(&text, path.parent().unwrap_or_else(|| Path::new(".")))
    }

    /// Parses configuration text; a relative `psk_file` is resolved against `base`.
    ///
    /// # Errors
    /// The PSK file cannot be read, or the content is invalid.
    pub fn parse(text: &str, base: &Path) -> Result<Self, ConfigError> {
        let raw: RawConfig = toml::from_str(text)?;
        let invalid = |msg: String| Err(ConfigError::Invalid(msg));
        if raw.listen.is_empty() {
            return invalid("listen: at least one address".into());
        }
        let Some(method) = Method::from_name(&raw.method) else {
            return invalid(format!(
                "method {:?}: use 2022-blake3-aes-128-gcm or 2022-blake3-aes-256-gcm",
                raw.method
            ));
        };
        let encoded = match (raw.psk, raw.psk_file) {
            (Some(psk), None) => psk,
            (None, Some(file)) => read(&base.join(file))?,
            _ => return invalid("set exactly one of psk and psk_file".into()),
        };
        let psk = Psk::from_base64(method, encoded.trim())
            .map_err(|e| ConfigError::Invalid(format!("psk: {e}")))?;
        if raw.tcp.handshake_timeout.get().is_zero() || raw.tcp.connect_timeout.get().is_zero() {
            return invalid("tcp: handshake_timeout and connect_timeout must be positive".into());
        }
        if raw.tcp.reject_hold.get() < raw.tcp.handshake_timeout.get() {
            return invalid("tcp.reject_hold must be at least handshake_timeout".into());
        }
        if raw.limits.max_connections == 0 || raw.limits.salt_pool == 0 {
            return invalid("limits: max_connections and salt_pool must be positive".into());
        }
        Ok(Self {
            listen: raw.listen,
            psk,
            tcp: raw.tcp,
            udp: raw.udp,
            limits: raw.limits,
            log: raw.log,
        })
    }
}

fn read(path: &Path) -> Result<String, ConfigError> {
    std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
        path: path.display().to_string(),
        source,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const PSK16: &str = "AAAAAAAAAAAAAAAAAAAAAA==";

    fn parse(text: &str) -> Result<Config, ConfigError> {
        Config::parse(text, Path::new("."))
    }

    #[test]
    fn minimal_config_takes_defaults() {
        let config = parse(&format!(
            "listen = [\"[::]:8388\"]\nmethod = \"2022-blake3-aes-128-gcm\"\npsk = \"{PSK16}\"\n"
        ))
        .unwrap();
        assert_eq!(config.tcp.connect_timeout.get(), Duration::from_secs(5));
        assert!(config.udp.enabled);
        assert_eq!(config.log.level, LogLevel::Info);
    }

    #[test]
    fn unknown_keys_are_rejected() {
        let err = parse(&format!(
            "listen = [\"[::]:8388\"]\nmethod = \"2022-blake3-aes-128-gcm\"\npsk = \"{PSK16}\"\n[tcp]\nconect_timeout = \"5s\"\n"
        ))
        .unwrap_err();
        assert!(err.to_string().contains("conect_timeout"), "{err}");
    }

    #[test]
    fn psk_must_match_method() {
        let err = parse(&format!(
            "listen = [\"[::]:8388\"]\nmethod = \"2022-blake3-aes-256-gcm\"\npsk = \"{PSK16}\"\n"
        ))
        .unwrap_err();
        assert!(matches!(err, ConfigError::Invalid(_)), "{err}");
    }

    #[test]
    fn durations() {
        assert_eq!(
            "500ms".parse::<Secs>().unwrap().get(),
            Duration::from_millis(500)
        );
        assert_eq!(
            "5m".parse::<Secs>().unwrap().get(),
            Duration::from_secs(300)
        );
        assert_eq!("0".parse::<Secs>().unwrap().nonzero(), None);
        assert!("5".parse::<Secs>().is_err());
        assert!("5d".parse::<Secs>().is_err());
    }
}
