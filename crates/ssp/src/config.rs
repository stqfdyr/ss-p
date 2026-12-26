//! Configuration file (TOML). Unknown keys are errors.

mod span;

use std::{
    ffi::OsStr,
    fmt,
    io::{self, Read as _},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    ops::{Range, RangeInclusive},
    os::unix::ffi::{OsStrExt as _, OsStringExt as _},
    path::{Path, PathBuf},
    time::Duration,
};

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use ss2022::{Method, Psk, PskError, leaving_no_copies};
use ssp_dns::{CacheConfig, Family};
use toml::{
    Spanned,
    de::{DeTable, DeValue},
};
use zeroize::Zeroizing;

use crate::mask;

pub use self::span::{InvalidSpan, Span};

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("read {path}: {source}")]
    Read { path: String, source: io::Error },
    #[error("parse: {0}")]
    Parse(#[from] TomlError),
    #[error("psk: {0}")]
    Psk(#[from] PskError),
    #[error("{0}")]
    Invalid(String),
}

/// Where the TOML parser refused a text, and why. Its own error quotes the
/// line, which may be the PSK's, and holds the whole text.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct TomlError(String);

impl TomlError {
    /// For `message` about the bytes `span` of `text`.
    pub(crate) fn new(text: &str, span: Option<Range<usize>>, message: &str) -> Self {
        let message = without_key(message.trim_end());
        let Some(before) = span.and_then(|span| text.get(..span.start)) else {
            return Self(message);
        };
        let line = before.matches('\n').count() + 1;
        let column = before.chars().rev().take_while(|&c| c != '\n').count() + 1;
        Self(format!("line {line}, column {column}: {message}"))
    }
}

/// `message` without the PSK: serde repeats a value or a name it refuses.
fn without_key(message: &str) -> String {
    for (open, close) in [
        ("string \"", "\", expected "),
        ("unknown field `", "`, expected "),
        ("unknown variant `", "`, expected "),
    ] {
        if let Some((before, rest)) = message.split_once(open)
            && let Some((given, after)) = rest.rsplit_once(close)
        {
            return format!("{before}{open}{}{close}{after}", mask::value(given));
        }
    }
    mask::within(message)
}

pub(crate) fn from_toml<T: de::DeserializeOwned>(text: &str) -> Result<T, TomlError> {
    fn read<T: de::DeserializeOwned>(text: &str) -> Result<T, TomlError> {
        toml::from_str(text).map_err(|e| TomlError::new(text, e.span(), e.message()))
    }
    // An error holds a copy of the text that nothing wipes. What is wrong with
    // the text is wrong with it blanked too, and is found there.
    let blanked = mask::blanked(text);
    read::<T>(&blanked)?;
    // Resolving escapes leaves parts of the string behind, and no key needs any.
    if let Ok(table) = DeTable::parse(&blanked) {
        let is_escaped_key = |at: &Range<usize>| {
            let (given, blank) = (&text[at.clone()], &blanked[at.clone()]);
            given.starts_with('"') && given.contains('\\') && given != blank
        };
        if let Some(at) = strings(table.get_ref()).into_iter().find(is_escaped_key) {
            let why = "this may be a PSK; write it without backslashes";
            return Err(TomlError::new(text, Some(at), why));
        }
    }
    read(text)
}

/// Where the names and the strings in `table` are.
fn strings(table: &DeTable<'_>) -> Vec<Range<usize>> {
    fn add(value: &Spanned<DeValue<'_>>, found: &mut Vec<Range<usize>>) {
        match value.get_ref() {
            DeValue::String(_) => found.push(value.span()),
            DeValue::Array(values) => values.iter().for_each(|value| add(value, found)),
            DeValue::Table(table) => found.extend(strings(table)),
            _ => {}
        }
    }
    let mut found = Vec::new();
    for (name, value) in table {
        found.push(name.span());
        add(value, &mut found);
    }
    found
}

fn invalid(message: impl Into<String>) -> ConfigError {
    ConfigError::Invalid(message.into())
}

/// Validated configuration.
#[derive(Debug)]
pub struct Config {
    /// Each address serves TCP and UDP.
    pub listen: Vec<SocketAddr>,
    pub psk: Psk,
    /// The file the PSK came from; none when it is in the configuration.
    pub psk_file: Option<PathBuf>,
    pub tcp: TcpConfig,
    pub udp: UdpConfig,
    pub limits: Limits,
    pub log: LogConfig,
    pub dns: DnsConfig,
    pub outbound: OutboundConfig,
    /// Unix socket for `ssp status` and `ssp reload`; none when unset.
    pub control: Option<PathBuf>,
    /// The file this was loaded from; reloads read it again.
    pub source: Option<PathBuf>,
    /// The text it was parsed from, for `ssp config show --live` and
    /// `ssp config diff`; kept as text, the smallest form of it.
    pub text: Text,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct OutboundConfig {
    /// Refuse to connect to loopback, private, link-local and similar
    /// addresses (see [`crate::is_forbidden`]): a domain can resolve to them.
    pub block_private: bool,
}

impl Default for OutboundConfig {
    fn default() -> Self {
        Self {
            block_private: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct DnsConfig {
    /// `ip` or `ip:port`, a link-local one with its interface index
    /// (`[fe80::1%2]:53`); empty means the nameservers in /etc/resolv.conf.
    #[serde(deserialize_with = "dns_servers")]
    pub servers: Vec<DnsServer>,
    /// Whole lookup, across servers and retries; at most `MAX_DNS_TIMEOUT`.
    pub timeout: Span,
    pub strategy: Strategy,
    /// TTL bounds for cached answers.
    pub min_ttl: Span,
    pub max_ttl: Span,
    /// Lifetime of a negative answer (also the cap when the server gives one).
    pub negative_ttl: Span,
    /// How long past expiry an answer still serves when refreshing it is slow or fails; 0 disables.
    pub stale: Span,
    /// Cached names per address family.
    pub cache_size: usize,
}

impl Default for DnsConfig {
    fn default() -> Self {
        let cache = CacheConfig::default();
        Self {
            servers: Vec::new(),
            timeout: Span::from_secs(5),
            strategy: Strategy::default(),
            min_ttl: Span(cache.min_ttl),
            max_ttl: Span(cache.max_ttl),
            negative_ttl: Span(cache.negative_ttl),
            stale: Span(cache.stale),
            cache_size: cache.capacity,
        }
    }
}

/// Longest `dns.timeout`. Proxied clients give up long before, and the reply
/// timeout of the control client allows for two lookups this long.
pub(crate) const MAX_DNS_TIMEOUT: Duration = Duration::from_secs(20);

impl DnsConfig {
    fn check(&self) -> Result<(), ConfigError> {
        if self.timeout.get().is_zero() || self.cache_size == 0 {
            return Err(invalid("dns: timeout and cache_size must be positive"));
        }
        if self.timeout.get() > MAX_DNS_TIMEOUT {
            return Err(invalid(format!(
                "dns.timeout must be at most {}s",
                MAX_DNS_TIMEOUT.as_secs()
            )));
        }
        if self.min_ttl.get() > self.max_ttl.get() {
            return Err(invalid("dns.min_ttl must not exceed dns.max_ttl"));
        }
        Ok(())
    }

    pub(crate) fn cache(&self) -> CacheConfig {
        CacheConfig {
            min_ttl: self.min_ttl.get(),
            max_ttl: self.max_ttl.get(),
            negative_ttl: self.negative_ttl.get(),
            stale: self.stale.get(),
            capacity: self.cache_size,
        }
    }
}

/// A DNS server address; the port defaults to 53.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DnsServer(pub SocketAddr);

impl Serialize for DnsServer {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(&self.0)
    }
}

/// Reads `dns.servers`.
fn dns_servers<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<DnsServer>, D::Error> {
    entries(d, "dns.servers", |text| {
        text.parse::<SocketAddr>()
            .or_else(|_| text.parse::<IpAddr>().map(|ip| SocketAddr::new(ip, 53)))
            .ok()
            .filter(|addr| addr.port() != 0 && unreachable(addr).is_none())
            // A mapped address is its IPv4 address, dialed over an IPv4
            // socket; any other address keeps its scope.
            .map(|addr| match addr.ip().to_canonical() {
                IpAddr::V4(v4) => DnsServer(SocketAddr::new(v4.into(), addr.port())),
                IpAddr::V6(_) => DnsServer(addr),
            })
            .ok_or(
                "use one host's IP address, with an optional port other than 0; \
                 a link-local address needs an interface index, as in [fe80::1%2]:53",
            )
    })
}

/// Reads `listen`.
fn socket_addresses<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<SocketAddr>, D::Error> {
    entries(d, "listen", parse_address)
}

/// Reads an array of strings, each with `parse`. The error for one gives its
/// number, not its text: that may hold the PSK, in a form masking misses (an
/// `ss://` link has it percent-encoded).
fn entries<'de, D: Deserializer<'de>, T, E: fmt::Display>(
    d: D,
    key: &str,
    parse: impl Fn(&str) -> Result<T, E>,
) -> Result<Vec<T>, D::Error> {
    let texts = Vec::<String>::deserialize(d)?;
    let parsed = (1..).zip(&texts).map(|(number, text)| {
        parse(text).map_err(|e| de::Error::custom(format!("{key} entry {number}: {e}")))
    });
    parsed.collect()
}

/// The text is not an IP address and a port.
#[derive(Debug, thiserror::Error)]
#[error(
    "use an IP address and a port, as in [::1]:8388; \
     an interface is given by its index, as in [fe80::1%2]:8388"
)]
pub struct InvalidAddress;

/// Parses an address to listen on or to connect to.
///
/// # Errors
/// `text` is not an IP address and a port.
pub fn parse_address(text: &str) -> Result<SocketAddr, InvalidAddress> {
    text.parse().map_err(|_| InvalidAddress)
}

/// Why nothing can connect to the address of `addr`, if so. A DNS answer from
/// a multicast or broadcast one would come from another address.
#[must_use]
pub fn unreachable(addr: &SocketAddr) -> Option<&'static str> {
    let ip = addr.ip().to_canonical();
    if ip.is_multicast() || ip == Ipv4Addr::BROADCAST {
        return Some("is a multicast or broadcast address: nothing can connect to it");
    }
    matches!(addr, SocketAddr::V6(v6)
        if v6.ip().is_unicast_link_local() && v6.scope_id() == 0)
    .then_some("is link-local; add its interface index, as in [fe80::1%2]:8388")
}

/// Address families for domain destinations, and their order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Strategy {
    /// Both families, IPv6 first (RFC 8305).
    #[default]
    PreferIpv6,
    PreferIpv4,
    Ipv4Only,
    Ipv6Only,
}

impl Strategy {
    /// Families to look up, preferred first.
    pub(crate) const fn families(self) -> (Family, Option<Family>) {
        match self {
            Self::PreferIpv6 => (Family::V6, Some(Family::V4)),
            Self::PreferIpv4 => (Family::V4, Some(Family::V6)),
            Self::Ipv4Only => (Family::V4, None),
            Self::Ipv6Only => (Family::V6, None),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct TcpConfig {
    /// Time allowed to receive the complete request header.
    pub handshake_timeout: Span,
    /// How long a failed handshake is kept open, silently draining, before
    /// the RST (SIP022 3.1.4); measured from accept.
    pub reject_hold: Span,
    /// Each connection attempt; a domain may get several (Happy Eyeballs), but
    /// a second one to an address is not waited for once the first has failed.
    pub connect_timeout: Span,
    /// Happy Eyeballs: start the next address after this long without an
    /// answer; once each has had one, a second attempt to those still waiting
    /// at the same pace. Domain targets slower than this get a second handshake
    /// per address. At least 10 ms.
    pub fallback_delay: Span,
    /// 0 disables keepalive.
    pub keepalive: Span,
    pub keepalive_interval: Span,
    pub keepalive_retries: u32,
    /// 0 disables the idle timeout; keepalive still reaps dead peers. It is ten
    /// times as long while a peer has yet to take what was sent to it: one that
    /// reads slowly may let its system announce room no more often.
    pub idle_timeout: Span,
    /// Idle limit once one direction has closed, ten times as long in the same
    /// case; `idle_timeout` still applies if it is shorter, or if this is 0. The
    /// same holds once a write to a peer has failed, or an upload that waits has
    /// lost its client: then 60 s if both are 0.
    pub half_close_timeout: Span,
    /// TCP Fast Open queue on listeners; 0 disables.
    pub fast_open: u32,
}

impl Default for TcpConfig {
    fn default() -> Self {
        Self {
            handshake_timeout: Span::from_secs(10),
            reject_hold: Span::from_secs(60),
            connect_timeout: Span::from_secs(5),
            fallback_delay: Span(Duration::from_millis(300)),
            keepalive: Span::from_secs(60),
            keepalive_interval: Span::from_secs(15),
            keepalive_retries: 4,
            idle_timeout: Span::from_secs(0),
            half_close_timeout: Span::from_secs(60),
            fast_open: 256,
        }
    }
}

/// Linux bounds on `TCP_KEEPIDLE` and `TCP_KEEPINTVL` (whole seconds) and on
/// `TCP_KEEPCNT`; outside them setsockopt fails and so would every connection.
const KEEPALIVE_SECS: RangeInclusive<u64> = 1..=32_767;
const KEEPALIVE_RETRIES: RangeInclusive<u32> = 1..=127;

/// Two SYNs of a dial must not leave closer together (RFC 8305 section 5).
pub(crate) const MIN_ATTEMPT_DELAY: Duration = Duration::from_millis(10);

impl TcpConfig {
    fn check(&self) -> Result<(), ConfigError> {
        if self.handshake_timeout.get().is_zero() || self.connect_timeout.get().is_zero() {
            return Err(invalid(
                "tcp: handshake_timeout and connect_timeout must be positive",
            ));
        }
        if self.fallback_delay.get() < MIN_ATTEMPT_DELAY {
            return Err(invalid(format!(
                "tcp.fallback_delay must be at least {}ms",
                MIN_ATTEMPT_DELAY.as_millis()
            )));
        }
        if self.reject_hold.get() < self.handshake_timeout.get() {
            return Err(invalid(
                "tcp.reject_hold must be at least handshake_timeout",
            ));
        }
        if self.keepalive.nonzero().is_some() {
            for (name, span) in [
                ("keepalive", self.keepalive),
                ("keepalive_interval", self.keepalive_interval),
            ] {
                let d = span.get();
                if d.subsec_nanos() != 0 || !KEEPALIVE_SECS.contains(&d.as_secs()) {
                    return Err(invalid(format!(
                        "tcp.{name} must be whole seconds from {}s to {}s",
                        KEEPALIVE_SECS.start(),
                        KEEPALIVE_SECS.end()
                    )));
                }
            }
            if !KEEPALIVE_RETRIES.contains(&self.keepalive_retries) {
                return Err(invalid(format!(
                    "tcp.keepalive_retries must be from {} to {}",
                    KEEPALIVE_RETRIES.start(),
                    KEEPALIVE_RETRIES.end()
                )));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct UdpConfig {
    pub enabled: bool,
    /// Outbound socket idle timeout for traffic without a shorter protocol default.
    pub timeout: Span,
}

impl Default for UdpConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            timeout: Span::from_secs(300),
        }
    }
}

impl UdpConfig {
    fn check(&self) -> Result<(), ConfigError> {
        if self.enabled && self.timeout.get().is_zero() {
            return Err(invalid(
                "udp.timeout must be positive; udp.enabled = false turns UDP off",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Limits {
    /// Open TCP connections, including handshakes and rejected ones being held.
    /// At the limit a new connection evicts an unauthenticated one: the oldest
    /// held after a failed handshake, else the oldest handshake. Only when
    /// every connection is authenticated is the new one refused. The same goes
    /// for fewer connections where the limit on open files is too low for these
    /// limits: unauthenticated ones leave the others some descriptors.
    pub max_connections: usize,
    /// UDP sessions across all listeners. At the limit a new session evicts
    /// the session whose client has been silent longest, once that reaches
    /// the 61 s a session is kept; otherwise it is refused.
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

impl Limits {
    fn check(&self, udp: bool) -> Result<(), ConfigError> {
        if self.max_connections == 0 || self.salt_pool == 0 {
            return Err(invalid(
                "limits: max_connections and salt_pool must be positive",
            ));
        }
        if udp && self.max_udp_sessions == 0 {
            return Err(invalid(
                "limits.max_udp_sessions must be positive; udp.enabled = false turns UDP off",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct LogConfig {
    pub level: LogLevel,
    pub format: LogFormat,
    /// One record per TCP connection, UDP session and UDP destination at
    /// info; off, they are logged at debug. Rejections are logged with their
    /// client either way.
    pub access: bool,
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            level: LogLevel::Info,
            format: LogFormat::Text,
            access: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    /// logfmt: `LEVEL message key=value...`.
    Text,
    /// One JSON object per line.
    Json,
}

/// Ordered quietest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Error,
    Warn,
    Info,
    Debug,
    Trace,
}

impl LogLevel {
    /// Every level, quietest first.
    pub const ALL: [Self; 5] = [
        Self::Error,
        Self::Warn,
        Self::Info,
        Self::Debug,
        Self::Trace,
    ];

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warn => "warn",
            Self::Info => "info",
            Self::Debug => "debug",
            Self::Trace => "trace",
        }
    }

    /// The level called `name`, as [`LogLevel::name`] spells it.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|level| level.name() == name)
    }
}

impl fmt::Display for LogLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    #[serde(deserialize_with = "socket_addresses")]
    listen: Vec<SocketAddr>,
    // A PSK may be at any of these, if by mistake.
    method: Zeroizing<String>,
    psk: Option<Zeroizing<String>>,
    psk_file: Option<Zeroizing<String>>,
    #[serde(default)]
    tcp: TcpConfig,
    #[serde(default)]
    udp: UdpConfig,
    #[serde(default)]
    limits: Limits,
    #[serde(default)]
    log: LogConfig,
    #[serde(default)]
    dns: DnsConfig,
    #[serde(default)]
    outbound: OutboundConfig,
    #[serde(default)]
    control: RawControl,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawControl {
    /// Wiped as it may be a PSK, put here by mistake.
    socket: Option<Zeroizing<String>>,
}

/// Longest path of a Unix socket on Linux: `sun_path` less its final NUL.
pub const MAX_SOCKET_PATH: usize = 107;

impl RawControl {
    /// Judges the path as written: how long a relative one ends up depends on
    /// how the configuration file was named.
    fn check(&self) -> Result<(), ConfigError> {
        let Some(socket) = &self.socket else {
            return Ok(());
        };
        if socket.is_empty() {
            return Err(invalid(
                "control.socket is empty; leave it out to have no control socket",
            ));
        }
        self.not_a_key()?;
        if socket.len() > MAX_SOCKET_PATH {
            return Err(invalid(format!(
                "control.socket must be at most {MAX_SOCKET_PATH} bytes long"
            )));
        }
        if matches!(socket.rsplit('/').next(), Some("" | "." | "..")) {
            return Err(invalid("control.socket names a directory, not a file"));
        }
        if socket.contains('\0') {
            return Err(invalid("control.socket contains a NUL"));
        }
        Ok(())
    }

    /// Refuses what may hold a PSK, put here by mistake: a socket would be made
    /// by that name, and messages would repeat it. `./` tells a relative path
    /// from those.
    fn not_a_key(&self) -> Result<(), ConfigError> {
        if self.socket.as_ref().is_some_and(|s| mask::may_hold_key(s)) {
            return Err(invalid(
                "control.socket takes a path, and this may be a PSK; write a relative path with ./ in front",
            ));
        }
        Ok(())
    }
}

/// Only the control section, for clients: they need not read the PSK.
#[derive(Deserialize)]
struct ControlOnly {
    #[serde(default)]
    control: RawControl,
}

/// Valid configuration text, as [`Config::check`] found it.
#[derive(Debug)]
pub struct Checked {
    /// Holds a stand-in key when `key_unread` is set: not for serving.
    pub config: Config,
    /// Why `psk_file` could not be read; neither it nor whether it fits
    /// `method` was then checked.
    pub key_unread: Option<String>,
}

/// Every key that has a default, with its default. Keys without one
/// (`listen`, `method`, `psk`, `psk_file`, `control.socket`) are absent.
///
/// # Errors
/// A section does not serialize; a bug.
pub(crate) fn defaults() -> Result<toml::Table, toml::ser::Error> {
    #[derive(Default, Serialize)]
    struct Sections {
        tcp: TcpConfig,
        udp: UdpConfig,
        limits: Limits,
        log: LogConfig,
        dns: DnsConfig,
        outbound: OutboundConfig,
    }
    toml::Table::try_from(Sections::default())
}

/// Configuration text. `Debug` gives only its length: an inline PSK is
/// part of it. Wiped on drop for the same reason.
pub struct Text(Zeroizing<String>);

impl Text {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Text {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Text({} bytes)", self.0.len())
    }
}

impl Config {
    /// Reads and validates a configuration file.
    ///
    /// # Errors
    /// The file or the PSK file cannot be read, or the content is invalid.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let mut config = Self::parse(&read(path)?, base_of(path))?;
        config.source = Some(path.to_owned());
        Ok(config)
    }

    /// The control socket named by a configuration file, read without the rest.
    ///
    /// # Errors
    /// The file cannot be read or parsed, or names no control socket.
    pub fn control_socket(path: &Path) -> Result<PathBuf, ConfigError> {
        let raw: ControlOnly = from_toml(&read(path)?)?;
        raw.control.not_a_key()?;
        raw.control
            .socket
            .map(|s| base_of(path).join(&*s))
            .ok_or_else(|| invalid("control.socket is not set"))
    }

    /// Parses configuration text; a relative `psk_file` is resolved against `base`.
    ///
    /// # Errors
    /// The PSK file cannot be read, or the content is invalid.
    pub fn parse(text: &str, base: &Path) -> Result<Self, ConfigError> {
        let raw = RawConfig::parse(text)?;
        let psk = raw.psk(base)?;
        raw.validate(psk, text, base)
    }

    /// Validates configuration text for the file at `path` as `load`
    /// would, except that a `psk_file` this process cannot read (one only
    /// the service can, say) is no error: the rest is checked with a
    /// stand-in key, and [`Checked::key_unread`] says why.
    ///
    /// # Errors
    /// The content is invalid.
    pub fn check(text: &str, path: &Path) -> Result<Checked, ConfigError> {
        let base = base_of(path);
        let raw = RawConfig::parse(text)?;
        let (psk, key_unread) = match raw.psk(base) {
            Ok(psk) => (psk, None),
            Err(e @ ConfigError::Read { .. }) => (
                raw.stand_in_psk()?,
                Some(format!("psk_file: {e}; the key is not checked")),
            ),
            Err(e) => return Err(e),
        };
        Ok(Checked {
            config: raw.validate(psk, text, base)?,
            key_unread,
        })
    }

    /// The PSK read from `psk_file`, masked; none when it is in the text.
    #[must_use]
    pub fn file_psk(&self) -> Option<String> {
        self.psk_file.as_ref().map(|_| mask::key(&self.psk))
    }
}

impl Checked {
    /// As [`Config::file_psk`]; none for a key that could not be read.
    #[must_use]
    pub fn file_psk(&self) -> Option<String> {
        self.config.file_psk().filter(|_| self.key_unread.is_none())
    }
}

impl RawConfig {
    fn parse(text: &str) -> Result<Self, ConfigError> {
        // Or what is written could not be read again.
        if text.len() > MAX_CONFIG_FILE {
            return Err(invalid(format!("longer than {MAX_CONFIG_FILE} bytes")));
        }
        let raw: Self = from_toml(text)?;
        check_listen(&raw.listen)?;
        Ok(raw)
    }

    fn method(&self) -> Result<Method, ConfigError> {
        Method::from_name(&self.method).ok_or_else(|| {
            invalid(format!(
                "method: use {}",
                Method::ALL.map(Method::name).join(" or ")
            ))
        })
    }

    /// The key, from the text or from the file it names.
    fn psk(&self, base: &Path) -> Result<Psk, ConfigError> {
        let method = self.method()?;
        let read;
        let encoded = match (&self.psk, &self.psk_file) {
            (Some(psk), None) => psk,
            (None, Some(file)) => {
                if mask::is_key(file) {
                    return Err(invalid(
                        "psk_file takes a path, and this is a PSK; if it is a path, write it with ./ in front",
                    ));
                }
                // It may still hold a PSK, cut short or encoded.
                let path = Zeroizing::new(base.join(&**file).into_os_string().into_vec());
                let path = Path::new(OsStr::from_bytes(&path));
                let found = leaving_no_copies(|| read_psk_file(path));
                read = found.map_err(|source| match source.kind() {
                    // A PSK is no file's name.
                    io::ErrorKind::NotFound
                    | io::ErrorKind::NotADirectory
                    | io::ErrorKind::InvalidFilename
                        if mask::may_hold_key(file) =>
                    {
                        invalid("psk_file: no such file; not repeated here, as it may be a PSK")
                    }
                    _ => ConfigError::Read {
                        path: path.display().to_string(),
                        source,
                    },
                })?;
                &read
            }
            _ => return Err(invalid("set exactly one of psk and psk_file")),
        };
        Ok(Psk::from_base64(method, encoded.trim())?)
    }

    /// A key that fits `method`, to check the rest with.
    fn stand_in_psk(&self) -> Result<Psk, ConfigError> {
        let method = self.method()?;
        Ok(Psk::new(method, &[0; 32][..method.key_len()])?)
    }

    /// The configuration, its sections checked.
    fn validate(self, psk: Psk, text: &str, base: &Path) -> Result<Config, ConfigError> {
        self.tcp.check()?;
        self.udp.check()?;
        self.limits.check(self.udp.enabled)?;
        self.dns.check()?;
        self.control.check()?;
        Ok(Config {
            listen: self.listen,
            psk,
            psk_file: self.psk_file.map(|file| base.join(&*file)),
            tcp: self.tcp,
            udp: self.udp,
            limits: self.limits,
            log: self.log,
            dns: self.dns,
            outbound: self.outbound,
            control: self.control.socket.map(|s| base.join(&*s)),
            source: None,
            text: Text(text.to_owned().into()),
        })
    }
}

/// Addresses that can all be bound at once: distinct, and no two on one port
/// where one is unspecified and takes the other's traffic. An IPv6 listener
/// serves IPv6 only (see `ssp_net`), so IPv4-mapped addresses, which only an
/// IPv4 socket could serve, are written as IPv4. A wildcard on port 0 binds a
/// free port, so it overlaps nothing; one address listed twice is refused all
/// the same.
fn check_listen(listen: &[SocketAddr]) -> Result<(), ConfigError> {
    if listen.is_empty() {
        return Err(invalid("listen: at least one address"));
    }
    for (i, addr) in listen.iter().enumerate() {
        if let Some(fault) = listen_fault(addr) {
            return Err(invalid(format!("listen: {addr} {fault}")));
        }
        for earlier in &listen[..i] {
            if addr == earlier {
                return Err(invalid(format!(
                    "listen: {earlier} and {addr} are the same address"
                )));
            }
            if let Some((wide, other)) = clash(*earlier, *addr) {
                return Err(invalid(format!(
                    "listen: {wide} already accepts connections to {other}; keep one"
                )));
            }
        }
    }
    Ok(())
}

/// What keeps `addr` from being listened on, or clients from connecting to it.
fn listen_fault(addr: &SocketAddr) -> Option<String> {
    // Linux binds an IPv4 multicast or broadcast address all the same.
    if let Some(fault) = unreachable(addr) {
        return Some(fault.to_owned());
    }
    if let IpAddr::V6(v6) = addr.ip()
        && let Some(v4) = v6.to_ipv4_mapped()
    {
        let v4 = SocketAddr::new(v4.into(), addr.port());
        return Some(format!("is IPv4-mapped; write {v4}"));
    }
    // Linux ignores the index there: two that differ only in it are one address.
    if matches!(addr, SocketAddr::V6(v6)
        if v6.scope_id() != 0 && !v6.ip().is_unicast_link_local())
    {
        return Some("has an interface index, which only a link-local address takes".to_owned());
    }
    None
}

/// Two different listen addresses that cannot both be bound, as (wide,
/// other): one port other than 0, and `wide` is the unspecified address of
/// `other`'s family.
pub(crate) fn clash(a: SocketAddr, b: SocketAddr) -> Option<(SocketAddr, SocketAddr)> {
    let covers = |w: SocketAddr, o: SocketAddr| {
        w != o
            && w.port() != 0
            && w.port() == o.port()
            && w.ip().is_unspecified()
            && w.is_ipv6() == o.is_ipv6()
    };
    if covers(a, b) {
        Some((a, b))
    } else if covers(b, a) {
        Some((b, a))
    } else {
        None
    }
}

fn base_of(path: &Path) -> &Path {
    path.parent().unwrap_or_else(|| Path::new("."))
}

/// Longest `psk_file` read; a key is 24 or 44 bytes of base64.
const MAX_PSK_FILE: usize = 4096;

/// Reads a `psk_file`. Only a regular file: opening a FIFO waits for a
/// writer, and a device such as /dev/zero never ends.
///
/// # Errors
/// The file cannot be read, is not a regular file, is longer than 4 KiB, or
/// is not valid UTF-8.
pub fn read_psk_file(path: &Path) -> io::Result<Zeroizing<String>> {
    if !std::fs::metadata(path)?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    read_text(path, MAX_PSK_FILE)
}

/// Longest configuration file, far more than one has.
const MAX_CONFIG_FILE: usize = 256 * 1024;

/// Reads the text of a configuration file, which may hold a PSK.
///
/// # Errors
/// The file cannot be read, is longer than 256 KiB, or is not valid UTF-8.
pub fn read(path: &Path) -> Result<Zeroizing<String>, ConfigError> {
    read_text(path, MAX_CONFIG_FILE).map_err(|source| ConfigError::Read {
        path: path.display().to_string(),
        source,
    })
}

/// The text at `path`, at most `max` bytes, leaving no copy of it behind.
fn read_text(path: &Path, max: usize) -> io::Result<Zeroizing<String>> {
    // Large enough from the start: growing it would leave parts behind.
    let mut bytes = Zeroizing::new(Vec::with_capacity(max + 1));
    std::fs::File::open(path)?
        .take(max as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("longer than {max} bytes"),
        ));
    }
    // Not `String::from_utf8`: its error would hold the bytes.
    match std::str::from_utf8(&bytes) {
        Ok(text) => Ok(Zeroizing::new(text.to_owned())),
        Err(e) => Err(io::Error::new(io::ErrorKind::InvalidData, e)),
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsRawFd as _;

    use super::*;
    use crate::scratch::Scratch;

    const PSK16: &str = "AAAAAAAAAAAAAAAAAAAAAA==";

    fn parse(text: &str) -> Result<Config, ConfigError> {
        Config::parse(text, Path::new("."))
    }

    #[test]
    fn toml_errors_say_where_without_the_text() {
        let key = "tcp.keepalive".parse().unwrap();
        for (text, at) in [
            // Not TOML: around the PSK's line, then on it.
            (
                format!("psk = \"{PSK16}\"\n[tcp]\nidle_timeout =\n"),
                "line 3, ",
            ),
            (format!("# é\npsk = \"é{PSK16}\n"), "line 2, column 33: "),
            (format!("psk = {PSK16}\n"), "line 1, "),
            (
                format!("psk = \"{PSK16}\"\npsk = \"{PSK16}\"\n"),
                "line 2, column 1: ",
            ),
        ] {
            let e = parse(&text).unwrap_err();
            assert!(e.to_string().starts_with(&format!("parse: {at}")), "{e}");
            for shown in [
                format!("{e} {e:?}"),
                format!(
                    "{0} {0:?}",
                    crate::keys::effective(&text, false).unwrap_err()
                ),
                format!("{0} {0:?}", crate::keys::unset(&text, &key).unwrap_err()),
            ] {
                assert!(shown.contains(at), "{shown}");
                assert!(!shown.contains(PSK16), "{shown}");
            }
        }
    }

    /// TOML, but not a configuration.
    #[test]
    fn errors_about_a_value_leave_the_psk_out() {
        const START: &str = "listen = [\"[::]:1\"]\n";
        let unpadded = PSK16.trim_end_matches('=');
        for (text, error) in [
            (format!("psk = \"{PSK16}\"\n"), "missing field `listen`"),
            (
                format!("listen = []\npks = \"{PSK16}\"\n"),
                "unknown field `pks`",
            ),
            (
                format!("listen = []\npsk = [\"{PSK16}\"]\n"),
                "invalid type: sequence",
            ),
            ("listen = [1]\n".to_owned(), "expected a string"),
            (
                "listen = [\n  \"[::1]:1\",\n  \"[fe80::1%eth0]:1\",\n]\n".to_owned(),
                "line 1, column 10: listen entry 2: use an IP address",
            ),
            // A PSK the message itself would quote.
            (format!("listen = [\"{PSK16}\"]\n"), "listen entry 1: use"),
            (
                format!("listen = [\"ss://m:{unpadded}%3D%3D@192.0.2.1:1\"]\n"),
                "listen entry 1: use",
            ),
            (
                format!("listen = []\n[dns]\nservers = [\"{unpadded}\"]\n"),
                "dns.servers entry 1: use",
            ),
            (format!("listen = \"{PSK16}\"\n"), "invalid type: string"),
            (format!("listen = []\n\"{PSK16}\" = 1\n"), "unknown field"),
            (
                format!("[tcp]\nidle_timeout = \"{PSK16}\"\n"),
                "invalid duration",
            ),
            (
                format!("{START}method = \"{PSK16}\"\n"),
                "method: use 2022-",
            ),
            (
                format!("{START}method = \"2022-blake3-aes-128-gcm\"\npsk_file = \"{PSK16}\"\n"),
                "psk_file takes a path, and this is a PSK",
            ),
        ] {
            let e = parse(&text).unwrap_err();
            let shown = format!("{e} {e:?}");
            assert!(shown.contains(error), "{shown}");
            assert!(!shown.contains(unpadded), "{shown}");
        }
    }

    #[test]
    fn defaults_read_back_as_the_defaults() {
        let text = toml::to_string(&defaults().unwrap()).unwrap();
        let config = parse(&format!(
            "listen = [\"[::]:8388\"]\nmethod = \"2022-blake3-aes-128-gcm\"\npsk = \"{PSK16}\"\n{text}"
        ))
        .unwrap();
        assert_eq!(config.tcp, TcpConfig::default());
        assert_eq!(config.udp, UdpConfig::default());
        assert_eq!(config.limits, Limits::default());
        assert_eq!(config.log, LogConfig::default());
        assert_eq!(config.dns, DnsConfig::default());
        assert_eq!(config.outbound, OutboundConfig::default());
        let debug = format!("{config:?}");
        assert!(!debug.contains(PSK16), "Debug leaves the text out");
        let length = format!("Text({} bytes)", config.text.as_str().len());
        assert!(debug.contains(&length), "{debug}");
        assert_eq!(
            crate::keys::effective(config.text.as_str(), false)
                .unwrap()
                .defaults,
            Vec::<String>::new()
        );
    }

    #[test]
    fn check_tolerates_only_an_unreadable_psk_file() {
        let path = Path::new("/nonexistent/config.toml");
        let text =
            "listen = [\"[::]:8388\"]\nmethod = \"2022-blake3-aes-256-gcm\"\npsk_file = \"psk\"\n";
        let checked = Config::check(text, path).unwrap();
        let unread = checked.key_unread.unwrap();
        assert!(
            unread.starts_with("psk_file: read /nonexistent/psk:"),
            "{unread}"
        );
        assert!(Config::check(&format!("{text}[tcp]\nkeepalive = \"1ms\"\n"), path).is_err());
        assert!(Config::parse(text, Path::new("/nonexistent")).is_err());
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
    fn shipped_example_is_valid() {
        let text = include_str!("../../../dist/config.toml").replace(
            "psk_file = \"/run/credentials/ssp.service/psk\"",
            &format!("psk = \"{PSK16}\""),
        );
        let config = parse(&text).unwrap();
        assert!(config.outbound.block_private);
        assert!(config.control.is_some());
    }

    #[test]
    fn psk_must_match_method() {
        let err = parse(&format!(
            "listen = [\"[::]:8388\"]\nmethod = \"2022-blake3-aes-256-gcm\"\npsk = \"{PSK16}\"\n"
        ))
        .unwrap_err();
        assert!(matches!(err, ConfigError::Psk(_)), "{err}");
    }

    #[test]
    fn unknown_method_lists_supported_ones() {
        let err = parse(&format!(
            "listen = [\"[::]:8388\"]\nmethod = \"2022-blake3-chacha20-poly1305\"\npsk = \"{PSK16}\"\n"
        ))
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("method: use 2022-blake3-aes-128-gcm or 2022-blake3-aes-256-gcm"),
            "{err}"
        );
    }

    /// A minimal valid configuration followed by `extra`.
    fn with(extra: &str) -> Result<Config, ConfigError> {
        parse(&format!(
            "listen = [\"[::]:8388\"]\nmethod = \"2022-blake3-aes-128-gcm\"\npsk = \"{PSK16}\"\n{extra}"
        ))
    }

    fn rejected(extra: &str, message: &str) {
        match with(extra) {
            Ok(_) => panic!("accepted: {extra}"),
            Err(e) => assert!(e.to_string().contains(message), "{extra}: {e}"),
        }
    }

    fn scratch(name: &str) -> Scratch {
        Scratch::new(&format!("config-{name}"))
    }

    #[test]
    fn a_psk_file_must_be_a_short_regular_file() {
        let dir = scratch("psk-kinds");
        let fifo = dir.join("fifo");
        let (reader, _writer) = std::io::pipe().unwrap();
        let pipe = format!("/proc/self/fd/{}", reader.as_raw_fd());
        std::os::unix::fs::symlink(pipe, &fifo).unwrap();
        let fifo_link = dir.join("fifo-link");
        std::os::unix::fs::symlink(&fifo, &fifo_link).unwrap();
        // Reading the FIFO would wait for its writer forever.
        for path in [
            fifo.as_path(),
            fifo_link.as_path(),
            Path::new("/dev/zero"),
            dir.as_ref(),
        ] {
            let e = read_psk_file(path).unwrap_err().to_string();
            assert!(e.contains("not a regular file"), "{e}");
        }
        let long = dir.join("long");
        std::fs::write(&long, vec![b'A'; MAX_PSK_FILE]).unwrap();
        assert_eq!(read_psk_file(&long).unwrap().len(), MAX_PSK_FILE);
        let file_link = dir.join("file-link");
        std::os::unix::fs::symlink(&long, &file_link).unwrap();
        assert_eq!(read_psk_file(&file_link).unwrap().len(), MAX_PSK_FILE);
        std::fs::write(&long, vec![b'A'; MAX_PSK_FILE + 1]).unwrap();
        let e = read_psk_file(&long).unwrap_err().to_string();
        assert!(e.contains("longer than 4096 bytes"), "{e}");
        // A multi-byte UTF-8 character straddling the cap still reports
        // overlong rather than invalid UTF-8.
        let mut utf8 = vec![b'A'; MAX_PSK_FILE - 1];
        utf8.extend_from_slice("中".as_bytes());
        std::fs::write(&long, utf8).unwrap();
        let e = read_psk_file(&long).unwrap_err().to_string();
        assert!(e.contains("longer than 4096 bytes"), "{e}");
        std::fs::write(&long, [0xff, 0xfe]).unwrap();
        let e = read_psk_file(&long).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::InvalidData);
        assert!(!e.to_string().contains("longer than"), "{e}");
        assert!(!format!("{e:?}").contains("254"), "the bytes: {e:?}");
    }

    #[test]
    fn a_key_with_escapes_is_refused_and_another_string_is_not() {
        let refused = "this may be a PSK; write it without backslashes";
        let full = r"\u0041".repeat(22) + "==";
        for (text, at) in [
            (format!("\na = \"{full}\""), Some("line 2, column 5")),
            (
                format!("a = [1, {{ b = \"{full}\" }}]"),
                Some("line 1, column 15"),
            ),
            (format!("[a]\n\"{full}\" = 1"), Some("line 2, column 1")),
            (
                r#"a = "MDEyMzQ1\x4ejc4OWFiY2RlZg""#.to_owned(),
                Some("line 1, column 5"),
            ),
            (r"a = 'MDEyMzQ1\x4ejc4OWFiY2RlZg'".to_owned(), None),
            (
                r#"a = "/srv/caf\xe9\"\n" # C:\Users\Me\LongEnoughToBeOne"#.to_owned(),
                None,
            ),
            (format!("a = \"{PSK16}\""), None),
        ] {
            let read = from_toml::<toml::Table>(&text).map_err(|e| e.to_string());
            match at {
                Some(at) => assert_eq!(read.unwrap_err(), format!("{at}: {refused}")),
                None => assert!(read.is_ok(), "{text}: {read:?}"),
            }
        }
    }

    #[test]
    fn a_configuration_file_is_read_up_to_its_limit() {
        let dir = scratch("long-config");
        let path = dir.join("config.toml");
        std::fs::write(&path, vec![b'#'; MAX_CONFIG_FILE]).unwrap();
        assert_eq!(read(&path).unwrap().len(), MAX_CONFIG_FILE);
        std::fs::write(&path, vec![b'#'; MAX_CONFIG_FILE + 1]).unwrap();
        let e = read(&path).unwrap_err().to_string();
        assert!(e.ends_with("longer than 262144 bytes"), "{e}");
        let text = |filler| {
            format!(
                "listen = [\"[::]:8388\"]\nmethod = \"2022-blake3-aes-128-gcm\"\npsk = \"{PSK16}\"\n#"
            ) + &"#".repeat(filler)
        };
        let room = MAX_CONFIG_FILE - text(0).len();
        parse(&text(room)).unwrap();
        let e = parse(&text(room + 1)).unwrap_err().to_string();
        assert_eq!(e, "longer than 262144 bytes");
    }

    #[test]
    fn psk_file_is_read_relative_to_the_config_and_trimmed() {
        let dir = scratch("psk");
        std::fs::write(dir.join("psk"), "\n  MDEyMzQ1Njc4OWFiY2RlZg==  \n").unwrap();
        let path = dir.join("config.toml");
        std::fs::write(
            &path,
            "listen = [\"[::]:8388\"]\nmethod = \"2022-blake3-aes-128-gcm\"\npsk_file = \"psk\"\n",
        )
        .unwrap();
        let config = Config::load(&path).unwrap();
        assert_eq!(config.source.as_deref(), Some(path.as_path()));
        assert_eq!(config.psk.as_bytes(), b"0123456789abcdef");
        std::fs::write(
            &path,
            format!("listen = [\"[::]:8388\"]\nmethod = \"2022-blake3-aes-128-gcm\"\npsk = \"{PSK16}\"\npsk_file = \"psk\"\n"),
        )
        .unwrap();
        assert!(
            Config::load(&path)
                .unwrap_err()
                .to_string()
                .contains("exactly one")
        );
        std::fs::write(
            &path,
            "listen = [\"[::]:8388\"]\nmethod = \"2022-blake3-aes-128-gcm\"\n",
        )
        .unwrap();
        assert!(
            Config::load(&path)
                .unwrap_err()
                .to_string()
                .contains("exactly one")
        );
    }

    /// The server may run from there, given a shorter name for the file.
    #[test]
    fn a_short_control_socket_is_fine_in_a_deep_directory() {
        let text = format!(
            "listen = [\"[::]:1\"]\nmethod = \"2022-blake3-aes-128-gcm\"\npsk = \"{PSK16}\"\n\
             [control]\nsocket = \"c.sock\"\n"
        );
        let deep = PathBuf::from(format!("/{}", "x".repeat(107)));
        let config = Config::parse(&text, &deep).unwrap();
        assert_eq!(config.control, Some(deep.join("c.sock")));
    }

    #[test]
    fn strategies_are_set_by_name() {
        for (name, strategy) in [
            ("prefer_ipv6", Strategy::PreferIpv6),
            ("prefer_ipv4", Strategy::PreferIpv4),
            ("ipv4_only", Strategy::Ipv4Only),
            ("ipv6_only", Strategy::Ipv6Only),
        ] {
            let config = with(&format!("[dns]\nstrategy = \"{name}\"")).unwrap();
            assert_eq!(config.dns.strategy, strategy);
        }
        assert_eq!(with("").unwrap().dns.strategy, Strategy::PreferIpv6);
    }

    #[test]
    fn scoped_dns_servers_keep_their_scope() {
        let config = with("[dns]\nservers = [\"[fe80::1%2]:53\"]\n").unwrap();
        let SocketAddr::V6(v6) = config.dns.servers[0].0 else {
            panic!("not IPv6");
        };
        assert_eq!((v6.scope_id(), v6.port()), (2, 53));
    }

    #[test]
    fn mapped_dns_servers_are_their_ipv4_address() {
        let config =
            with("[dns]\nservers = [\"::ffff:192.0.2.1\", \"[::ffff:192.0.2.2]:5353\"]\n").unwrap();
        let servers: Vec<SocketAddr> = config.dns.servers.iter().map(|s| s.0).collect();
        assert_eq!(
            servers,
            [
                "192.0.2.1:53".parse().unwrap(),
                "192.0.2.2:5353".parse().unwrap()
            ]
        );
    }

    #[test]
    fn values_that_would_break_the_server_are_rejected() {
        for (extra, message) in [
            ("[tcp]\nhandshake_timeout = \"0\"\n", "handshake_timeout"),
            (
                "[tcp]\nhandshake_timeout = \"18446744073709551615s\"\n",
                "invalid duration",
            ),
            ("[tcp]\nconnect_timeout = \"0\"\n", "connect_timeout"),
            ("[tcp]\nfallback_delay = \"9ms\"\n", "at least 10ms"),
            ("[tcp]\nreject_hold = \"9s\"\n", "reject_hold"),
            ("[tcp]\nkeepalive_interval = \"0s\"\n", "keepalive_interval"),
            ("[tcp]\nkeepalive = \"500ms\"\n", "tcp.keepalive must"),
            ("[tcp]\nkeepalive = \"1500ms\"\n", "tcp.keepalive must"),
            (
                "[tcp]\nkeepalive_interval = \"32768s\"\n",
                "keepalive_interval",
            ),
            ("[tcp]\nkeepalive_retries = 0\n", "keepalive_retries"),
            ("[tcp]\nkeepalive_retries = 128\n", "keepalive_retries"),
            ("[udp]\ntimeout = \"0\"\n", "udp.timeout"),
            ("[limits]\nmax_connections = 0\n", "limits"),
            ("[limits]\nmax_udp_sessions = 0\n", "max_udp_sessions"),
            ("[limits]\nsalt_pool = 0\n", "limits"),
            ("[dns]\ntimeout = \"0\"\n", "dns: timeout"),
            ("[dns]\ncache_size = 0\n", "dns: timeout"),
            (
                "[dns]\ntimeout = \"20001ms\"\n",
                "dns.timeout must be at most 20s",
            ),
            ("[dns]\nmin_ttl = \"2m\"\nmax_ttl = \"1m\"\n", "min_ttl"),
            ("[dns]\nservers = [\"1.1.1.1:0\"]\n", "other than 0"),
            ("[dns]\nservers = [\"fe80::1\"]\n", "interface index"),
            ("[dns]\nservers = [\"[fe80::1]:53\"]\n", "interface index"),
            ("[dns]\nservers = [\"224.0.0.251\"]\n", "one host's"),
            (
                "[dns]\nservers = [\"[::ffff:255.255.255.255]:53\"]\n",
                "one host's",
            ),
            ("[control]\nsocket = \"\"\n", "control.socket is empty"),
            (
                &format!("[control]\nsocket = \"/{}\"\n", "x".repeat(107)),
                "control.socket must be at most 107 bytes",
            ),
            ("[control]\nsocket = \"/run/ssp/\"\n", "names a directory"),
            ("[control]\nsocket = \".\"\n", "names a directory"),
            ("[control]\nsocket = \"run/..\"\n", "names a directory"),
            ("[control]\nsocket = \"a\\U00000000b\"\n", "contains a NUL"),
        ] {
            rejected(extra, message);
        }
        // The edges of each range are fine; keepalive off ignores the rest.
        for extra in [
            "[tcp]\nreject_hold = \"10s\"\nkeepalive = \"1s\"\nkeepalive_interval = \"32767s\"\nkeepalive_retries = 127\n",
            "[tcp]\nkeepalive_retries = 1\nfallback_delay = \"10ms\"\n",
            "[tcp]\nkeepalive = \"0\"\nkeepalive_interval = \"0\"\nkeepalive_retries = 0\n",
            "[dns]\nmin_ttl = \"1m\"\nmax_ttl = \"1m\"\ntimeout = \"20s\"\n",
            "[udp]\nenabled = false\ntimeout = \"0\"\n[limits]\nmax_udp_sessions = 0\n",
            "[dns]\nservers = [\"[fe80::1%2]:53\", \"169.254.0.1\"]\n",
            &format!("[control]\nsocket = \"/{}\"\n", "x".repeat(106)),
        ] {
            with(extra).unwrap();
        }
    }

    #[test]
    fn listen_addresses_must_be_bindable_together() {
        let listen = |addrs: &[&str]| {
            check_listen(&addrs.iter().map(|a| a.parse().unwrap()).collect::<Vec<_>>())
                .map_err(|e| e.to_string())
        };
        assert!(listen(&[]).is_err());
        assert!(
            listen(&["[::]:1", "[::]:1"])
                .unwrap_err()
                .contains("same address")
        );
        for mapped in ["[::ffff:127.0.0.1]:1", "[::ffff:0.0.0.0]:1"] {
            assert!(
                listen(&["[::]:2", mapped])
                    .unwrap_err()
                    .contains("IPv4-mapped; write "),
                "{mapped}"
            );
        }
        for (unusable, error) in [
            ("[fe80::1]:1", "add its interface index"),
            ("[::1%5]:1", "only a link-local address takes"),
            ("[ff02::1%2]:1", "multicast"),
            ("224.0.0.1:1", "multicast"),
            ("255.255.255.255:1", "broadcast"),
            ("[::ffff:224.0.0.1]:1", "multicast"),
        ] {
            assert!(
                listen(&[unusable]).unwrap_err().contains(error),
                "{unusable}"
            );
        }
        for clash in [
            ["[::]:1", "[::1]:1"],
            ["[::1]:1", "[::]:1"],
            ["0.0.0.0:1", "127.0.0.1:1"],
        ] {
            assert!(
                listen(&clash).unwrap_err().contains("already accepts"),
                "{clash:?}"
            );
        }
        for fine in [
            // Each wildcard serves its own family only.
            ["[::]:1", "0.0.0.0:1"],
            ["127.0.0.1:1", "[::]:1"],
            ["0.0.0.0:1", "[::1]:1"],
            ["127.0.0.1:1", "[::1]:1"],
            ["[::]:0", "[::1]:0"],
            ["[fe80::1%2]:1", "169.254.0.1:1"],
            ["[fe80::1%2]:1", "[fe80::1%3]:1"],
        ] {
            listen(&fine).unwrap();
        }
    }

    #[test]
    fn dns_settings_reach_the_cache() {
        let config = with(
            "[dns]\nmin_ttl = \"1s\"\nmax_ttl = \"2s\"\nnegative_ttl = \"3s\"\nstale = \"4s\"\ncache_size = 5\n",
        )
        .unwrap();
        assert_eq!(
            config.dns.cache(),
            CacheConfig {
                min_ttl: Duration::from_secs(1),
                max_ttl: Duration::from_secs(2),
                negative_ttl: Duration::from_secs(3),
                stale: Duration::from_secs(4),
                capacity: 5,
            }
        );
    }
}
