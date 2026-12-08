//! Configuration file (TOML). Unknown keys are errors.

use std::{
    fmt,
    io::Read as _,
    net::{IpAddr, SocketAddr},
    ops::RangeInclusive,
    path::{Path, PathBuf},
    str::FromStr,
    time::Duration,
};

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use ss2022::{Method, Psk};
use ssp_dns::CacheConfig;
use ssp_route::{HeadlessRuleOptions, Router, RuleOptions, RuleSet, Strategy};

use crate::fetch::{self, Url};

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
    pub dns: DnsConfig,
    pub route: Route,
    /// Unix socket for `ssp status` and `ssp reload`; none when unset.
    pub control: Option<PathBuf>,
    /// The file this was loaded from; reloads read it again.
    pub source: Option<PathBuf>,
    /// The text it was parsed from, for `ssp config show --live` and
    /// `ssp config diff`; kept as text, the smallest form of it.
    pub text: Text,
}

/// Outbound tags rules may name, by index.
pub const OUTBOUNDS: [&str; 2] = ["direct", "block"];
pub const OUTBOUND_BLOCK: usize = 1;

/// Compiled routing: rules with their rule-sets loaded.
#[derive(Debug)]
pub struct Route {
    pub router: Router,
    /// Rule-set tags, by index in the router.
    pub tags: Vec<String>,
    /// Outbound used when no rule decides.
    pub final_outbound: usize,
    /// Refuse to connect to loopback, private, link-local and similar
    /// addresses, whatever the rules say (a domain can resolve to them).
    pub block_private: bool,
    /// Rule-sets downloaded and kept up to date at run time.
    pub remotes: Vec<Remote>,
    /// Rule-sets read from files, reloaded when the file changes.
    pub locals: Vec<Local>,
    /// Problems worth a warning that do not stop the server.
    pub warnings: Vec<String>,
}

/// A remote rule-set: where it comes from and where its copy is kept.
#[derive(Debug, Clone)]
pub struct Remote {
    /// Index of the set in the router.
    pub index: usize,
    pub tag: String,
    pub url: Url,
    pub binary: bool,
    pub update_interval: Duration,
    /// The last good download; loaded at start so the server does not wait
    /// for the network.
    pub cache: PathBuf,
    /// The `ETag` of `cache`, for revalidation.
    pub etag: PathBuf,
    /// The URL `cache` was downloaded from: a copy from another URL, after
    /// the configuration changed it, is not this set.
    pub origin: PathBuf,
    /// `cache` as it was when loaded; a later copy is read again. `None`
    /// when no usable copy was loaded, so the download starts at once.
    pub loaded: Option<Stamp>,
}

/// Why a remote rule-set's kept copy was not loaded.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CacheError {
    /// Nothing downloaded yet: the download starts at once.
    #[error("not downloaded yet")]
    Missing,
    #[error("{0}")]
    Unusable(String),
}

/// Where the cached copy of a remote rule-set came from, by its `origin` file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// This set's URL.
    Url,
    /// No record: a copy kept from before origins were recorded. It is used
    /// as before but downloaded again at once.
    Unknown,
    /// Another URL, or a download from this URL over another URL's copy
    /// that did not finish storing.
    Other,
}

impl Remote {
    /// The cached copy, when it parses and `origin` vouches for it the same
    /// way before and after the read: a download over another URL's copy
    /// empties the origin before it replaces the copy, and one over this
    /// URL's copy leaves it, as both copies are from this URL. Records the
    /// version read in `loaded`, taken before the read.
    ///
    /// # Errors
    /// No copy, one this set cannot use, or one that does not parse.
    pub fn load_cache(&mut self) -> Result<RuleSet, CacheError> {
        self.loaded = None;
        let origin = self.origin();
        let stamp = Stamp::of(&self.cache);
        let bytes = read_capped(&self.cache).map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => CacheError::Missing,
            _ => CacheError::Unusable(e.to_string()),
        })?;
        if origin == Origin::Other || self.origin() != origin {
            return Err(CacheError::Unusable(
                "cached copy is not from this url".to_owned(),
            ));
        }
        let set = parse_set(&bytes, self.binary)
            .map_err(|e| CacheError::Unusable(format!("cached copy unusable ({e})")))?;
        self.loaded = stamp;
        Ok(set)
    }

    /// What `origin` says about the cached copy. The recorded URL is parsed
    /// before it is compared, so one that differs only where `Url::parse`
    /// normalizes (scheme and host case, IPv6 form, bytes it percent-encodes)
    /// still counts.
    #[must_use]
    pub fn origin(&self) -> Origin {
        match std::fs::read_to_string(&self.origin) {
            Ok(s) if Url::parse(s.trim()).is_ok_and(|url| url == self.url) => Origin::Url,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Origin::Unknown,
            _ => Origin::Other,
        }
    }
}

/// A rule-set file and the version of it that was loaded.
#[derive(Debug, Clone)]
pub struct Local {
    /// Index of the set in the router.
    pub index: usize,
    pub tag: String,
    pub path: PathBuf,
    pub binary: bool,
    /// Taken before reading, so a change during the read is seen later.
    pub loaded: Option<Stamp>,
}

/// What identifies a version of a file without reading it: editors either
/// rewrite in place (size, mtime) or rename a new file over it (inode).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stamp {
    modified: Option<std::time::SystemTime>,
    len: u64,
    inode: u64,
}

impl Stamp {
    /// `None` when the file cannot be read.
    #[must_use]
    pub fn of(path: &Path) -> Option<Self> {
        use std::os::unix::fs::MetadataExt as _;
        let meta = std::fs::metadata(path).ok()?;
        Some(Self {
            modified: meta.modified().ok(),
            len: meta.len(),
            inode: meta.ino(),
        })
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct RawRoute {
    rules: Vec<RuleOptions>,
    rule_set: Vec<RawRuleSet>,
    #[serde(rename = "final")]
    final_outbound: String,
    block_private: bool,
    /// Directory for downloaded rule-sets; needed when any is remote.
    cache_dir: Option<String>,
}

impl Default for RawRoute {
    fn default() -> Self {
        Self {
            rules: Vec::new(),
            rule_set: Vec::new(),
            final_outbound: OUTBOUNDS[0].into(),
            block_private: true,
            cache_dir: None,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRuleSet {
    tag: String,
    #[serde(rename = "type")]
    kind: SetKind,
    /// Defaults from the file extension.
    format: Option<SetFormat>,
    path: Option<String>,
    url: Option<String>,
    update_interval: Option<Span>,
    #[serde(default)]
    rules: Vec<HeadlessRuleOptions>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
enum SetKind {
    /// Rules written in the configuration.
    Inline,
    /// A file, reloaded when it changes.
    Local,
    /// Downloaded and kept up to date.
    Remote,
}

impl fmt::Display for SetKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Inline => "inline",
            Self::Local => "local",
            Self::Remote => "remote",
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
enum SetFormat {
    /// sing-box `.srs`.
    Binary,
    /// sing-box JSON.
    Source,
}

const DEFAULT_UPDATE_INTERVAL: Duration = Duration::from_hours(24);

impl RawRoute {
    fn compile(self, base: &Path) -> Result<Route, ConfigError> {
        let invalid = |msg: String| ConfigError::Invalid(msg);
        let mut tags: Vec<&str> = Vec::new();
        for set in &self.rule_set {
            if tags.contains(&set.tag.as_str()) {
                return Err(invalid(format!(
                    "route.rule_set: duplicate tag {:?}",
                    set.tag
                )));
            }
            tags.push(&set.tag);
        }
        let mut router = Router::compile(&self.rules, &tags, &OUTBOUNDS)
            .map_err(|e| invalid(format!("route.{e}")))?;
        let cache_dir = self.cache_dir.as_deref().map(|d| base.join(d));
        let mut warnings = Vec::new();
        let mut remotes = Vec::new();
        let mut locals = Vec::new();
        for (index, raw) in self.rule_set.iter().enumerate() {
            let context = |e: String| invalid(format!("route.rule_set {:?}: {e}", raw.tag));
            let set = match raw.kind {
                SetKind::Remote => {
                    let mut remote = raw.remote(index, cache_dir.as_deref()).map_err(context)?;
                    // A missing copy is not worth a warning: the download
                    // starts with the server, and fails loudly if it fails.
                    let set = match remote.load_cache() {
                        Ok(set) => Some(set),
                        Err(CacheError::Missing) => None,
                        Err(why) => {
                            warnings.push(format!(
                                "rule-set {:?}: {why}; matching nothing until downloaded",
                                raw.tag
                            ));
                            None
                        }
                    };
                    if !remote.url.https {
                        warnings.push(format!(
                            "rule-set {:?}: downloaded without TLS, anyone on the path can change it",
                            raw.tag
                        ));
                    }
                    remotes.push(remote);
                    set
                }
                SetKind::Local => {
                    let local = raw.local(index, base).map_err(context)?;
                    let bytes = read_capped(&local.path)
                        .map_err(|e| context(format!("read {}: {e}", local.path.display())))?;
                    let set = parse_set(&bytes, local.binary)
                        .map_err(|e| context(format!("{}: {e}", local.path.display())))?;
                    locals.push(local);
                    Some(set)
                }
                SetKind::Inline => Some(raw.inline().map_err(context)?),
            };
            let Some(set) = set else { continue };
            warnings.extend(client_only_warning(&raw.tag, &set));
            router.set_rule_set(index, std::sync::Arc::new(set));
        }
        let final_outbound = OUTBOUNDS
            .iter()
            .position(|t| *t == self.final_outbound)
            .ok_or_else(|| {
                invalid(format!(
                    "route.final {:?}: use direct or block",
                    self.final_outbound
                ))
            })?;
        Ok(Route {
            router,
            tags: self.rule_set.into_iter().map(|s| s.tag).collect(),
            final_outbound,
            block_private: self.block_private,
            remotes,
            locals,
            warnings,
        })
    }
}

/// Reads a rule-set file, refusing one larger than a download may be
/// before reading it all: the parser would refuse it anyway.
///
/// # Errors
/// The file cannot be read or is too large.
pub fn read_capped(path: &Path) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(u64::try_from(fetch::MAX_BODY + 1).unwrap_or(u64::MAX))
        .read_to_end(&mut bytes)?;
    if bytes.len() > fetch::MAX_BODY {
        return Err(std::io::Error::other(format!(
            "larger than {} bytes",
            fetch::MAX_BODY
        )));
    }
    Ok(bytes)
}

/// A warning for a rule-set with conditions that only a client can evaluate.
#[must_use]
pub fn client_only_warning(tag: &str, set: &RuleSet) -> Option<String> {
    let fields = set.client_only_fields();
    (!fields.is_empty()).then(|| {
        format!(
            "rule-set {tag:?}: conditions on {} never match on a server",
            fields.join(", ")
        )
    })
}

/// Parses rule-set bytes in either format.
///
/// # Errors
/// The content is not a valid rule-set.
pub fn parse_set(bytes: &[u8], binary: bool) -> Result<RuleSet, String> {
    if binary {
        RuleSet::from_binary(bytes)
    } else {
        RuleSet::from_json(bytes)
    }
    .map_err(|e| e.to_string())
}

impl RawRuleSet {
    fn check_fields(&self, wanted: &[&str]) -> Result<(), String> {
        let fields = [
            ("path", self.path.is_some()),
            ("url", self.url.is_some()),
            ("rules", !self.rules.is_empty()),
            ("format", self.format.is_some()),
            ("update_interval", self.update_interval.is_some()),
        ];
        match fields.iter().find(|(f, set)| *set && !wanted.contains(f)) {
            Some((field, _)) => Err(format!("{field} does not apply to type \"{}\"", self.kind)),
            None => Ok(()),
        }
    }

    /// `binary` from the `format` field, else from the extension of `name`.
    fn binary(&self, name: &str) -> Result<bool, String> {
        match self.format {
            Some(SetFormat::Binary) => Ok(true),
            Some(SetFormat::Source) => Ok(false),
            None => match Path::new(name).extension().and_then(|e| e.to_str()) {
                Some(e) if e.eq_ignore_ascii_case("srs") => Ok(true),
                Some(e) if e.eq_ignore_ascii_case("json") => Ok(false),
                _ => Err("set format to binary or source".into()),
            },
        }
    }

    fn inline(&self) -> Result<RuleSet, String> {
        self.check_fields(&["rules"])?;
        RuleSet::from_rules(&self.rules).map_err(|e| e.to_string())
    }

    fn local(&self, index: usize, base: &Path) -> Result<Local, String> {
        self.check_fields(&["path", "format"])?;
        let path = base.join(self.path.as_deref().ok_or("type \"local\" needs a path")?);
        let binary = self.binary(&path.to_string_lossy())?;
        Ok(Local {
            index,
            tag: self.tag.clone(),
            loaded: Stamp::of(&path),
            path,
            binary,
        })
    }

    fn remote(&self, index: usize, cache_dir: Option<&Path>) -> Result<Remote, String> {
        self.check_fields(&["url", "format", "update_interval"])?;
        let url = Url::parse(self.url.as_deref().ok_or("type \"remote\" needs a url")?)?;
        let binary = self.binary(url.path.split('?').next().unwrap_or_default())?;
        let dir = cache_dir.ok_or("remote rule-sets need route.cache_dir")?;
        if self.tag.is_empty()
            || !self
                .tag
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
            || self.tag.starts_with('.')
        {
            return Err("tags of remote rule-sets name files: use letters, digits, - _ .".into());
        }
        let update_interval = self
            .update_interval
            .map_or(DEFAULT_UPDATE_INTERVAL, Span::get);
        if update_interval.is_zero() {
            return Err("update_interval must be positive".into());
        }
        // The ETag and origin belong to one copy, so each format has its own.
        let name = format!("{}.{}", self.tag, if binary { "srs" } else { "json" });
        Ok(Remote {
            index,
            tag: self.tag.clone(),
            binary,
            update_interval,
            cache: dir.join(&name),
            etag: dir.join(format!("{name}.etag")),
            origin: dir.join(format!("{name}.url")),
            loaded: None,
            url,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct DnsConfig {
    /// `ip` or `ip:port`, a link-local one with its interface index
    /// (`[fe80::1%2]:53`); empty means the nameservers in /etc/resolv.conf.
    pub servers: Vec<DnsServer>,
    /// Whole lookup, across servers and retries.
    pub timeout: Span,
    /// Default address family policy for domain destinations.
    pub strategy: DnsStrategy,
    /// TTL bounds for cached answers.
    pub min_ttl: Span,
    pub max_ttl: Span,
    /// Lifetime of a negative answer (also the cap when the server gives one).
    pub negative_ttl: Span,
    /// How long past expiry an answer is still served while it refreshes; 0 disables.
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
            strategy: DnsStrategy(Strategy::AsIs),
            min_ttl: Span(cache.min_ttl),
            max_ttl: Span(cache.max_ttl),
            negative_ttl: Span(cache.negative_ttl),
            stale: Span(cache.stale),
            cache_size: cache.capacity,
        }
    }
}

impl DnsConfig {
    fn check(&self) -> Result<(), String> {
        if self.timeout.get().is_zero() || self.cache_size == 0 {
            return Err("dns: timeout and cache_size must be positive".into());
        }
        if self.min_ttl.get() > self.max_ttl.get() {
            return Err("dns.min_ttl must not exceed dns.max_ttl".into());
        }
        Ok(())
    }

    #[must_use]
    pub fn cache(&self) -> CacheConfig {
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

impl<'de> Deserialize<'de> for DnsServer {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse::<SocketAddr>()
            .or_else(|_| s.parse::<IpAddr>().map(|ip| SocketAddr::new(ip, 53)))
            .ok()
            .filter(|addr| addr.port() != 0)
            // Without an interface a link-local address cannot be reached.
            .filter(|addr| {
                !matches!(addr, SocketAddr::V6(v6)
                    if v6.ip().is_unicast_link_local() && v6.scope_id() == 0)
            })
            // A mapped address is its IPv4 address, dialed over an IPv4
            // socket; any other address keeps its scope.
            .map(|addr| match addr.ip().to_canonical() {
                IpAddr::V4(v4) => Self(SocketAddr::new(v4.into(), addr.port())),
                IpAddr::V6(_) => Self(addr),
            })
            .ok_or_else(|| {
                de::Error::custom(format!(
                    "dns server {s:?}: use an IP address, with an optional port other than 0; \
                     a link-local address needs an interface index, as in [fe80::1%2]:53"
                ))
            })
    }
}

/// `as_is`, `prefer_ipv4`, `prefer_ipv6`, `ipv4_only` or `ipv6_only`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DnsStrategy(pub Strategy);

impl Serialize for DnsStrategy {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.0.name())
    }
}

impl<'de> Deserialize<'de> for DnsStrategy {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Strategy::from_name(&s).map(Self).ok_or_else(|| {
            de::Error::custom(format!(
                "strategy {s:?}: use as_is, prefer_ipv4, prefer_ipv6, ipv4_only or ipv6_only"
            ))
        })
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
    /// Each connection attempt; a domain may get several (Happy Eyeballs).
    pub connect_timeout: Span,
    /// Happy Eyeballs: start the next address after this long without an answer.
    pub fallback_delay: Span,
    /// 0 disables keepalive.
    pub keepalive: Span,
    pub keepalive_interval: Span,
    pub keepalive_retries: u32,
    /// 0 disables the idle timeout; keepalive still reaps dead peers.
    pub idle_timeout: Span,
    /// Idle limit once one direction has closed; `idle_timeout` still applies
    /// if it is shorter.
    pub half_close_timeout: Span,
    /// TCP Fast Open queue on listeners; 0 disables.
    pub fast_open: u32,
    /// Use TCP Fast Open (`MSG_FASTOPEN`) on outbound connections when the
    /// client's first bytes are a TLS `ClientHello`; requires kernel client TFO
    /// (`net.ipv4.tcp_fastopen` bit 1) and falls back to plain `connect` when
    /// unsupported.
    pub fast_open_connect: bool,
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
            fast_open_connect: false,
        }
    }
}

/// Linux bounds on `TCP_KEEPIDLE` and `TCP_KEEPINTVL` (whole seconds) and on
/// `TCP_KEEPCNT`; outside them setsockopt fails and so would every connection.
const KEEPALIVE_SECS: RangeInclusive<u64> = 1..=32_767;
const KEEPALIVE_RETRIES: RangeInclusive<u32> = 1..=127;

impl TcpConfig {
    fn check(&self) -> Result<(), String> {
        if self.handshake_timeout.get().is_zero() || self.connect_timeout.get().is_zero() {
            return Err("tcp: handshake_timeout and connect_timeout must be positive".into());
        }
        if self.reject_hold.get() < self.handshake_timeout.get() {
            return Err("tcp.reject_hold must be at least handshake_timeout".into());
        }
        if self.keepalive.nonzero().is_some() {
            for (name, span) in [
                ("keepalive", self.keepalive),
                ("keepalive_interval", self.keepalive_interval),
            ] {
                let d = span.get();
                if d.subsec_nanos() != 0 || !KEEPALIVE_SECS.contains(&d.as_secs()) {
                    return Err(format!(
                        "tcp.{name} must be whole seconds from {}s to {}s",
                        KEEPALIVE_SECS.start(),
                        KEEPALIVE_SECS.end()
                    ));
                }
            }
            if !KEEPALIVE_RETRIES.contains(&self.keepalive_retries) {
                return Err(format!(
                    "tcp.keepalive_retries must be from {} to {}",
                    KEEPALIVE_RETRIES.start(),
                    KEEPALIVE_RETRIES.end()
                ));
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
    fn check(&self) -> Result<(), String> {
        if self.enabled && self.timeout.get().is_zero() {
            return Err("udp.timeout must be positive; udp.enabled = false turns UDP off".into());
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
    /// every connection is authenticated is the new one refused.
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
    fn check(&self, udp: bool) -> Result<(), String> {
        if self.max_connections == 0 || self.salt_pool == 0 {
            return Err("limits: max_connections and salt_pool must be positive".into());
        }
        if udp && self.max_udp_sessions == 0 {
            return Err(
                "limits.max_udp_sessions must be positive; udp.enabled = false turns UDP off"
                    .into(),
            );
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
    /// info; off, they are logged at debug.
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
}

impl fmt::Display for LogLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl FromStr for LogLevel {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        Self::ALL
            .into_iter()
            .find(|l| l.name() == s)
            .ok_or_else(|| format!("log level {s:?}: use error, warn, info, debug or trace"))
    }
}

/// A span of time in Go's duration syntax, as in sing-box: `300ms`, `1.5s`,
/// `1h30m`; a bare `0` is zero. At most `u64::MAX` nanoseconds (about 584
/// years), so adding one to an `Instant` cannot overflow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span(Duration);

impl Span {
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

impl FromStr for Span {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        ssp_route::parse_duration(s)
            .map(Self)
            .map_err(|e| format!("{e}: write it as 300ms, 1.5s, 10s, 5m or 1h30m"))
    }
}

/// A form `FromStr` reads back, whole units from the largest down: `0s`,
/// `300ms`, `1h30m`, `1s500ms`.
impl fmt::Display for Span {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let nanos = self.0.as_nanos();
        if nanos == 0 {
            return f.write_str("0s");
        }
        // Each unit takes what the larger ones leave; below a second the
        // largest unit that divides the rest exactly, so 1.5s is 1s500ms.
        let mut rest = nanos;
        for (unit, scale) in [
            ("h", 3_600_000_000_000),
            ("m", 60_000_000_000),
            ("s", 1_000_000_000),
        ] {
            if rest >= scale {
                write!(f, "{}{unit}", rest / scale)?;
                rest %= scale;
            }
        }
        if rest > 0 {
            let (unit, scale) = [("ms", 1_000_000), ("us", 1_000), ("ns", 1)]
                .into_iter()
                .find(|(_, scale)| rest.is_multiple_of(*scale))
                .unwrap_or(("ns", 1));
            write!(f, "{}{unit}", rest / scale)?;
        }
        Ok(())
    }
}

impl Serialize for Span {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Span {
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
    #[serde(default)]
    dns: DnsConfig,
    #[serde(default)]
    route: RawRoute,
    #[serde(default)]
    control: RawControl,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawControl {
    socket: Option<String>,
}

/// Only the control section, for clients: they need not read the PSK or rule-sets.
#[derive(Deserialize)]
struct ControlOnly {
    #[serde(default)]
    control: RawControl,
}

/// Valid configuration text, as [`Config::check`] found it.
#[derive(Debug)]
pub struct Checked {
    /// Holds a stand-in key when `key_checked` is false: not for serving.
    pub config: Config,
    /// The PSK file's, then the configuration's.
    pub warnings: Vec<String>,
    /// The key was read and checked against `method`: false when
    /// `psk_file` could not be read, and then neither were checked.
    pub key_checked: bool,
}

/// Every key that has a default, with its default: the sections and the
/// scalar keys of `route`. Keys without one (`listen`, `method`, `psk`,
/// `psk_file`, `control.socket`, `route.cache_dir`) are absent.
///
/// # Errors
/// A section does not serialize; a bug.
pub(crate) fn defaults() -> Result<toml::Table, String> {
    fn section(value: impl Serialize) -> Result<toml::Value, String> {
        toml::Value::try_from(value).map_err(|e| format!("default values: {e}"))
    }
    let route = RawRoute::default();
    let mut table = toml::Table::new();
    table.insert("tcp".into(), section(TcpConfig::default())?);
    table.insert("udp".into(), section(UdpConfig::default())?);
    table.insert("limits".into(), section(Limits::default())?);
    table.insert("log".into(), section(LogConfig::default())?);
    table.insert("dns".into(), section(DnsConfig::default())?);
    let mut routing = toml::Table::new();
    routing.insert("final".into(), route.final_outbound.into());
    routing.insert("block_private".into(), route.block_private.into());
    routing.insert("rules".into(), toml::Value::Array(Vec::new()));
    routing.insert("rule_set".into(), toml::Value::Array(Vec::new()));
    table.insert("route".into(), routing.into());
    Ok(table)
}

/// Configuration text. `Debug` gives only its length: an inline PSK is
/// part of it.
pub struct Text(Box<str>);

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
        let text = read(path)?;
        let mut config = Self::parse(&text, base_of(path))?;
        config.source = Some(path.to_owned());
        Ok(config)
    }

    /// The control socket named by a configuration file, read without the rest.
    ///
    /// # Errors
    /// The file cannot be read or parsed, or names no control socket.
    pub fn control_socket(path: &Path) -> Result<PathBuf, ConfigError> {
        let raw: ControlOnly = toml::from_str(&read(path)?)?;
        raw.control
            .socket
            .map(|s| base_of(path).join(s))
            .ok_or_else(|| ConfigError::Invalid("control.socket is not set".into()))
    }

    /// Parses configuration text; a relative `psk_file` is resolved against `base`.
    ///
    /// # Errors
    /// The PSK file cannot be read, or the content is invalid.
    pub fn parse(text: &str, base: &Path) -> Result<Self, ConfigError> {
        Self::build(text, base, false).map(|(config, _)| config)
    }

    /// Validates configuration text for the file at `path` as `load`
    /// would, except that a `psk_file` this process cannot read (one only
    /// the service can, say) is a warning: the rest is checked with a
    /// stand-in key, and [`Checked::key_checked`] is false.
    ///
    /// # Errors
    /// The content is invalid.
    pub fn check(text: &str, path: &Path) -> Result<Checked, ConfigError> {
        let (config, unread) = Self::build(text, base_of(path), true)?;
        let key_checked = unread.is_none();
        let mut warnings = Vec::from_iter(unread);
        warnings.extend(config.route.warnings.iter().cloned());
        Ok(Checked {
            config,
            warnings,
            key_checked,
        })
    }

    /// `parse`, and with `lenient` a warning in place of an unreadable
    /// `psk_file`.
    fn build(
        text: &str,
        base: &Path,
        lenient: bool,
    ) -> Result<(Self, Option<String>), ConfigError> {
        let raw: RawConfig = toml::from_str(text)?;
        let invalid = ConfigError::Invalid;
        check_listen(&raw.listen).map_err(invalid)?;
        let Some(method) = Method::from_name(&raw.method) else {
            return Err(invalid(format!(
                "method {:?}: use {}",
                raw.method,
                Method::ALL.map(Method::name).join(" or ")
            )));
        };
        let mut unread = None;
        let encoded = match (raw.psk, raw.psk_file) {
            (Some(psk), None) => psk,
            (None, Some(file)) => {
                let path = base.join(file);
                match read_psk_file(&path).map_err(|source| ConfigError::Read {
                    path: path.display().to_string(),
                    source,
                }) {
                    Ok(encoded) => encoded,
                    Err(e) if lenient => {
                        unread = Some(format!("psk_file: {e}; the key is not checked"));
                        base64::Engine::encode(
                            &base64::engine::general_purpose::STANDARD,
                            vec![0; method.key_len()],
                        )
                    }
                    Err(e) => return Err(e),
                }
            }
            _ => return Err(invalid("set exactly one of psk and psk_file".into())),
        };
        let psk =
            Psk::from_base64(method, encoded.trim()).map_err(|e| invalid(format!("psk: {e}")))?;
        raw.tcp.check().map_err(invalid)?;
        raw.udp.check().map_err(invalid)?;
        raw.limits.check(raw.udp.enabled).map_err(invalid)?;
        raw.dns.check().map_err(invalid)?;
        let config = Self {
            listen: raw.listen,
            psk,
            tcp: raw.tcp,
            udp: raw.udp,
            limits: raw.limits,
            log: raw.log,
            dns: raw.dns,
            route: raw.route.compile(base)?,
            control: raw.control.socket.map(|s| base.join(s)),
            source: None,
            text: Text(text.into()),
        };
        Ok((config, unread))
    }
}

/// Addresses that can all be bound at once: distinct, and no two on one port
/// where one is unspecified and takes the other's traffic. An IPv6 listener
/// serves IPv6 only (see `ssp_net`), so IPv4-mapped addresses, which only an
/// IPv4 socket could serve, are written as IPv4. A wildcard on port 0 binds a
/// free port, so it overlaps nothing; one address listed twice is refused all
/// the same.
fn check_listen(listen: &[SocketAddr]) -> Result<(), String> {
    if listen.is_empty() {
        return Err("listen: at least one address".into());
    }
    for (i, addr) in listen.iter().enumerate() {
        if let IpAddr::V6(v6) = addr.ip()
            && let Some(v4) = v6.to_ipv4_mapped()
        {
            return Err(format!(
                "listen: {addr} is IPv4-mapped; write {}",
                SocketAddr::new(v4.into(), addr.port())
            ));
        }
        for earlier in &listen[..i] {
            if addr == earlier {
                return Err(format!("listen: {earlier} and {addr} are the same address"));
            }
            if let Some((wide, other)) = clash(*earlier, *addr) {
                return Err(format!(
                    "listen: {wide} already accepts connections to {other}; keep one"
                ));
            }
        }
    }
    Ok(())
}

/// Two different listen addresses that cannot both be bound, as (wide,
/// other): one port other than 0, and `wide` is the unspecified address of
/// `other`'s family.
#[must_use]
pub fn clash(a: SocketAddr, b: SocketAddr) -> Option<(SocketAddr, SocketAddr)> {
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
pub fn read_psk_file(path: &Path) -> std::io::Result<String> {
    if !std::fs::metadata(path)?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(MAX_PSK_FILE as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_PSK_FILE {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("longer than {MAX_PSK_FILE} bytes"),
        ));
    }
    String::from_utf8(bytes).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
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
    use crate::scratch::Scratch;

    const PSK16: &str = "AAAAAAAAAAAAAAAAAAAAAA==";

    fn parse(text: &str) -> Result<Config, ConfigError> {
        Config::parse(text, Path::new("."))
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
        let route = RawRoute::default();
        assert_eq!(OUTBOUNDS[config.route.final_outbound], route.final_outbound);
        assert_eq!(config.route.block_private, route.block_private);
        // Every key of every section, so `config show` lists them all.
        let tcp = toml::Table::try_from(TcpConfig::default()).unwrap();
        assert_eq!(tcp.len(), 11);
        assert!(
            !format!("{config:?}").contains(PSK16),
            "Debug leaves the text out"
        );
        assert_eq!(
            crate::keys::effective(config.text.as_str(), false)
                .unwrap()
                .defaults,
            Vec::<String>::new()
        );
    }

    #[test]
    fn spans_print_as_they_parse() {
        for (span, text) in [
            (Duration::ZERO, "0s"),
            (Duration::from_nanos(1), "1ns"),
            (Duration::from_micros(1500), "1500us"),
            (Duration::from_millis(300), "300ms"),
            (Duration::from_millis(1500), "1s500ms"),
            (Duration::from_secs(60), "1m"),
            (Duration::from_mins(90), "1h30m"),
            (Duration::new(90_061, 1_000_000), "25h1m1s1ms"),
            (Duration::from_nanos(u64::MAX), "5124095h34m33s709551615ns"),
        ] {
            assert_eq!(Span(span).to_string(), text);
            assert_eq!(text.parse::<Span>().unwrap(), Span(span), "{text}");
        }
    }

    #[test]
    fn check_tolerates_only_an_unreadable_psk_file() {
        let path = Path::new("/nonexistent/config.toml");
        let text =
            "listen = [\"[::]:8388\"]\nmethod = \"2022-blake3-aes-256-gcm\"\npsk_file = \"psk\"\n";
        let checked = Config::check(text, path).unwrap();
        assert!(!checked.key_checked);
        let warnings = checked.warnings;
        assert_eq!(warnings.len(), 1);
        assert!(
            warnings[0].starts_with("psk_file: read /nonexistent/psk:"),
            "{warnings:?}"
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
        assert_eq!(config.route.remotes.len(), 1);
        assert!(config.control.is_some());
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
    fn unknown_method_lists_supported_ones() {
        let err = parse(&format!(
            "listen = [\"[::]:8388\"]\nmethod = \"2022-blake3-chacha20-poly1305\"\npsk = \"{PSK16}\"\n"
        ))
        .unwrap_err();
        assert!(
            err.to_string().contains(
                "method \"2022-blake3-chacha20-poly1305\": use 2022-blake3-aes-128-gcm or 2022-blake3-aes-256-gcm"
            ),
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
    fn durations_use_go_syntax_and_are_bounded() {
        let span = |s: &str| s.parse::<Span>().map(Span::get);
        assert_eq!(span("500ms"), Ok(Duration::from_millis(500)));
        assert_eq!(span("1.5s"), Ok(Duration::from_millis(1500)));
        assert_eq!(span("1h30m"), Ok(Duration::from_mins(90)));
        assert_eq!("0".parse::<Span>().unwrap().nonzero(), None);
        for bad in [
            "5",
            "5d",
            "-1s",
            "18446744073709551615s",
            "307445734561825861m",
        ] {
            assert!(span(bad).is_err(), "{bad}");
        }
        // The largest span still fits on an Instant, twice over (a deadline
        // plus a stale window).
        let max = span("5124095h").unwrap();
        let _ = std::time::Instant::now() + max + max;
        rejected(
            "[tcp]\nhandshake_timeout = \"18446744073709551615s\"\n",
            "invalid duration",
        );
    }

    #[test]
    fn a_psk_file_must_be_a_short_regular_file() {
        let dir = scratch("psk-kinds");
        let fifo = dir.join("fifo");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(made.success());
        let fifo_link = dir.join("fifo-link");
        std::os::unix::fs::symlink(&fifo, &fifo_link).unwrap();
        // Opening the FIFO would wait for a writer forever.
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
            ("[tcp]\nconnect_timeout = \"0\"\n", "connect_timeout"),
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
            ("[dns]\nmin_ttl = \"2m\"\nmax_ttl = \"1m\"\n", "min_ttl"),
            ("[dns]\nservers = [\"1.1.1.1:0\"]\n", "other than 0"),
            ("[dns]\nservers = [\"fe80::1\"]\n", "interface index"),
            ("[dns]\nservers = [\"[fe80::1]:53\"]\n", "interface index"),
        ] {
            rejected(extra, message);
        }
        // The edges of each range are fine; keepalive off ignores the rest.
        for extra in [
            "[tcp]\nreject_hold = \"10s\"\nkeepalive = \"1s\"\nkeepalive_interval = \"32767s\"\nkeepalive_retries = 127\n",
            "[tcp]\nkeepalive_retries = 1\n",
            "[tcp]\nkeepalive = \"0\"\nkeepalive_interval = \"0\"\nkeepalive_retries = 0\n",
            "[dns]\nmin_ttl = \"1m\"\nmax_ttl = \"1m\"\n",
            "[udp]\nenabled = false\ntimeout = \"0\"\n[limits]\nmax_udp_sessions = 0\n",
            "[dns]\nservers = [\"[fe80::1%2]:53\", \"169.254.0.1\"]\n",
        ] {
            with(extra).unwrap();
        }
    }

    #[test]
    fn listen_addresses_must_be_bindable_together() {
        let listen = |addrs: &[&str]| {
            check_listen(&addrs.iter().map(|a| a.parse().unwrap()).collect::<Vec<_>>())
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

    fn rule_set(toml: &str) -> RawRuleSet {
        toml::from_str(toml).unwrap()
    }

    #[test]
    fn rule_set_format_follows_the_field_then_the_extension() {
        let set = |extra: &str| rule_set(&format!("tag = \"t\"\ntype = \"local\"\n{extra}"));
        assert_eq!(set("").binary("a.srs"), Ok(true));
        assert_eq!(set("").binary("a.SRS"), Ok(true));
        assert_eq!(set("").binary("a.json"), Ok(false));
        assert_eq!(set("").binary("a.JSON"), Ok(false));
        assert!(set("").binary("a.txt").is_err());
        assert_eq!(set("format = \"source\"").binary("a.srs"), Ok(false));
        assert_eq!(set("format = \"binary\"").binary("a.json"), Ok(true));
        assert!(toml::from_str::<RawRuleSet>("tag = \"t\"\ntype = \"x\"\n").is_err());
        assert!(
            toml::from_str::<RawRuleSet>("tag = \"t\"\ntype = \"local\"\nformat = \"x\"\n")
                .is_err()
        );
    }

    #[test]
    fn rule_set_fields_must_fit_the_type() {
        let inline = rule_set("tag = \"t\"\ntype = \"inline\"\npath = \"a.srs\"\n");
        assert!(
            inline
                .inline()
                .unwrap_err()
                .contains("path does not apply to type \"inline\"")
        );
        let local = rule_set(
            "tag = \"t\"\ntype = \"local\"\npath = \"a.srs\"\nurl = \"https://h/a.srs\"\n",
        );
        assert!(
            local
                .local(0, Path::new("."))
                .unwrap_err()
                .contains("url does not apply")
        );
        let local =
            rule_set("tag = \"t\"\ntype = \"local\"\npath = \"a.srs\"\nformat = \"binary\"\n");
        assert!(local.local(0, Path::new(".")).unwrap().binary);
    }

    #[test]
    fn remote_rule_sets_need_a_cache_and_a_file_name_tag() {
        let remote = |tag: &str, extra: &str| {
            rule_set(&format!(
                "tag = {tag:?}\ntype = \"remote\"\nurl = \"https://h/a.srs\"\n{extra}"
            ))
            .remote(0, Some(Path::new("/cache")))
        };
        let ok = remote("a-b_c.1", "").unwrap();
        assert_eq!(ok.cache, Path::new("/cache/a-b_c.1.srs"));
        assert_eq!(ok.etag, Path::new("/cache/a-b_c.1.srs.etag"));
        assert_eq!(ok.origin, Path::new("/cache/a-b_c.1.srs.url"));
        assert_eq!(ok.update_interval, DEFAULT_UPDATE_INTERVAL);
        assert_eq!(ok.loaded, None);
        for bad in ["", ".hidden", "a/b", "a b"] {
            assert!(remote(bad, "").unwrap_err().contains("tags"), "{bad:?}");
        }
        assert!(
            remote("t", "update_interval = \"0\"")
                .unwrap_err()
                .contains("positive")
        );
        let set = rule_set("tag = \"t\"\ntype = \"remote\"\nurl = \"https://h/a.srs\"\n");
        assert!(set.remote(0, None).unwrap_err().contains("cache_dir"));
    }

    #[test]
    fn remote_copies_are_used_by_what_their_origin_says() {
        let dir = scratch("origin");
        let url = "https://h/a.srs";
        let mut remote = rule_set(&format!(
            "tag = \"t\"\ntype = \"remote\"\nurl = \"{url}\"\n"
        ))
        .remote(0, Some(&dir))
        .unwrap();
        assert_eq!(remote.load_cache().unwrap_err(), CacheError::Missing);
        let set = br#"{"version":3,"rules":[{"domain":"a.test"}]}"#;
        std::fs::write(dir.join("t.srs"), set).unwrap();
        remote.binary = false;
        // Unknown: kept from before origins were recorded.
        assert_eq!(remote.origin(), Origin::Unknown);
        assert!(remote.load_cache().is_ok());
        assert!(remote.loaded.is_some());
        // A download that did not finish storing, or another URL's copy.
        for other in ["", "https://h/b.srs"] {
            std::fs::write(dir.join("t.srs.url"), other).unwrap();
            assert_eq!(remote.origin(), Origin::Other);
            assert!(
                remote
                    .load_cache()
                    .unwrap_err()
                    .to_string()
                    .contains("not from this url")
            );
            assert!(remote.loaded.is_none());
        }
        std::fs::write(dir.join("t.srs.url"), format!("{url}\n")).unwrap();
        assert_eq!(remote.origin(), Origin::Url);
        assert!(remote.load_cache().is_ok());
    }

    #[test]
    fn an_origin_in_another_spelling_of_the_url_counts() {
        let dir = scratch("origin-spelling");
        let mut remote =
            rule_set("tag = \"t\"\ntype = \"remote\"\nurl = \"https://[0:0::1]/a b.srs\"\n")
                .remote(0, Some(&dir))
                .unwrap();
        remote.binary = false;
        std::fs::write(dir.join("t.srs"), br#"{"version":3,"rules":[]}"#).unwrap();
        // Unencoded, with an IPv6 address in a longer form.
        std::fs::write(dir.join("t.srs.url"), "https://[0:0::1]/a b.srs\n").unwrap();
        assert_eq!(remote.origin(), Origin::Url);
        assert!(remote.load_cache().is_ok());
        std::fs::write(dir.join("t.srs.url"), "https://[::1]/a%20b.srs").unwrap();
        assert_eq!(remote.origin(), Origin::Url);
    }

    #[test]
    fn client_only_conditions_are_warned_about() {
        let config = with(
            "[[route.rule_set]]\ntag = \"apps\"\ntype = \"inline\"\n\
             [[route.rule_set.rules]]\nprocess_name = [\"x\"]\n\
             [[route.rule_set]]\ntag = \"plain\"\ntype = \"inline\"\n\
             [[route.rule_set.rules]]\ndomain = [\"a.example\"]\n",
        )
        .unwrap();
        assert_eq!(
            config.route.warnings,
            ["rule-set \"apps\": conditions on process_name never match on a server"]
        );
    }

    #[test]
    fn rule_set_files_are_read_up_to_the_download_limit() {
        let dir = scratch("capped");
        let path = dir.join("set.srs");
        std::fs::write(&path, vec![0u8; fetch::MAX_BODY]).unwrap();
        assert_eq!(read_capped(&path).unwrap().len(), fetch::MAX_BODY);
        std::fs::write(&path, vec![0u8; fetch::MAX_BODY + 1]).unwrap();
        let e = read_capped(&path).unwrap_err();
        assert!(e.to_string().contains("larger than"), "{e}");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
