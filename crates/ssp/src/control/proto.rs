//! Control protocol, version [`PROTOCOL`]: one JSON request per connection,
//! `{"v":1,"op":"status"}`, answered by one JSON reply, `{"v":1,"ok":…}` or
//! `{"v":1,"error":"…"}`. Client and server are the same binary, so a version
//! mismatch is reported rather than bridged.

use std::{
    collections::BTreeMap,
    fmt,
    net::{IpAddr, SocketAddr},
};

use crate::config::LogLevel;

use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{MapAccess, Visitor},
    ser::SerializeMap as _,
};

/// Bumped on any change a client of another version would misread, from
/// the first release on; until then every change stays version 1.
pub const PROTOCOL: u32 = 1;

/// IDs per [`Request::Close`]: this many of the longest still fit in a
/// request; a client sends more in batches.
pub const MAX_CLOSE_IDS: usize = 128;

/// What a client asks for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "kebab-case")]
pub enum Request {
    /// Answered with [`Status`].
    Status,
    /// Re-read the configuration file; answered with `null`.
    Reload,
    /// Answered with [`Conns`].
    Conns,
    /// Close connections by ID; answered with [`Closed`].
    Close { ids: Vec<u64> },
    /// Answered with [`RuleSets`].
    RuleSets,
    /// Download remote rule-sets and reread local ones now, all of them
    /// when `tags` is empty; answered with [`RuleSetUpdates`] once each
    /// has finished.
    UpdateRuleSets { tags: Vec<String> },
    /// Look a name up through the server's resolver and cache; answered
    /// with [`DnsAnswer`].
    DnsLookup {
        name: String,
        /// Both families when unset.
        family: Option<IpFamily>,
    },
    /// Empty the DNS cache; answered with [`DnsFlushed`].
    DnsFlush,
    /// Set the log level until the next reload, or only read it; answered
    /// with [`LogLevels`].
    LogLevel { level: Option<LogLevel> },
    /// Answered with the configuration in force as
    /// [`crate::keys::Effective`].
    Config,
    /// Run the rules in force for one destination; answered with
    /// [`crate::trace::Trace`].
    Trace {
        udp: bool,
        source: Option<SocketAddr>,
        sniff: Option<String>,
        target: String,
    },
}

/// Counters since start and the configuration in force.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    pub version: String,
    /// The commit built, when the build recorded it.
    pub commit: Option<String>,
    pub pid: u32,
    /// Unix seconds.
    pub started_at: u64,
    pub uptime_secs: u64,
    /// Resident memory, from /proc.
    pub rss_bytes: Option<u64>,
    /// The file the configuration in force was read from; lossy, so that
    /// a path not in UTF-8 still encodes.
    pub config: Option<String>,
    pub reloads: ReloadStatus,
    /// In force: the configured one, or one set by `ssp log level` since.
    pub log_level: LogLevel,
    pub limits: LimitsStatus,
    pub listen: Vec<SocketAddr>,
    pub tcp: TcpStatus,
    pub udp: UdpStatus,
    pub bytes: Traffic,
    /// Salts remembered for replay protection.
    pub salts: usize,
    pub dns: Vec<SocketAddr>,
    pub rule_sets: Vec<RuleSetStatus>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReloadStatus {
    /// Successful reloads since start.
    pub count: u64,
    /// Unix seconds of the last attempt, successful or not.
    pub last_at: Option<u64>,
    /// Why the last attempt failed; none when it succeeded.
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LimitsStatus {
    pub max_connections: usize,
    pub max_udp_sessions: usize,
    pub salt_pool: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TcpStatus {
    pub open: usize,
    pub accepted: u64,
    pub rejected: Counts,
    /// Authenticated connections by congestion control algorithm, as
    /// `ssp conns` lists them; those whose algorithm could not be read are
    /// left out.
    pub congestion: BTreeMap<String, usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UdpStatus {
    pub sessions: usize,
    pub rejected: Counts,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Traffic {
    pub up: u64,
    pub down: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleSetStatus {
    pub tag: String,
    pub rules: usize,
    pub entries: usize,
}

/// Counts by name, every name present and in a fixed order; a JSON object.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Counts(pub Vec<(String, u64)>);

impl Counts {
    /// The count under `name`; 0 when absent.
    #[must_use]
    pub fn get(&self, name: &str) -> u64 {
        self.0
            .iter()
            .find(|(n, _)| n == name)
            .map_or(0, |(_, c)| *c)
    }
}

/// `name=count` for each non-zero count, or `none`.
impl fmt::Display for Counts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut any = false;
        for (name, count) in self.0.iter().filter(|(_, c)| *c > 0) {
            if any {
                f.write_str(" ")?;
            }
            write!(f, "{name}={count}")?;
            any = true;
        }
        if any { Ok(()) } else { f.write_str("none") }
    }
}

impl Serialize for Counts {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut map = s.serialize_map(Some(self.0.len()))?;
        for (name, count) in &self.0 {
            map.serialize_entry(name, count)?;
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for Counts {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct InOrder;
        impl<'de> Visitor<'de> for InOrder {
            type Value = Counts;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an object of counts")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Counts, A::Error> {
                let mut counts = Vec::new();
                while let Some(entry) = map.next_entry()? {
                    counts.push(entry);
                }
                Ok(Counts(counts))
            }
        }
        d.deserialize_map(InOrder)
    }
}

/// Open TCP connections and UDP sessions, oldest first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Conns {
    pub conns: Vec<ConnInfo>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Transport {
    Tcp,
    Udp,
}

impl fmt::Display for Transport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        })
    }
}

/// One connection or session, as `ssp conns` lists it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnInfo {
    /// The key `ssp conns close` takes; also tags the log lines.
    pub id: u64,
    pub transport: Transport,
    pub peer: SocketAddr,
    /// The destination once the request header is read; for UDP, the last one sent to.
    pub target: Option<String>,
    pub age_secs: u64,
    /// UDP: since the client last sent.
    pub idle_secs: Option<u64>,
    pub up: u64,
    pub down: u64,
    /// UDP: the client session ID, 16 hex digits.
    pub session: Option<String>,
    /// TCP: the congestion control algorithm sending to the client, such as
    /// `bbr` or `brutal`; none when it could not be read.
    pub congestion: Option<String>,
}

/// The outcome of [`Request::Close`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Closed {
    pub closed: Vec<u64>,
    /// IDs with no open connection: closed already, or never used.
    pub unknown: Vec<u64>,
}

/// Every rule-set, in configuration order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleSets {
    pub rule_sets: Vec<RuleSetInfo>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleSetKind {
    Inline,
    Local,
    Remote,
}

impl fmt::Display for RuleSetKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Inline => "inline",
            Self::Local => "local",
            Self::Remote => "remote",
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleSetInfo {
    pub tag: String,
    pub kind: RuleSetKind,
    /// The file or URL.
    pub source: Option<String>,
    /// Top-level rules in force.
    pub rules: usize,
    /// List entries in those rules.
    pub entries: usize,
    /// Unix seconds: when the rules in force were installed.
    pub loaded_at: Option<u64>,
    /// Unix seconds: the last download, or reread of a changed file.
    pub checked_at: Option<u64>,
    /// Remote: unix seconds when the next download is due.
    pub next_check_at: Option<u64>,
    /// How the last check went.
    pub last_result: Option<UpdateResult>,
    /// Why the last check failed.
    pub error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UpdateResult {
    /// New rules installed.
    Updated,
    /// The server answered 304: the copy is current.
    Unchanged,
    /// The rules in force were kept.
    Failed,
}

impl fmt::Display for UpdateResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Updated => "updated",
            Self::Unchanged => "unchanged",
            Self::Failed => "failed",
        })
    }
}

/// The outcome of [`Request::UpdateRuleSets`], one per set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleSetUpdates {
    pub results: Vec<RuleSetUpdate>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleSetUpdate {
    pub tag: String,
    pub result: UpdateResult,
    /// Top-level rules in force afterwards.
    pub rules: usize,
    /// List entries in those rules.
    pub entries: usize,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IpFamily {
    Ipv4,
    Ipv6,
}

/// The answer to [`Request::DnsLookup`], one entry per family asked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsAnswer {
    pub name: String,
    pub answers: Vec<FamilyAnswer>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FamilyAnswer {
    pub family: IpFamily,
    /// What the cache held before the lookup.
    pub cache: CacheState,
    pub addrs: Vec<IpAddr>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CacheState {
    Fresh,
    /// Expired but served while it refreshes.
    Stale,
    Miss,
}

impl fmt::Display for CacheState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Fresh => "fresh",
            Self::Stale => "stale",
            Self::Miss => "miss",
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsFlushed {
    /// Entries dropped, both families together, expired ones not yet
    /// evicted included.
    pub entries: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogLevels {
    /// In force.
    pub level: LogLevel,
    /// In the configuration; the next reload returns to it.
    pub configured: LogLevel,
}
