//! Control protocol, version [`PROTOCOL`]: one JSON request per connection,
//! `{"v":3,"op":"status"}`, answered by one JSON reply, `{"v":3,"ok":…}` or
//! `{"v":3,"error":"…"}`. Client and server are the same binary, so a version
//! mismatch is reported rather than bridged.

use std::{
    collections::BTreeMap,
    fmt,
    net::{IpAddr, SocketAddr},
    time::Duration,
};

use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{MapAccess, Visitor},
    ser::SerializeMap as _,
};

use crate::config::LogLevel;

/// Bumped on any change a client of another version would misread.
pub const PROTOCOL: u32 = 3;

/// Longest request accepted, newline included.
pub(crate) const MAX_REQUEST: usize = 4096;
/// How long a request may take to arrive, and a reply to be taken.
pub(crate) const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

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
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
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
    /// Connections whose destination could not be reached.
    pub unreached: Counts,
    /// Authenticated connections by congestion control algorithm, as
    /// `ssp conns` lists them; those whose algorithm could not be read are
    /// left out.
    pub congestion: BTreeMap<String, usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UdpStatus {
    pub sessions: usize,
    pub rejected: Counts,
    /// Destinations a session could not reach: once per attempt to route
    /// one, not per datagram. Sends that start failing later do not count.
    pub unreached: Counts,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Traffic {
    pub up: u64,
    pub down: u64,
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
