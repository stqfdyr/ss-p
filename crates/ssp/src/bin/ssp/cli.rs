//! The command line: every command, argument and help text.

use std::{path::PathBuf, sync::OnceLock, time::Duration};

use clap::{
    Args, CommandFactory as _, Parser, Subcommand, ValueEnum, builder::PossibleValuesParser,
};
use ss2022::Method;
use ssp::{config::Span, logging::read};

/// Where systemd and `dist/ssp.service` keep the configuration.
pub(crate) const DEFAULT_CONFIG: &str = "/etc/ssp/config.toml";

const AFTER_HELP: &str = "\
Exit status: 0 done, 1 failed, 2 usage error, 3 server unreachable.
With --json the result, or the error, is one JSON object on stdout.
`ssp commands` lists every command; `ssp help <command>` explains one.";

/// Shadowsocks 2022 server.
#[derive(Debug, Parser)]
#[command(
    name = "ssp",
    version,
    arg_required_else_help = true,
    after_help = AFTER_HELP,
    max_term_width = 100
)]
pub(crate) struct Cli {
    /// Print the result as one JSON object on stdout; errors too, as {"error": {"kind", "message"}}.
    /// Help stays text: `ssp commands --json` describes every command
    #[arg(long, global = true)]
    pub(crate) json: bool,
    #[command(subcommand)]
    pub(crate) command: Command,
}

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// Serve; SIGHUP or `ssp reload` re-reads the configuration
    Run(ConfigArg),
    /// Validate the configuration and print its warnings
    Check(ConfigArg),
    /// Print the configuration in one layout, comments kept
    Format {
        #[command(flatten)]
        config: ConfigArg,
        /// Rewrite the file instead; a change of any value is refused
        #[arg(short, long)]
        write: bool,
    },
    /// Configuration values by key: show, get, set, unset, and what a reload would change
    #[command(subcommand)]
    Config(ConfigCommand),
    /// Make the running server re-read its configuration: all of it or, on error, none
    Reload(ControlArgs),
    /// Counters and the configuration in force of the running server
    Status(ControlArgs),
    /// Send a DNS query through the local server with its PSK, as a client would, over TCP and UDP
    Probe(ProbeArgs),
    /// Check the configuration, the PSK file, the running server, rule-sets, DNS, and probe
    Doctor {
        #[command(flatten)]
        config: ConfigArg,
        /// Leave out the probe, which sends a DNS query out through the server
        #[arg(long)]
        no_probe: bool,
    },
    /// Open TCP connections and UDP sessions of the running server
    Conns {
        #[command(flatten)]
        control: ControlArgs,
        #[command(flatten)]
        filter: ConnFilter,
        #[command(subcommand)]
        action: Option<ConnsAction>,
    },
    /// The running server's resolver and cache
    #[command(subcommand)]
    Dns(DnsCommand),
    /// The running server's log level, and what its log says
    #[command(subcommand)]
    Log(LogCommand),
    /// Routing rules
    #[command(subcommand)]
    Route(RouteCommand),
    /// sing-box rule-set files
    #[command(subcommand)]
    RuleSet(RuleSetCommand),
    /// The ss:// link (SIP002) clients import; the PSK hidden unless --reveal
    Share(ShareArgs),
    /// Keys
    #[command(subcommand)]
    Generate(GenerateCommand),
    /// Print the version
    Version,
    /// List every command with its arguments
    Commands,
}

/// The command line to parse. An empty `SSP_CONFIG`, as `SSP_CONFIG=`
/// leaves it, counts as unset; clap would take it for an empty `-c`, and
/// an empty `-c` given on the command line stays a usage error.
pub(crate) fn command() -> clap::Command {
    let mut command = Cli::command();
    // `--version` says what `ssp version` says.
    if let Some(commit) = option_env!("SSP_COMMIT") {
        static VERSION: OnceLock<String> = OnceLock::new();
        command = command.version(
            VERSION
                .get_or_init(|| format!("{} ({commit})", env!("CARGO_PKG_VERSION")))
                .as_str(),
        );
    }
    if std::env::var_os("SSP_CONFIG").is_some_and(|v| v.is_empty()) {
        without_config_env(command)
    } else {
        command
    }
}

fn without_config_env(mut command: clap::Command) -> clap::Command {
    if command.get_arguments().any(|a| a.get_id() == "config") {
        command = command.mut_arg("config", |a| a.env(None::<&str>));
    }
    let names: Vec<String> = command
        .get_subcommands()
        .map(|c| c.get_name().to_owned())
        .collect();
    for name in names {
        command = command.mut_subcommand(name, without_config_env);
    }
    command
}

/// The configuration file.
#[derive(Debug, Args)]
pub(crate) struct ConfigArg {
    /// Configuration file
    #[arg(
        short,
        long,
        env = "SSP_CONFIG",
        default_value = DEFAULT_CONFIG
    )]
    pub(crate) config: PathBuf,
}

fn target(text: &str) -> Result<String, String> {
    ssp::trace::check_target(text).map(|()| text.to_owned())
}

fn sniff(text: &str) -> Result<String, String> {
    ssp::trace::check_sniff(text).map(|()| text.to_owned())
}

/// `ssp share`.
#[derive(Debug, Args)]
pub(crate) struct ShareArgs {
    #[command(flatten)]
    pub(crate) config: ConfigArg,
    /// Address clients connect to: an IP address or a DNS name
    #[arg(long)]
    pub(crate) host: String,
    /// Port clients connect to; default: the first listen address's port
    #[arg(long, value_parser = clap::value_parser!(u16).range(1..))]
    pub(crate) port: Option<u16>,
    /// Name clients show for the server
    #[arg(long)]
    pub(crate) tag: Option<String>,
    /// Put the real PSK in the link
    #[arg(long)]
    pub(crate) reveal: bool,
}

/// `ssp probe`.
#[derive(Debug, Args)]
pub(crate) struct ProbeArgs {
    #[command(flatten)]
    pub(crate) config: ConfigArg,
    /// Only TCP
    #[arg(long, conflicts_with = "udp")]
    pub(crate) tcp: bool,
    /// Only UDP
    #[arg(long)]
    pub(crate) udp: bool,
    /// Server to probe; default: the first listen address, loopback for a wildcard
    #[arg(long, value_name = "IP:PORT")]
    pub(crate) server: Option<std::net::SocketAddr>,
    /// DNS server the query goes to; default: the first in dns.servers the server may reach that is not link-local, else 1.1.1.1:53
    #[arg(long, value_name = "IP:PORT")]
    pub(crate) target: Option<std::net::SocketAddr>,
    /// Name to look up
    #[arg(long, default_value = "example.com")]
    pub(crate) name: String,
    /// Seconds to wait for each answer
    #[arg(long, value_name = "SECONDS", default_value_t = 5, value_parser = clap::value_parser!(u64).range(1..=60))]
    pub(crate) timeout: u64,
}

/// How to reach the running server.
#[derive(Debug, Args)]
pub(crate) struct ControlArgs {
    /// Configuration file; for a running server, the one naming its control socket
    #[arg(
        short,
        long,
        env = "SSP_CONFIG",
        default_value = DEFAULT_CONFIG,
        global = true
    )]
    pub(crate) config: PathBuf,
    /// Control socket; overrides the one the configuration names
    #[arg(short, long, global = true)]
    pub(crate) socket: Option<PathBuf>,
}

/// Which connections `ssp conns` lists, and in what order.
#[derive(Debug, Args)]
pub(crate) struct ConnFilter {
    /// Only TCP connections
    #[arg(long, conflicts_with = "udp")]
    pub(crate) tcp: bool,
    /// Only UDP sessions
    #[arg(long)]
    pub(crate) udp: bool,
    /// Only those from this client address
    #[arg(long, value_name = "IP")]
    pub(crate) peer: Option<std::net::IpAddr>,
    /// Only those whose destination contains this text
    #[arg(long, value_name = "TEXT")]
    pub(crate) target: Option<String>,
    /// Only TCP connections sent to with this congestion control algorithm, as `cc=` shows it (bbr, brutal); case ignored
    #[arg(long, value_name = "NAME", conflicts_with = "udp")]
    pub(crate) cc: Option<String>,
    /// Order: by ID (oldest first, the default), age (longest open first) or traffic (most first)
    #[arg(long, value_enum)]
    pub(crate) sort: Option<ConnOrder>,
    /// At most this many
    #[arg(long, value_name = "N")]
    pub(crate) limit: Option<usize>,
}

impl ConnFilter {
    /// Whether any filter or order was given.
    pub(crate) fn is_set(&self) -> bool {
        self.tcp
            || self.udp
            || self.peer.is_some()
            || self.target.is_some()
            || self.cc.is_some()
            || self.sort.is_some()
            || self.limit.is_some()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum ConnOrder {
    Id,
    Age,
    Traffic,
}

#[derive(Debug, Subcommand)]
pub(crate) enum ConnsAction {
    /// Close connections or sessions by ID, or all from one client; fails if any ID has none
    Close {
        /// IDs from `ssp conns`
        #[arg(required_unless_present = "peer", conflicts_with = "peer")]
        ids: Vec<u64>,
        /// Every connection and session from this client address
        #[arg(long, value_name = "IP")]
        peer: Option<std::net::IpAddr>,
    },
}

const KEY_HELP: &str = "Key path: tcp.idle_timeout, route.rules[0].action";
const VALUE_HELP: &str = "A TOML value (5, true, [\"a\", \"b\"], { action = \"reject\" }); \
                          other text is a string (10s). At an index one past the end of an \
                          array, appended. - reads it from a pipe, keeping a PSK off the \
                          command line";

#[derive(Debug, Subcommand)]
pub(crate) enum ConfigCommand {
    /// Every value, defaults filled in and marked (rule-set entries as written); the PSK as a short hash
    Show {
        #[command(flatten)]
        control: ControlArgs,
        /// The configuration in force in the running server, not the file
        #[arg(long)]
        live: bool,
        /// Show an inline PSK as it is
        #[arg(long, conflicts_with = "live")]
        reveal: bool,
    },
    /// One value; the default when the file leaves it out
    Get {
        #[command(flatten)]
        control: ControlArgs,
        /// The configuration in force in the running server, not the file
        #[arg(long)]
        live: bool,
        /// Show an inline PSK as it is
        #[arg(long, conflicts_with = "live")]
        reveal: bool,
        #[arg(help = KEY_HELP)]
        key: String,
    },
    /// Set a value in the file, comments kept; written only if the whole file is then valid
    Set {
        #[command(flatten)]
        config: ConfigArg,
        /// Then make the running server re-read the file
        #[arg(long)]
        reload: bool,
        #[arg(help = KEY_HELP)]
        key: String,
        #[arg(allow_hyphen_values = true, help = VALUE_HELP)]
        value: String,
    },
    /// Remove a key or an array element from the file, so the default applies; checked as for set
    Unset {
        #[command(flatten)]
        config: ConfigArg,
        /// Then make the running server re-read the file
        #[arg(long)]
        reload: bool,
        #[arg(help = KEY_HELP)]
        key: String,
    },
    /// What a reload would change: the running server's values against the file's, as written; the contents of the PSK file and of local rule-set files are not compared
    Diff(ControlArgs),
}

#[derive(Debug, Subcommand)]
pub(crate) enum DnsCommand {
    /// Look a name up through the running server's resolver and cache
    Lookup {
        #[command(flatten)]
        control: ControlArgs,
        /// Only A records
        #[arg(short = '4', long, conflicts_with = "ipv6")]
        ipv4: bool,
        /// Only AAAA records
        #[arg(short = '6', long)]
        ipv6: bool,
        /// Domain name to look up
        name: String,
    },
    /// Empty the running server's DNS cache
    Flush(ControlArgs),
}

#[derive(Debug, Subcommand)]
pub(crate) enum LogCommand {
    /// Show the running server's log level, or set it until the next reload
    Level {
        #[command(flatten)]
        control: ControlArgs,
        /// New level; none shows the current one
        #[arg(value_parser = ["error", "warn", "info", "debug", "trace"])]
        level: Option<String>,
    },
    /// Traffic over time from the stats lines: connections, bytes, rejections, restarts
    Stats {
        #[command(flatten)]
        source: LogSource,
        /// Width of each row
        #[arg(long, value_name = "SPAN", default_value = "1h", value_parser = span)]
        every: Duration,
    },
    /// The busiest or most failing destinations, clients, rules or errors, from access records
    Top {
        #[command(flatten)]
        source: LogSource,
        /// What to group by; host is the sniffed name, else the requested one
        #[arg(long, value_enum, default_value_t = TopBy::Host)]
        by: TopBy,
        /// What to rank by
        #[arg(long, value_enum, default_value_t = TopSort::Count)]
        sort: TopSort,
        /// UDP destinations (udp routed) instead of TCP connections (tcp closed)
        #[arg(long)]
        udp: bool,
        /// Rows to show
        #[arg(short = 'n', long, default_value_t = 20)]
        limit: usize,
    },
    /// Access records that match, oldest first
    Conns {
        #[command(flatten)]
        source: LogSource,
        #[command(flatten)]
        filter: RecordFilter,
        /// UDP destinations (udp routed) instead of TCP connections (tcp closed)
        #[arg(long)]
        udp: bool,
        /// The last this many
        #[arg(short = 'n', long, default_value_t = 50)]
        limit: usize,
    },
    /// Warnings and errors, grouped by message, the most frequent first
    Errors {
        #[command(flatten)]
        source: LogSource,
    },
}

/// Where `ssp log` reads from, and which part.
#[derive(Debug, Args)]
pub(crate) struct LogSource {
    /// Read a file (- for stdin) instead of the journal: ssp's lines, or `journalctl --output json --all`
    #[arg(long, value_name = "PATH")]
    pub(crate) file: Option<PathBuf>,
    /// The systemd unit whose journal to read
    #[arg(long, default_value = "ssp", conflicts_with = "file")]
    pub(crate) unit: String,
    /// From this long ago (30m, 24h) or this UTC time (2026-12-08T01:00)
    #[arg(long, value_name = "WHEN", value_parser = when, allow_hyphen_values = true)]
    pub(crate) since: Option<u64>,
    /// Until this long ago or this UTC time
    #[arg(long, value_name = "WHEN", value_parser = when, allow_hyphen_values = true)]
    pub(crate) until: Option<u64>,
}

/// Which access records `ssp log conns` shows.
#[derive(Debug, Args)]
pub(crate) struct RecordFilter {
    /// Requested (without its port) or sniffed host name containing this, any case
    #[arg(long)]
    pub(crate) host: Option<String>,
    /// From this client IP
    #[arg(long, value_name = "IP")]
    pub(crate) peer: Option<std::net::IpAddr>,
    /// Decided by this rule: its index, or final
    #[arg(long)]
    pub(crate) rule: Option<String>,
    /// TCP: ended this way (eof, idle, rule, dial, error, aborted); repeat or comma-separate
    #[arg(long, value_delimiter = ',', conflicts_with = "failed")]
    pub(crate) end: Vec<String>,
    /// Only those that failed: TCP ended in dial or error; UDP not sent
    #[arg(long)]
    pub(crate) failed: bool,
    /// The connection or session with this ID
    #[arg(long)]
    pub(crate) id: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum TopBy {
    Host,
    Target,
    Peer,
    Rule,
    Action,
    Remote,
    End,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum TopSort {
    Count,
    Bytes,
    Failed,
}

/// A Go-style duration of whole seconds: `30m`, `1h`, `24h`; rows start on
/// whole seconds.
fn span(text: &str) -> Result<Duration, String> {
    let span: Span = text.parse()?;
    let span = span.get();
    if span.is_zero() || span.subsec_nanos() != 0 {
        return Err("must be a positive whole number of seconds".to_owned());
    }
    Ok(span)
}

/// Unix microseconds: a duration before now, or a UTC time.
fn when(text: &str) -> Result<u64, String> {
    if let Ok(ago) = text.parse::<Span>() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|e| e.to_string())?;
        let at = now.saturating_sub(ago.get());
        return Ok(u64::try_from(at.as_micros()).unwrap_or(u64::MAX));
    }
    read::parse_time(text).ok_or_else(|| {
        "use a duration before now (30m, 24h) or a UTC time (2026-12-08T01:00, 2026-12-08 01:00:00)"
            .to_owned()
    })
}

#[derive(Debug, Subcommand)]
pub(crate) enum RouteCommand {
    /// The rules a destination goes through: offline with the rule-sets on disk, or --live
    Trace {
        #[command(flatten)]
        control: ControlArgs,
        /// Ask the running server: the rules, rule-sets and DNS cache in force
        #[arg(long)]
        live: bool,
        /// Trace a UDP datagram instead of a TCP connection
        #[arg(long)]
        udp: bool,
        /// Client address the source_* rules see
        #[arg(long, value_name = "IP:PORT")]
        source: Option<std::net::SocketAddr>,
        /// What a sniff would find: tls, http or quic, optionally with :domain
        #[arg(long, value_name = "PROTOCOL[:DOMAIN]", value_parser = sniff)]
        sniff: Option<String>,
        /// Destination: ip:port, [ipv6]:port or domain:port
        #[arg(value_parser = target)]
        target: String,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum RuleSetCommand {
    /// Compile a source (JSON) rule-set to binary (.srs), as sing-box does
    Compile {
        /// Output file; default: the source with .srs for .json
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Source rule-set (JSON)
        source: PathBuf,
    },
    /// Decompile a binary (.srs) rule-set to source (JSON)
    Decompile {
        /// Output file; default: the binary with .json for .srs
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Binary rule-set (.srs)
        binary: PathBuf,
    },
    /// Which top-level rules of a rule-set match a domain or an address
    Match {
        /// Format of the file; default: binary for .srs, else source
        #[arg(short, long)]
        format: Option<RuleSetFormat>,
        /// Rule-set file, source or binary
        rule_set: PathBuf,
        /// Domain or IP address
        target: String,
    },
    /// Rule-sets of the running server: source, rules, last and next check
    Status(ControlArgs),
    /// Download remote rule-sets and reread local ones now; waits for each
    Update {
        #[command(flatten)]
        control: ControlArgs,
        /// Tags; default: every remote and local set
        tags: Vec<String>,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum RuleSetFormat {
    Source,
    Binary,
}

#[derive(Debug, Subcommand)]
pub(crate) enum GenerateCommand {
    /// Print a random PSK in base64
    Psk {
        /// Method the key is for; its length follows
        #[arg(
            default_value = Method::Aes128Gcm.name(),
            value_parser = PossibleValuesParser::new(Method::ALL.map(Method::name))
        )]
        method: String,
    },
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory as _;

    use super::Cli;

    #[test]
    fn definitions_are_consistent() {
        Cli::command().debug_assert();
        // As parsed when SSP_CONFIG is empty.
        super::without_config_env(Cli::command()).debug_assert();
    }
}
