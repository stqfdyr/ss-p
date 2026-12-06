//! The command line: every command, argument and help text.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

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
    /// Make the running server re-read its configuration: all of it or, on error, none
    Reload(ControlArgs),
    /// Counters and the configuration in force of the running server
    Status(ControlArgs),
    /// Open TCP connections and UDP sessions of the running server
    Conns {
        #[command(flatten)]
        control: ControlArgs,
        #[command(subcommand)]
        action: Option<ConnsAction>,
    },
    /// Routing rules
    #[command(subcommand)]
    Route(RouteCommand),
    /// sing-box rule-set files
    #[command(subcommand)]
    RuleSet(RuleSetCommand),
    /// Keys
    #[command(subcommand)]
    Generate(GenerateCommand),
    /// Print the version
    Version,
    /// List every command with its arguments
    Commands,
}

/// The configuration file.
#[derive(Debug, Args)]
pub(crate) struct ConfigArg {
    /// Configuration file
    #[arg(
        short,
        long,
        env = "SSP_CONFIG",
        default_value = DEFAULT_CONFIG,
        value_parser = config_path
    )]
    pub(crate) config: PathBuf,
}

/// A configuration path; empty, as an `SSP_CONFIG=` left blank gives it,
/// means the default.
#[expect(clippy::unnecessary_wraps, reason = "clap's value parser signature")]
fn config_path(text: &str) -> Result<PathBuf, std::convert::Infallible> {
    Ok(PathBuf::from(if text.is_empty() {
        DEFAULT_CONFIG
    } else {
        text
    }))
}

fn target(text: &str) -> Result<String, String> {
    ssp::trace::check_target(text).map(|()| text.to_owned())
}

fn sniff(text: &str) -> Result<String, String> {
    ssp::trace::check_sniff(text).map(|()| text.to_owned())
}

/// How to reach the running server.
#[derive(Debug, Args)]
pub(crate) struct ControlArgs {
    /// Configuration file naming the control socket
    #[arg(
        short,
        long,
        env = "SSP_CONFIG",
        default_value = DEFAULT_CONFIG,
        value_parser = config_path,
        global = true
    )]
    pub(crate) config: PathBuf,
    /// Control socket; overrides the one the configuration names
    #[arg(short, long, global = true)]
    pub(crate) socket: Option<PathBuf>,
}

#[derive(Debug, Subcommand)]
pub(crate) enum ConnsAction {
    /// Close connections or sessions by ID; fails if any ID has none
    Close {
        /// IDs from `ssp conns`
        #[arg(required = true)]
        ids: Vec<u64>,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum RouteCommand {
    /// The rules a destination goes through, offline, with the rule-sets on disk
    Trace {
        #[command(flatten)]
        config: ConfigArg,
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
            default_value = "2022-blake3-aes-128-gcm",
            value_parser = ["2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm"]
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
    }
}
