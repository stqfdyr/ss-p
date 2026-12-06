//! `ssp commands`: every command with its arguments, for scripts and agents.

use std::fmt::Write as _;

use clap::{ArgAction, CommandFactory as _};
use serde::Serialize;

use crate::cli::Cli;

#[derive(Debug, Serialize)]
pub(crate) struct Commands {
    pub(crate) commands: Vec<CommandInfo>,
}

#[derive(Debug, Serialize)]
pub(crate) struct CommandInfo {
    /// Words after `ssp`: `conns close`.
    pub(crate) name: String,
    pub(crate) about: String,
    pub(crate) usage: String,
    pub(crate) args: Vec<ArgInfo>,
}

#[derive(Debug, Serialize)]
pub(crate) struct ArgInfo {
    pub(crate) name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) short: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) long: Option<String>,
    pub(crate) help: String,
    pub(crate) required: bool,
    /// A flag takes no value; an option or positional one does.
    pub(crate) takes_value: bool,
    /// May be given more than once, or with several values.
    pub(crate) multiple: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) possible_values: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) default: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) env: Option<String>,
}

/// Every command that runs, in the order `ssp help` lists them; groups
/// that only hold commands are left out.
pub(crate) fn commands() -> Commands {
    let mut root = Cli::command();
    root.build();
    let mut commands = Vec::new();
    walk(&root, "", &mut commands);
    Commands { commands }
}

fn walk(parent: &clap::Command, prefix: &str, out: &mut Vec<CommandInfo>) {
    for command in parent.get_subcommands().filter(|c| c.get_name() != "help") {
        let name = format!("{prefix}{}", command.get_name());
        let runs = !command.has_subcommands() || !command.is_subcommand_required_set();
        if runs {
            let usage = command.clone().render_usage().to_string();
            out.push(CommandInfo {
                about: command.get_about().map_or_default(ToString::to_string),
                usage: usage.strip_prefix("Usage: ").unwrap_or(&usage).to_owned(),
                args: command
                    .get_arguments()
                    .filter(|a| !matches!(a.get_id().as_str(), "help" | "version" | "json"))
                    .map(arg_info)
                    .collect(),
                name: name.clone(),
            });
        }
        walk(command, &format!("{name} "), out);
    }
}

fn arg_info(arg: &clap::Arg) -> ArgInfo {
    let defaults: Vec<String> = arg
        .get_default_values()
        .iter()
        .map(|v| v.to_string_lossy().into_owned())
        .collect();
    ArgInfo {
        name: arg.get_id().to_string(),
        short: arg.get_short().map(|c| format!("-{c}")),
        long: arg.get_long().map(|l| format!("--{l}")),
        help: arg.get_help().map_or_default(ToString::to_string),
        required: arg.is_required_set(),
        takes_value: arg.get_action().takes_values(),
        multiple: matches!(arg.get_action(), ArgAction::Append)
            || arg.get_num_args().is_some_and(|n| n.max_values() > 1),
        possible_values: arg
            .get_possible_values()
            .iter()
            .map(|v| v.get_name().to_owned())
            .collect(),
        default: (!defaults.is_empty()).then(|| defaults.join(" ")),
        env: arg.get_env().map(|e| e.to_string_lossy().into_owned()),
    }
}

/// One line per command: its name and what it does.
pub(crate) fn text(commands: &Commands) -> String {
    let width = commands
        .commands
        .iter()
        .map(|c| c.name.len())
        .max()
        .unwrap_or(0);
    commands.commands.iter().fold(String::new(), |mut text, c| {
        let _ = writeln!(text, "{:width$}  {}", c.name, c.about);
        text
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_runnable_commands_with_their_arguments() {
        let commands = commands().commands;
        let names: Vec<&str> = commands.iter().map(|c| c.name.as_str()).collect();
        assert!(names.contains(&"conns"), "{names:?}");
        assert!(names.contains(&"conns close"), "{names:?}");
        assert!(names.contains(&"rule-set match"), "{names:?}");
        assert!(!names.contains(&"rule-set"), "a group only: {names:?}");
        assert!(!names.iter().any(|n| n.contains("help")), "{names:?}");
        let close = commands.iter().find(|c| c.name == "conns close").unwrap();
        assert!(
            close.usage.starts_with("ssp conns close"),
            "{}",
            close.usage
        );
        let ids = close.args.iter().find(|a| a.name == "ids").unwrap();
        // Required unless --peer is given.
        assert!(!ids.required && ids.multiple && ids.long.is_none());
        let trace = commands.iter().find(|c| c.name == "route trace").unwrap();
        let target = trace.args.iter().find(|a| a.name == "target").unwrap();
        assert!(target.required && !target.multiple);
        let socket = close.args.iter().find(|a| a.name == "socket").unwrap();
        assert_eq!(socket.short.as_deref(), Some("-s"));
        let config = close.args.iter().find(|a| a.name == "config").unwrap();
        assert_eq!(config.env.as_deref(), Some("SSP_CONFIG"));
        assert_eq!(config.default.as_deref(), Some(crate::cli::DEFAULT_CONFIG));
        assert!(commands.iter().all(|c| !c.about.is_empty()), "{names:?}");
    }
}
