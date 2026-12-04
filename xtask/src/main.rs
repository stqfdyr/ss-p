//! Project automation. `cargo xtask help` lists the commands.
#![forbid(unsafe_code)]
#![allow(clippy::print_stdout, clippy::print_stderr)]

use std::{
    env,
    process::{Command, ExitCode},
};

const HELP: &str = "\
cargo xtask <command>

  ci     fmt check, clippy (warnings are errors), tests, cargo deny, cargo machete
  help   this text
";

fn main() -> ExitCode {
    let cmd = env::args().nth(1).unwrap_or_default();
    let result = match cmd.as_str() {
        "ci" => ci(),
        "" | "help" | "-h" | "--help" => {
            print!("{HELP}");
            Ok(())
        }
        other => Err(format!("unknown command: {other}\n\n{HELP}")),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("xtask: {err}");
            ExitCode::FAILURE
        }
    }
}

fn ci() -> Result<(), String> {
    let steps: &[(&str, &[&str])] = &[
        ("fmt", &["fmt", "--all", "--check"]),
        (
            "clippy",
            &[
                "clippy",
                "--workspace",
                "--all-targets",
                "--locked",
                "--",
                "-D",
                "warnings",
            ],
        ),
        ("test", &["test", "--workspace", "--locked"]),
        ("deny", &["deny", "--locked", "check"]),
    ];
    for (name, args) in steps {
        println!("==> {name}");
        run("cargo", args)?;
    }
    // Invoked directly: through `cargo machete` the subcommand name arrives as a path.
    println!("==> machete");
    run("cargo-machete", &[])?;
    println!("ci: all steps passed");
    Ok(())
}

fn run(program: &str, args: &[&str]) -> Result<(), String> {
    let status = Command::new(program)
        .args(args)
        .status()
        .map_err(|err| format!("{program}: {err}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{program} {} failed: {status}", args.join(" ")))
    }
}
