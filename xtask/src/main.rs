//! Project automation. `cargo xtask help` lists the commands.
#![forbid(unsafe_code)]
#![allow(clippy::print_stdout, clippy::print_stderr)]

use std::{
    env,
    process::{Command, ExitCode},
};

const HELP: &str = "\
cargo xtask <command>

  ci                 fmt check, clippy (warnings are errors), tests, cargo deny, cargo machete
  fuzz [SECONDS]     run every fuzz target for SECONDS each (default 60; needs nightly and cargo-fuzz)
  interop DIR        run the interop example against ssserver and sslocal in DIR,
                     including sslocal against the release ssp binary
  help               this text
";

fn main() -> ExitCode {
    let cmd = env::args().nth(1).unwrap_or_default();
    let result = match cmd.as_str() {
        "ci" => ci(),
        "fuzz" => fuzz(env::args().nth(2).as_deref()),
        "interop" => interop(env::args().nth(2).as_deref()),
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
            "fmt fuzz",
            &[
                "fmt",
                "--manifest-path",
                "fuzz/Cargo.toml",
                "--all",
                "--check",
            ],
        ),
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

fn fuzz(seconds: Option<&str>) -> Result<(), String> {
    let seconds: u32 = seconds
        .unwrap_or("60")
        .parse()
        .map_err(|_| "fuzz: SECONDS must be a whole number".to_owned())?;
    let listed = Command::new("cargo")
        .args(["+nightly", "fuzz", "list"])
        .output()
        .map_err(|err| format!("cargo fuzz list: {err}"))?;
    if !listed.status.success() {
        return Err("cargo fuzz list failed: install nightly and cargo-fuzz".to_owned());
    }
    let targets = String::from_utf8_lossy(&listed.stdout).into_owned();
    let max_time = format!("-max_total_time={seconds}");
    for target in targets.lines().filter(|line| !line.is_empty()) {
        println!("==> fuzz {target} ({seconds}s)");
        run(
            "cargo",
            &["+nightly", "fuzz", "run", "-O", target, "--", &max_time],
        )?;
    }
    println!("fuzz: no crashes");
    Ok(())
}

fn interop(dir: Option<&str>) -> Result<(), String> {
    let dir = dir.ok_or("interop: DIR holding ssserver and sslocal is required")?;
    run("cargo", &["build", "--release", "--locked", "-p", "ssp"])?;
    run(
        "cargo",
        &[
            "run",
            "--release",
            "--locked",
            "-p",
            "ss2022",
            "--example",
            "interop",
            "--",
            dir,
            "--ssp",
            "target/release/ssp",
        ],
    )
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
