//! Project automation. `cargo xtask help` lists the commands.
#![forbid(unsafe_code)]
#![allow(clippy::print_stdout, clippy::print_stderr)]

use std::{
    collections::VecDeque,
    env, fs,
    num::NonZeroUsize,
    path::{Path, PathBuf},
    process::{Command, ExitCode, Stdio},
    sync::Mutex,
    thread,
};

const HELP: &str = "\
cargo xtask <command>

  ci                 fmt check, clippy (warnings are errors), tests, cargo deny, cargo machete
  fuzz [SECONDS] [-j JOBS]
                     run every fuzz target for SECONDS (default 60), JOBS at a time
                     (default: one per CPU); needs nightly and cargo-fuzz
  interop DIR        run the interop example against ssserver and sslocal in DIR,
                     including sslocal against the ssp binary
  help               this text
";

/// Optimised build profile for interop: same code generation choices as
/// release except LTO, which serialises the build onto one core.
const INTEROP_PROFILE: &str = "quick-release";

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let (cmd, rest) = args
        .split_first()
        .map_or(("", &[][..]), |(c, r)| (c.as_str(), r));
    let result = match cmd {
        "ci" => ci(),
        "fuzz" => FuzzArgs::parse(rest).and_then(|args| fuzz(&args)),
        "interop" => interop(rest.first().map(String::as_str)),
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
        run(Command::new("cargo").args(*args))?;
    }
    // Invoked directly: through `cargo machete` the subcommand name arrives as a path.
    println!("==> machete");
    run(&mut Command::new("cargo-machete"))?;
    println!("ci: all steps passed");
    Ok(())
}

struct FuzzArgs {
    seconds: u32,
    jobs: NonZeroUsize,
}

impl FuzzArgs {
    fn parse(args: &[String]) -> Result<Self, String> {
        let mut seconds = None;
        let mut jobs = None;
        let mut args = args.iter();
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "-j" | "--jobs" => {
                    let value = args.next().ok_or("fuzz: -j needs a number")?;
                    jobs = Some(
                        value
                            .parse()
                            .map_err(|_| "fuzz: JOBS must be a positive whole number")?,
                    );
                }
                value if seconds.is_none() => {
                    seconds = Some(
                        value
                            .parse()
                            .map_err(|_| "fuzz: SECONDS must be a whole number")?,
                    );
                }
                other => return Err(format!("fuzz: unexpected argument {other}")),
            }
        }
        Ok(Self {
            seconds: seconds.unwrap_or(60),
            jobs: jobs
                .unwrap_or_else(|| thread::available_parallelism().unwrap_or(NonZeroUsize::MIN)),
        })
    }
}

/// Builds every target once, then runs them side by side: libFuzzer uses one
/// core per process, so running them in turn leaves the others idle.
fn fuzz(args: &FuzzArgs) -> Result<(), String> {
    let listed = Command::new("cargo")
        .args(["+nightly", "fuzz", "list"])
        .output()
        .map_err(|err| format!("cargo fuzz list: {err}"))?;
    if !listed.status.success() {
        return Err("cargo fuzz list failed: install nightly and cargo-fuzz".to_owned());
    }
    let targets: VecDeque<String> = String::from_utf8_lossy(&listed.stdout)
        .lines()
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect();
    // Explicit: cargo-fuzz otherwise targets the triple it was built for,
    // and a musl build of it cannot link the sanitizers.
    let host = host_triple()?;
    println!("==> fuzz build ({} targets)", targets.len());
    run(Command::new("cargo").args(["+nightly", "fuzz", "build", "-O", "--target", &host]))?;

    let fuzz_dir = workspace_root().join("fuzz");
    let bin_dir = fuzz_dir.join("target").join(&host).join("release");
    let log_dir = fuzz_dir.join("target").join("logs");
    fs::create_dir_all(&log_dir).map_err(|err| format!("{}: {err}", log_dir.display()))?;
    let jobs = args.jobs.get().min(targets.len().max(1));
    println!(
        "==> fuzz {} targets for {}s each, {jobs} at a time",
        targets.len(),
        args.seconds
    );

    let queue = Mutex::new(targets);
    let failures = Mutex::new(Vec::new());
    thread::scope(|scope| {
        for _ in 0..jobs {
            scope.spawn(|| {
                while let Some(target) = next(&queue) {
                    let outcome = fuzz_one(&target, args.seconds, &fuzz_dir, &bin_dir, &log_dir);
                    match outcome {
                        Ok(summary) => println!("ok   {target}: {summary}"),
                        Err(err) => {
                            println!("FAIL {target}: {err}");
                            failures
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .push(target);
                        }
                    }
                }
            });
        }
    });
    let failures = failures
        .into_inner()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if failures.is_empty() {
        println!("fuzz: no crashes");
        Ok(())
    } else {
        Err(format!(
            "fuzz: {} failed; logs in {}",
            failures.join(", "),
            log_dir.display()
        ))
    }
}

fn next(queue: &Mutex<VecDeque<String>>) -> Option<String> {
    queue
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .pop_front()
}

/// Runs one target as `cargo fuzz run` would: its corpus directory and its
/// artifact prefix, output to a log of its own. Returns libFuzzer's closing line.
fn fuzz_one(
    target: &str,
    seconds: u32,
    fuzz_dir: &Path,
    bin_dir: &Path,
    log_dir: &Path,
) -> Result<String, String> {
    let corpus = fuzz_dir.join("corpus").join(target);
    let artifacts = fuzz_dir.join("artifacts").join(target);
    for dir in [&corpus, &artifacts] {
        fs::create_dir_all(dir).map_err(|err| format!("{}: {err}", dir.display()))?;
    }
    let log_path = log_dir.join(format!("{target}.log"));
    let log =
        fs::File::create(&log_path).map_err(|err| format!("{}: {err}", log_path.display()))?;
    let err_log = log
        .try_clone()
        .map_err(|err| format!("{}: {err}", log_path.display()))?;
    let status = Command::new(bin_dir.join(target))
        .arg(&corpus)
        .arg(format!("-artifact_prefix={}/", artifacts.display()))
        .arg(format!("-max_total_time={seconds}"))
        .stdin(Stdio::null())
        .stdout(log)
        .stderr(err_log)
        .status()
        .map_err(|err| format!("{target}: {err}"))?;
    let text = fs::read_to_string(&log_path).unwrap_or_default();
    if status.success() {
        let done = text
            .lines()
            .rev()
            .find(|line| line.starts_with("Done "))
            .unwrap_or("finished");
        return Ok(done.to_owned());
    }
    let tail: Vec<&str> = text.lines().rev().take(15).collect();
    let tail: Vec<&str> = tail.into_iter().rev().collect();
    Err(format!(
        "{status}, log {}\n{}",
        log_path.display(),
        tail.join("\n")
    ))
}

fn host_triple() -> Result<String, String> {
    let out = Command::new("rustc")
        .args(["+nightly", "-vV"])
        .output()
        .map_err(|err| format!("rustc -vV: {err}"))?;
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .find_map(|line| line.strip_prefix("host: "))
        .map(str::to_owned)
        .ok_or_else(|| "rustc -vV printed no host".to_owned())
}

fn interop(dir: Option<&str>) -> Result<(), String> {
    let dir = dir.ok_or("interop: DIR holding ssserver and sslocal is required")?;
    let profile = ["--profile", INTEROP_PROFILE, "--locked"];
    run(Command::new("cargo")
        .args(["build", "-p", "ssp"])
        .args(profile))?;
    let ssp = target_dir().join(INTEROP_PROFILE).join("ssp");
    run(Command::new("cargo")
        .args(["run", "-p", "ss2022", "--example", "interop"])
        .args(profile)
        .arg("--")
        .arg(dir)
        .arg("--ssp")
        .arg(ssp))
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf)
}

/// Where cargo puts build output: `CARGO_TARGET_DIR` when set (relative to the
/// working directory, as cargo reads it), else `target` in the workspace.
fn target_dir() -> PathBuf {
    env::var_os("CARGO_TARGET_DIR").map_or_else(|| workspace_root().join("target"), PathBuf::from)
}

fn run(cmd: &mut Command) -> Result<(), String> {
    let status = cmd.status().map_err(|err| format!("{cmd:?}: {err}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{cmd:?} failed: {status}"))
    }
}
