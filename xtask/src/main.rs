//! Project automation. `cargo xtask help` lists the commands.
#![forbid(unsafe_code)]
#![expect(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "a command-line tool"
)]

use std::{
    collections::{HashSet, VecDeque},
    env,
    ffi::OsString,
    fs, io,
    num::{NonZeroU32, NonZeroUsize},
    path::{Path, PathBuf},
    process::{Command, ExitCode, Stdio},
    sync::{Mutex, MutexGuard, PoisonError},
    thread,
};

const HELP: &str = "\
cargo xtask <command>

  ci [STEP...]       quality gate; STEP is fmt, clippy, test or deny
                     (default: all, in that order). fmt and clippy also cover
                     the fuzz workspace. test uses cargo-nextest when installed,
                     else cargo test
  fuzz [SECONDS] [-j JOBS]
                     run every fuzz target for SECONDS (default 60), JOBS at a time
                     (default: one per CPU), then minimize its corpus in
                     fuzz/corpus (inputs that add no coverage are deleted, the
                     rest take libFuzzer's hash names; the merge is staged in
                     fuzz/merging, on the same file system); needs cargo-fuzz and the
                     toolchain in FUZZ_TOOLCHAIN (default nightly)
  interop DIR [SSP]  run the interop example against ssserver and sslocal in DIR,
                     including sslocal against the ssp binary SSP (default: one
                     built here)
  help               this text
";

/// Optimised build profile for interop: same code generation choices as
/// release except LTO, which serialises the build onto one core.
const INTEROP_PROFILE: &str = "quick-release";

const DEFAULT_FUZZ_SECONDS: NonZeroU32 = NonZeroU32::new(60).expect("non-zero");

const CI_STEPS: [&str; 4] = ["fmt", "clippy", "test", "deny"];

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let (cmd, rest) = args
        .split_first()
        .map_or(("", &[][..]), |(c, r)| (c.as_str(), r));
    let result = match cmd {
        "ci" => ci(rest),
        "fuzz" => FuzzArgs::parse(rest).and_then(|args| fuzz(&args)),
        "interop" => interop(rest),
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

fn ci(steps: &[String]) -> Result<(), String> {
    if let Some(unknown) = steps.iter().find(|s| !CI_STEPS.contains(&s.as_str())) {
        return Err(format!(
            "ci: unknown step {unknown}; steps are {}",
            CI_STEPS.join(", ")
        ));
    }
    for step in CI_STEPS {
        if steps.is_empty() || steps.iter().any(|s| s == step) {
            println!("==> {step}");
            ci_step(step)?;
        }
    }
    println!("ci: all steps passed");
    Ok(())
}

fn ci_step(step: &str) -> Result<(), String> {
    // From the workspace root, so relative paths hold wherever xtask is invoked.
    let cargo = || {
        let mut cmd = Command::new("cargo");
        cmd.current_dir(workspace_root());
        cmd
    };
    match step {
        "fmt" => {
            run(cargo().args(["fmt", "--all", "--check"]))?;
            run(cargo().args([
                "fmt",
                "--manifest-path",
                "fuzz/Cargo.toml",
                "--all",
                "--check",
            ]))
        }
        "clippy" => {
            let lints = ["--all-targets", "--locked", "--", "-D", "warnings"];
            run(cargo().args(["clippy", "--workspace"]).args(lints))?;
            // Fuzzing itself needs nightly; this catches a broken fuzz build on stable.
            run(cargo()
                .args(["clippy", "--manifest-path", "fuzz/Cargo.toml"])
                .args(lints))
        }
        "test" if has_nextest() => {
            run(cargo().args(["nextest", "run", "--workspace", "--locked"]))?;
            // nextest does not run doctests.
            run(cargo().args(["test", "--doc", "--workspace", "--locked"]))
        }
        "test" => run(cargo().args(["test", "--workspace", "--locked"])),
        "deny" => {
            run(cargo().args(["deny", "--locked", "check"]))?;
            // Same policy for the fuzz workspace, which has a lockfile of its own.
            run(cargo().args([
                "deny",
                "--manifest-path",
                "fuzz/Cargo.toml",
                "--locked",
                "check",
            ]))
        }
        _ => unreachable!("steps are checked against CI_STEPS"),
    }
}

fn has_nextest() -> bool {
    Command::new("cargo")
        .args(["nextest", "--version"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

struct FuzzArgs {
    seconds: NonZeroU32,
    jobs: NonZeroUsize,
}

impl FuzzArgs {
    fn parse(args: &[String]) -> Result<Self, String> {
        let mut seconds = None;
        let mut jobs = None;
        let mut args = args.iter();
        while let Some(arg) = args.next() {
            let value = match arg.as_str() {
                "-j" | "--jobs" => Some(args.next().ok_or("fuzz: -j needs a number")?.as_str()),
                other => other
                    .strip_prefix("--jobs=")
                    .or_else(|| other.strip_prefix("-j").filter(|v| !v.is_empty())),
            };
            if let Some(value) = value {
                jobs = Some(value.parse().map_err(|_| {
                    format!("fuzz: JOBS must be a positive whole number, not {value}")
                })?);
            } else if arg.starts_with('-') {
                return Err(format!("fuzz: unknown option {arg}"));
            } else if seconds.is_none() {
                seconds = Some(arg.parse().map_err(|_| {
                    format!("fuzz: SECONDS must be a positive whole number, not {arg}")
                })?);
            } else {
                return Err(format!("fuzz: unexpected argument {arg}"));
            }
        }
        Ok(Self {
            seconds: seconds.unwrap_or(DEFAULT_FUZZ_SECONDS),
            jobs: jobs
                .unwrap_or_else(|| thread::available_parallelism().unwrap_or(NonZeroUsize::MIN)),
        })
    }
}

/// Builds every target once, then runs them side by side: libFuzzer uses one
/// core per process, so running them in turn leaves the others idle.
fn fuzz(args: &FuzzArgs) -> Result<(), String> {
    let toolchain = format!(
        "+{}",
        env::var("FUZZ_TOOLCHAIN").unwrap_or_else(|_| "nightly".to_owned())
    );
    let listed = Command::new("cargo")
        .args([&toolchain, "fuzz", "list"])
        .output()
        .map_err(|err| format!("cargo fuzz list: {err}"))?;
    if !listed.status.success() {
        return Err(format!(
            "cargo {toolchain} fuzz list failed: install the toolchain and cargo-fuzz"
        ));
    }
    let targets: VecDeque<String> = String::from_utf8_lossy(&listed.stdout)
        .lines()
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect();
    // Explicit: cargo-fuzz otherwise targets the triple it was built for,
    // and a musl build of it cannot link the sanitizers.
    let host = host_triple(&toolchain)?;
    println!("==> fuzz build ({} targets)", targets.len());
    run(Command::new("cargo").args([&toolchain, "fuzz", "build", "-O", "--target", &host]))?;

    let fuzz_dir = workspace_root().join("fuzz");
    let target_dir = target_dir(Some(&fuzz_dir.join("Cargo.toml")))?;
    let bin_dir = target_dir.join(&host).join("release");
    let log_dir = target_dir.join("fuzz-logs");
    fs::create_dir_all(&log_dir).map_err(|err| format!("{}: {err}", log_dir.display()))?;
    let jobs = args.jobs.get().min(targets.len().max(1));
    println!(
        "==> fuzz {} targets for {}s each, {jobs} at a time",
        targets.len(),
        args.seconds
    );

    let failures = Mutex::new(Vec::new());
    in_parallel(targets, jobs, |target| {
        match fuzz_one(&target, args.seconds, &fuzz_dir, &bin_dir, &log_dir) {
            Ok(summary) => println!("ok   {target}: {summary}"),
            Err(err) => {
                println!("FAIL {target}: {err}");
                lock(&failures).push(target);
            }
        }
    });
    let failures = failures
        .into_inner()
        .unwrap_or_else(PoisonError::into_inner);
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

/// Runs `work` on every item, `jobs` at a time.
fn in_parallel<T: Send>(items: VecDeque<T>, jobs: usize, work: impl Fn(T) + Sync) {
    let queue = Mutex::new(items);
    thread::scope(|scope| {
        for _ in 0..jobs {
            scope.spawn(|| {
                loop {
                    // A let statement drops the guard before `work` runs; in a
                    // `while let` scrutinee it would be held through the body
                    // and the threads would take turns.
                    let Some(item) = lock(&queue).pop_front() else {
                        break;
                    };
                    work(item);
                }
            });
        }
    });
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Runs one target as `cargo fuzz run` would: its corpus directory and its
/// artifact prefix, output to a log of its own. Returns libFuzzer's closing line.
fn fuzz_one(
    target: &str,
    seconds: NonZeroU32,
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
    let binary = bin_dir.join(target);
    let status = Command::new(&binary)
        .arg(&corpus)
        .arg(format!("-artifact_prefix={}/", artifacts.display()))
        .arg(format!("-max_total_time={seconds}"))
        .stdin(Stdio::null())
        .stdout(log)
        .stderr(err_log)
        .status()
        .map_err(|err| format!("{}: {err}", binary.display()))?;
    let text = read_log(&log_path).unwrap_or_default();
    if status.success() {
        let done = text
            .lines()
            .rev()
            .find(|line| line.starts_with("Done "))
            .unwrap_or("finished");
        let merge_log = log_dir.join(format!("{target}.merge.log"));
        // Outside fuzz/corpus, which CI caches whole; on the corpus's file
        // system, so inputs move in by rename.
        let merged = fuzz_dir.join("merging").join(target);
        return match minimize(&binary, &corpus, &merged, &artifacts, &merge_log) {
            Ok(counts) => Ok(format!("{done}; corpus {counts}")),
            Err(MergeError::Finding(err)) => Err(err),
            // Not a finding: the corpus stays as it was.
            Err(MergeError::Failed(err)) => Ok(format!("{done}; corpus not minimized ({err})")),
        };
    }
    let mut tail: Vec<&str> = text.lines().rev().take(15).collect();
    tail.reverse();
    Err(format!(
        "{status}, log {}\n{}",
        log_path.display(),
        tail.join("\n")
    ))
}

/// Why a corpus was left as it was.
enum MergeError {
    /// An input crashed, timed out or ran out of memory while being merged:
    /// a finding, reported like one from the fuzz run.
    Finding(String),
    /// Anything else.
    Failed(String),
}

/// Keeps only the inputs that add coverage (libFuzzer `-merge=1`, as
/// `cargo fuzz cmin`), so a corpus carried from run to run stays small.
/// The merge is written to `merged`; its inputs move in before the rest are
/// deleted, so an interrupted run leaves a superset. Returns the input
/// counts before and after.
fn minimize(
    binary: &Path,
    corpus: &Path,
    merged: &Path,
    artifacts: &Path,
    log_path: &Path,
) -> Result<String, MergeError> {
    let failed =
        |path: &Path, err: io::Error| MergeError::Failed(format!("{}: {err}", path.display()));
    let _ = fs::remove_dir_all(merged);
    fs::create_dir_all(merged).map_err(|err| failed(merged, err))?;
    // Listed first: only these inputs go through the merge, so only these
    // may be deleted.
    let before = names(corpus).map_err(MergeError::Failed)?;
    let found_before = names(artifacts).map_err(MergeError::Failed)?;
    let log = fs::File::create(log_path).map_err(|err| failed(log_path, err))?;
    let err_log = log.try_clone().map_err(|err| failed(log_path, err))?;
    let status = Command::new(binary)
        .arg("-merge=1")
        .arg(format!("-artifact_prefix={}/", artifacts.display()))
        .arg(merged)
        .arg(corpus)
        .stdin(Stdio::null())
        .stdout(log)
        .stderr(err_log)
        .status()
        .map_err(|err| failed(binary, err))?;
    // libFuzzer restarts the merge past an input that kills it, leaves that
    // input out and still exits 0: a second attempt is a finding even when
    // the input's artifact already existed. With no inputs it exits 0 before
    // any attempt. An unreadable log could hide a restart, so the corpus
    // stays as it was.
    let text = read_log(log_path).map_err(|err| failed(log_path, err))?;
    let found = names(artifacts).map_err(MergeError::Failed)?;
    let new: Vec<_> = found.difference(&found_before).collect();
    if !new.is_empty() || text.contains("MERGE-OUTER: attempt 2") {
        let _ = fs::remove_dir_all(merged);
        return Err(MergeError::Finding(format!(
            "an input failed during the corpus merge (the merge restarted or left new artifacts: {new:?}), log {}",
            log_path.display()
        )));
    }
    if !status.success() {
        let _ = fs::remove_dir_all(merged);
        return Err(MergeError::Failed(format!(
            "merge {status}, log {}",
            log_path.display()
        )));
    }
    let after = adopt(corpus, &before, merged).map_err(MergeError::Failed)?;
    Ok(format!("{} -> {after} inputs", before.len()))
}

/// Makes `corpus` hold the inputs in `merged` in place of `before`, moving
/// them in before deleting the others, and removes `merged`. Inputs added
/// to `corpus` meanwhile stay. Returns the input count of the merge.
fn adopt(corpus: &Path, before: &HashSet<OsString>, merged: &Path) -> Result<usize, String> {
    let fail = |path: &Path, err: io::Error| format!("{}: {err}", path.display());
    let keep = names(merged)?;
    for name in &keep {
        fs::rename(merged.join(name), corpus.join(name)).map_err(|err| fail(corpus, err))?;
    }
    for name in before.difference(&keep) {
        let path = corpus.join(name);
        fs::remove_file(&path).map_err(|err| fail(&path, err))?;
    }
    fs::remove_dir(merged).map_err(|err| fail(merged, err))?;
    Ok(keep.len())
}

/// A libFuzzer log as text; a target may print bytes that are not UTF-8.
fn read_log(path: &Path) -> io::Result<String> {
    fs::read(path).map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
}

/// The file names in `dir`.
fn names(dir: &Path) -> Result<HashSet<OsString>, String> {
    fs::read_dir(dir)
        .and_then(|entries| entries.map(|e| e.map(|e| e.file_name())).collect())
        .map_err(|err| format!("{}: {err}", dir.display()))
}

fn host_triple(toolchain: &str) -> Result<String, String> {
    let out = Command::new("rustc")
        .args([toolchain, "-vV"])
        .output()
        .map_err(|err| format!("rustc -vV: {err}"))?;
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .find_map(|line| line.strip_prefix("host: "))
        .map(str::to_owned)
        .ok_or_else(|| "rustc -vV printed no host".to_owned())
}

fn interop(args: &[String]) -> Result<(), String> {
    let (dir, given) = match args {
        [dir] => (dir, None),
        // As a path: a bare name would be looked up in PATH.
        [dir, ssp] => {
            let ssp = fs::canonicalize(ssp).map_err(|e| format!("interop: {ssp}: {e}"))?;
            (dir, Some(ssp))
        }
        _ => return Err("interop: DIR holding ssserver and sslocal, then optionally SSP".into()),
    };
    let profile = ["--profile", INTEROP_PROFILE, "--locked"];
    let ssp = if let Some(ssp) = given {
        ssp
    } else {
        run(Command::new("cargo")
            .args(["build", "-p", "ssp"])
            .args(profile))?;
        target_dir(None)?.join(INTEROP_PROFILE).join("ssp")
    };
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

/// Where cargo puts build output for a manifest (default: the workspace), as
/// cargo itself resolves it: `CARGO_TARGET_DIR`, `build.target-dir` or `target`.
fn target_dir(manifest: Option<&Path>) -> Result<PathBuf, String> {
    let mut cmd = Command::new("cargo");
    cmd.args(["metadata", "--format-version", "1", "--no-deps", "--locked"]);
    if let Some(manifest) = manifest {
        cmd.arg("--manifest-path").arg(manifest);
    }
    let out = cmd
        .output()
        .map_err(|err| format!("cargo metadata: {err}"))?;
    if !out.status.success() {
        return Err(format!(
            "cargo metadata failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    json_string(&String::from_utf8_lossy(&out.stdout), "target_directory")
        .map(PathBuf::from)
        .ok_or_else(|| "cargo metadata printed no target_directory".to_owned())
}

/// The string value of `key` in compact JSON, unescaped. Enough for
/// cargo's own output; xtask has no dependencies.
fn json_string(json: &str, key: &str) -> Option<String> {
    let start = json.find(&format!("\"{key}\":\""))? + key.len() + 4;
    let mut out = String::new();
    let mut chars = json[start..].chars();
    loop {
        match chars.next()? {
            '"' => return Some(out),
            '\\' => match chars.next()? {
                'n' => out.push('\n'),
                't' => out.push('\t'),
                'u' => {
                    let hex: String = chars.by_ref().take(4).collect();
                    out.push(char::from_u32(u32::from_str_radix(&hex, 16).ok()?)?);
                }
                other => out.push(other),
            },
            c => out.push(c),
        }
    }
}

fn run(cmd: &mut Command) -> Result<(), String> {
    let status = cmd.status().map_err(|err| format!("{cmd:?}: {err}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{cmd:?} failed: {status}"))
    }
}

#[cfg(test)]
mod tests {
    use std::{
        sync::atomic::{AtomicUsize, Ordering},
        time::Duration,
    };

    use super::*;

    fn fuzz_args(args: &[&str]) -> Result<FuzzArgs, String> {
        FuzzArgs::parse(&args.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>())
    }

    #[test]
    fn fuzz_arguments() {
        let args = fuzz_args(&["20", "-j", "3"]).unwrap();
        assert_eq!((args.seconds.get(), args.jobs.get()), (20, 3));
        assert_eq!(fuzz_args(&["--jobs=2"]).unwrap().jobs.get(), 2);
        assert_eq!(fuzz_args(&["-j5", "7"]).unwrap().seconds.get(), 7);
        assert_eq!(fuzz_args(&[]).unwrap().seconds.get(), 60);
        for bad in [
            &["0"][..],
            &["-j", "0"],
            &["--jobs=x"],
            &["--seconds"],
            &["1", "2"],
        ] {
            assert!(fuzz_args(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn work_runs_side_by_side() {
        let running = AtomicUsize::new(0);
        let peak = AtomicUsize::new(0);
        let done = Mutex::new(Vec::new());
        in_parallel((0..8).collect(), 4, |item| {
            let now = running.fetch_add(1, Ordering::SeqCst) + 1;
            peak.fetch_max(now, Ordering::SeqCst);
            thread::sleep(Duration::from_millis(50));
            running.fetch_sub(1, Ordering::SeqCst);
            lock(&done).push(item);
        });
        let mut done = done.into_inner().unwrap();
        done.sort_unstable();
        assert_eq!(done, (0..8).collect::<Vec<_>>());
        assert!(peak.load(Ordering::SeqCst) > 1, "items ran one at a time");
    }

    /// A new directory, gone when the test ends, failed or not.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(name: &str) -> Self {
            let dir = env::temp_dir().join(format!("xtask-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&*dir);
            fs::create_dir(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    impl std::ops::Deref for Scratch {
        type Target = Path;

        fn deref(&self) -> &Path {
            &self.0
        }
    }

    #[test]
    fn adopting_a_merge_keeps_only_its_inputs() {
        let dir = Scratch::new("adopt");
        let (corpus, merged) = (dir.join("t"), dir.join("merging").join("t"));
        for (path, names) in [(&corpus, &["a", "b", "c"][..]), (&merged, &["b", "d"])] {
            fs::create_dir_all(path).unwrap();
            for name in names {
                fs::write(path.join(name), name).unwrap();
            }
        }
        let before = names(&corpus).unwrap();
        // Written while the merge ran: not part of it, so kept.
        fs::write(corpus.join("e"), "e").unwrap();
        assert_eq!(adopt(&corpus, &before, &merged).unwrap(), 2);
        let mut left: Vec<_> = names(&corpus).unwrap().into_iter().collect();
        left.sort();
        assert_eq!(left, ["b", "d", "e"]);
        assert!(!merged.exists());
    }

    /// A stand-in for a fuzz target's merge: `script` runs with libFuzzer's
    /// arguments (`-merge=1 -artifact_prefix=P MERGED CORPUS`).
    fn fake_merge(dir: &Path, inputs: &[&str], script: &str) -> Result<String, MergeError> {
        use std::os::unix::fs::PermissionsExt as _;
        let (corpus, artifacts) = (dir.join("t"), dir.join("artifacts"));
        for path in [&corpus, &artifacts] {
            fs::create_dir_all(path).unwrap();
        }
        for name in inputs {
            fs::write(corpus.join(name), name).unwrap();
        }
        let binary = dir.join("target.sh");
        fs::write(&binary, format!("#!/bin/sh\n{script}\n")).unwrap();
        fs::set_permissions(&binary, fs::Permissions::from_mode(0o755)).unwrap();
        let merged = dir.join("merging").join("t");
        minimize(
            &binary,
            &corpus,
            &merged,
            &artifacts,
            &dir.join("merge.log"),
        )
    }

    #[test]
    fn merges_keep_coverage_and_report_inputs_that_fail() {
        let dir = Scratch::new("merge");
        let ab = &["a", "b"][..];
        let clean = r#"cp "$4/a" "$3/"; echo 'MERGE-OUTER: attempt 1'; echo 'MERGE-OUTER: successful in 1 attempt(s)'"#;
        assert_eq!(fake_merge(&dir, ab, clean).ok().unwrap(), "2 -> 1 inputs");
        assert_eq!(names(&dir.join("t")).unwrap().len(), 1);
        assert!(!dir.join("merging").join("t").exists());

        // With no inputs libFuzzer exits 0 before the first attempt.
        let _ = fs::remove_dir_all(&*dir);
        assert_eq!(
            fake_merge(&dir, &[], "exit 0").ok().unwrap(),
            "0 -> 0 inputs"
        );

        // libFuzzer restarted past a crashing input and still exited 0.
        let _ = fs::remove_dir_all(&*dir);
        let restarted = r#"cp "$4/a" "$3/"; printf 'MERGE-OUTER: attempt %s\n' 1 2; echo 'MERGE-OUTER: successful in 2 attempt(s)'"#;
        assert!(matches!(
            fake_merge(&dir, ab, restarted),
            Err(MergeError::Finding(_))
        ));
        assert_eq!(names(&dir.join("t")).unwrap().len(), 2, "corpus kept");

        // A restart is still seen when the log is not UTF-8.
        let _ = fs::remove_dir_all(&*dir);
        let binary_log = r"printf '\377'; printf 'MERGE-OUTER: attempt %s\n' 1 2";
        assert!(matches!(
            fake_merge(&dir, ab, binary_log),
            Err(MergeError::Finding(_))
        ));

        let _ = fs::remove_dir_all(&*dir);
        let artifact = r#"p=${2#-artifact_prefix=}; echo x > "${p}crash-1"; echo 'MERGE-OUTER: successful in 1 attempt(s)'"#;
        assert!(matches!(
            fake_merge(&dir, ab, artifact),
            Err(MergeError::Finding(_))
        ));

        let _ = fs::remove_dir_all(&*dir);
        assert!(matches!(
            fake_merge(&dir, ab, "exit 3"),
            Err(MergeError::Failed(_))
        ));
        assert_eq!(names(&dir.join("t")).unwrap().len(), 2, "corpus kept");
    }

    #[test]
    fn target_directory_from_metadata() {
        let json = [
            r#"{"packages":[],"target_directory":"/a \"b\"\\c"#,
            "\\",
            "u00e9",
            r#"","version":1}"#,
        ]
        .concat();
        assert_eq!(
            json_string(&json, "target_directory").unwrap(),
            "/a \"b\"\\c\u{e9}"
        );
        assert_eq!(json_string(&json, "missing"), None);
    }
}
