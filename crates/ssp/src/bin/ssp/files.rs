//! Commands on files: `format` and the rule-set tools.

use std::{
    fmt::Write as _,
    path::{Path, PathBuf},
};

use serde::Serialize;
use ssp_route::{Destination, Metadata, Network, PlainRuleSet, RuleSet};

use crate::{
    cli::RuleSetFormat,
    out::{Failure, Out},
};

/// `ssp format`: prints the formatted configuration, or with -w rewrites
/// the file when it changes.
pub(crate) fn format(out: Out, path: &Path, write: bool) -> Result<(), Failure> {
    #[derive(Serialize)]
    struct Formatted<'a> {
        formatted: &'a str,
    }
    #[derive(Serialize)]
    struct Written {
        path: String,
        changed: bool,
    }
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("{}: {e}{}", path.display(), crate::config_hint(&e)))?;
    let formatted = ssp::format::format(&text).map_err(|e| format!("{}: {e}", path.display()))?;
    if !write {
        return out.emit(
            &Formatted {
                formatted: &formatted,
            },
            |f| f.formatted.to_owned(),
        );
    }
    let changed = formatted != text;
    if changed {
        // Replace the file a symlink points to.
        let target = std::fs::canonicalize(path).map_err(|e| format!("{}: {e}", path.display()))?;
        replace_file(&target, formatted.as_bytes())
            .map_err(|e| format!("{}: {e}", target.display()))?;
    }
    let path = path.to_string_lossy().into_owned();
    out.emit(&Written { path, changed }, |w| {
        if w.changed {
            format!("{}\n", w.path)
        } else {
            String::new()
        }
    })
}

/// Replaces `target` with `contents` through a temporary file beside it,
/// keeping its permissions; the rename makes the change atomic for a server
/// reloading it.
pub(crate) fn replace_file(target: &Path, contents: &[u8]) -> std::io::Result<()> {
    use std::{
        io::Write as _,
        os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _},
    };
    let metadata = std::fs::metadata(target)?;
    let permissions = metadata.permissions();
    let mut temporary = target.as_os_str().to_owned();
    temporary.push(format!(".ssp-new.{}", std::process::id()));
    let temporary = PathBuf::from(temporary);
    // Created with the target's mode (the umask can only narrow it), so the
    // content, a PSK perhaps, is never readable by more users than before.
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(permissions.mode())
        .open(&temporary)?;
    // The owner and group too, so the group that could read it still can and
    // no other group can. Only root may give a file to another user; anyone
    // else keeps it as their own, as with any other edit, but must keep the
    // group. Before the chmod, which a chown may clear bits of.
    let result = std::os::unix::fs::fchown(&file, Some(metadata.uid()), Some(metadata.gid()))
        .or_else(|_| std::os::unix::fs::fchown(&file, None, Some(metadata.gid())))
        .map_err(|e| {
            std::io::Error::new(e.kind(), format!("keeping group {}: {e}", metadata.gid()))
        })
        .and_then(|()| file.set_permissions(permissions))
        .and_then(|()| file.write_all(contents))
        .and_then(|()| file.sync_all())
        .and_then(|()| std::fs::rename(&temporary, target));
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
        return result;
    }
    // The rename survives a crash only once the directory is on disk. Best
    // effort: the file has been replaced either way.
    if let Some(dir) = target.parent() {
        let _ = std::fs::File::open(dir).and_then(|dir| dir.sync_all());
    }
    Ok(())
}

/// Paths as text: JSON has no other form, and the file is written by then.
#[derive(Serialize)]
struct Saved {
    output: String,
}

/// `ssp rule-set compile`.
pub(crate) fn compile(out: Out, source: &Path, output: Option<PathBuf>) -> Result<(), Failure> {
    let plain = PlainRuleSet::from_json(&read(source)?).map_err(|e| at(source, e))?;
    let binary = plain.to_binary().map_err(|e| at(source, e))?;
    let output = output.unwrap_or_else(|| other_extension(source, "json", "srs"));
    std::fs::write(&output, binary).map_err(|e| at(&output, e))?;
    let output = output.to_string_lossy().into_owned();
    out.emit(&Saved { output }, |_| String::new())
}

/// `ssp rule-set decompile`.
pub(crate) fn decompile(out: Out, binary: &Path, output: Option<PathBuf>) -> Result<(), Failure> {
    let plain = PlainRuleSet::from_binary(&read(binary)?).map_err(|e| at(binary, e))?;
    let output = output.unwrap_or_else(|| other_extension(binary, "srs", "json"));
    std::fs::write(&output, plain.to_json()).map_err(|e| at(&output, e))?;
    let output = output.to_string_lossy().into_owned();
    out.emit(&Saved { output }, |_| String::new())
}

/// `ssp rule-set match`: which top-level rules of a rule-set a domain or an
/// address matches.
pub(crate) fn rule_set_match(
    out: Out,
    path: &Path,
    target: &str,
    format: Option<RuleSetFormat>,
) -> Result<(), Failure> {
    #[derive(Serialize)]
    struct Matched {
        /// Indexes into the set's `rules`.
        matched: Vec<usize>,
    }
    let binary = match format {
        Some(RuleSetFormat::Binary) => true,
        Some(RuleSetFormat::Source) => false,
        None => path.extension().is_some_and(|e| e == "srs"),
    };
    let bytes = read(path)?;
    let set = if binary {
        RuleSet::from_binary(&bytes)
    } else {
        RuleSet::from_json(&bytes)
    }
    .map_err(|e| at(path, e))?;
    let mut buf = [0u8; ssp_route::MAX_DOMAIN_LEN];
    let destination = match target.parse::<std::net::IpAddr>() {
        Ok(ip) => Destination::Ip(std::net::SocketAddr::new(ip.to_canonical(), 0)),
        Err(_) => Destination::Domain(
            ssp_route::normalize_domain(target, &mut buf)
                .ok_or_else(|| format!("{target:?} is too long for a domain"))?,
            0,
        ),
    };
    let md = Metadata {
        network: Network::Tcp,
        source: std::net::SocketAddr::from(([0, 0, 0, 0], 0)),
        destination,
        sniffed_domain: None,
        protocol: None,
        resolved: &[],
    };
    let matched = Matched {
        matched: set.matching_rules(&md),
    };
    out.emit(&matched, |m| {
        if m.matched.is_empty() {
            return "no match\n".to_owned();
        }
        m.matched.iter().fold(String::new(), |mut text, i| {
            let _ = writeln!(text, "match rules[{i}]");
            text
        })
    })
}

fn read(path: &Path) -> Result<Vec<u8>, Failure> {
    std::fs::read(path).map_err(|e| at(path, e))
}

fn at(path: &Path, e: impl std::fmt::Display) -> Failure {
    Failure::Failed(format!("{}: {e}", path.display()))
}

/// `path` with extension `from` swapped for `to`, or `to` appended.
fn other_extension(path: &Path, from: &str, to: &str) -> PathBuf {
    if path.extension().is_some_and(|e| e == from) {
        path.with_extension(to)
    } else {
        let mut name = path.as_os_str().to_owned();
        name.push(format!(".{to}"));
        PathBuf::from(name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn output_names_swap_or_add_the_extension() {
        for (path, want) in [
            ("a/set.json", "a/set.srs"),
            ("set", "set.srs"),
            ("set.txt", "set.txt.srs"),
            ("dir.json/set", "dir.json/set.srs"),
        ] {
            assert_eq!(
                other_extension(Path::new(path), "json", "srs"),
                Path::new(want)
            );
        }
    }
}
