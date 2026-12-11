//! `ssp format`, and replacing a file in one step.

use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::out::{Failure, Out};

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
