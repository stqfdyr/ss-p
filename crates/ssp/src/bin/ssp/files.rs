//! Replacing a file in one step, and telling whether another edit came between.

use std::{
    io::Write as _,
    os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _},
    path::{Path, PathBuf},
    time::SystemTime,
};

/// What identifies a version of a file without reading it: editors either
/// rewrite in place (size, mtime) or rename a new file over it (inode).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Stamp {
    modified: Option<SystemTime>,
    len: u64,
    inode: u64,
}

impl Stamp {
    /// `None` when the file cannot be read.
    pub(crate) fn of(path: &Path) -> Option<Self> {
        let meta = std::fs::metadata(path).ok()?;
        Some(Self {
            modified: meta.modified().ok(),
            len: meta.len(),
            inode: meta.ino(),
        })
    }
}

/// Replaces `target` with `contents` through a temporary file beside it,
/// keeping its permissions; the rename makes the change atomic for a server
/// reloading it.
pub(crate) fn replace_file(target: &Path, contents: &[u8]) -> std::io::Result<()> {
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
