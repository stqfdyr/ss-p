//! Replacing a file in one step, and telling whether another edit came between.

use std::{
    fs::{self, File, Metadata},
    io::{self, Write as _},
    os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _, fchown},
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
        let meta = fs::metadata(path).ok()?;
        Some(Self {
            modified: meta.modified().ok(),
            len: meta.len(),
            inode: meta.ino(),
        })
    }
}

/// Replaces `target` with `contents` through a temporary file beside it, which
/// takes its owner, group and mode, but not an access control list. The rename
/// makes the change atomic for a server reloading it.
pub(crate) fn replace_file(target: &Path, contents: &[u8]) -> io::Result<()> {
    let metadata = fs::metadata(target)?;
    let mut temporary = target.as_os_str().to_owned();
    temporary.push(format!(".ssp-new.{}", std::process::id()));
    let temporary = PathBuf::from(temporary);
    // Created with the target's mode (the umask can only narrow it), so the
    // content, a PSK perhaps, is at no time open to more users than that.
    let file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(metadata.permissions().mode())
        .open(&temporary)?;
    let result = fill(&file, &metadata, contents).and_then(|()| fs::rename(&temporary, target));
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
        return result;
    }
    // The rename survives a crash only once the directory is on disk. Best
    // effort: the file has been replaced either way.
    if let Some(dir) = target.parent() {
        let _ = File::open(dir).and_then(|dir| dir.sync_all());
    }
    Ok(())
}

/// Gives `file` the owner, group and mode in `like`, then `contents`.
fn fill(mut file: &File, like: &Metadata, contents: &[u8]) -> io::Result<()> {
    // Only root may give a file to another user; anyone else keeps it as their
    // own, as with any other edit. The group must be kept: another one could
    // read the file, and the one that could no longer would.
    let (owner, group) = (like.uid(), like.gid());
    fchown(file, Some(owner), Some(group))
        .or_else(|_| fchown(file, None, Some(group)))
        .map_err(|e| io::Error::new(e.kind(), format!("keeping group {group}: {e}")))?;
    // After the chown, which may clear bits of the mode.
    file.set_permissions(like.permissions())?;
    file.write_all(contents)?;
    file.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scratch::Scratch;

    #[test]
    fn a_stamp_changes_with_the_file() {
        let dir = Scratch::new("stamp");
        let file = dir.join("file");
        assert_eq!(Stamp::of(&file), None);
        fs::write(&file, "one").unwrap();
        let first = Stamp::of(&file).unwrap();
        assert_eq!(Stamp::of(&file), Some(first));
        // Rewritten in place, then replaced by another file as long.
        fs::write(&file, "three").unwrap();
        let second = Stamp::of(&file).unwrap();
        assert_ne!(second, first);
        replace_file(&file, b"other").unwrap();
        assert_ne!(Stamp::of(&file), Some(second));
    }
}
