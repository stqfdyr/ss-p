//! Replacing a file in one step, and telling whether another edit came between.

use std::{
    fs::{self, File},
    io::{self, Write as _},
    os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, fchown},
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

/// Replaces `target`, unless it has changed since it was `read`, with
/// `contents` through a temporary file beside it, which takes its owner,
/// group, mode, access control list and `user.*` attributes. The rename makes
/// the change atomic for a server reloading it.
pub(crate) fn replace_file(target: &Path, read: Option<Stamp>, contents: &[u8]) -> io::Result<()> {
    let old = File::open(target)?;
    let mut temporary = target.as_os_str().to_owned();
    temporary.push(format!(".ssp-new.{}", std::process::id()));
    let temporary = PathBuf::from(temporary);
    // Closed to all others until it has the target's owner and permissions, so
    // the content, a PSK perhaps, is at no time open to more users than there.
    let file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)
        // One left by an edit that was killed stays in the way until deleted.
        .map_err(|e| io::Error::new(e.kind(), format!("creating {}: {e}", temporary.display())))?;
    let result = fill(&file, &old, contents).and_then(|()| {
        // As late as can be: an edit from here to the rename is lost.
        if Stamp::of(target) != read {
            return Err(io::Error::other(
                "changed while being edited; left as it is, run again",
            ));
        }
        fs::rename(&temporary, target)
    });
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

/// Gives `file` what `old` has but its content, then `contents`.
fn fill(mut file: &File, old: &File, contents: &[u8]) -> io::Result<()> {
    let like = old.metadata()?;
    let acl = ssp_net::acl(old)?;
    // Only root may give a file to another user; anyone else keeps it as their
    // own, as with any other edit. The group must be kept: another one could
    // read the file, and the one that could no longer would.
    let (owner, group) = (like.uid(), like.gid());
    fchown(file, Some(owner), Some(group))
        .or_else(|_| fchown(file, None, Some(group)))
        .map_err(|e| io::Error::new(e.kind(), format!("keeping group {group}: {e}")))?;
    // While its owner may write to the file: the target may be read-only.
    for name in ssp_net::user_attributes(old)? {
        if let Some(value) = ssp_net::attribute(old, &name)? {
            ssp_net::set_attribute(&file, &name, &value)?;
        }
    }
    // A list the directory gave the new file goes. With one of its own, the
    // group's bits of the mode are the most the list may grant: on their own
    // they could open the file to a group the list keeps out.
    ssp_net::set_acl(&file, acl.as_deref())?;
    if acl.is_none() {
        // After the chown, which may clear bits of the mode.
        file.set_permissions(like.permissions())?;
    }
    file.write_all(contents)?;
    file.sync_all()
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;
    use crate::scratch::Scratch;

    #[test]
    fn a_replaced_file_keeps_its_access_control_list_and_attributes() {
        let dir = Scratch::new("acl");
        let path = dir.join("file");
        fs::write(&path, "one").unwrap();
        // The kernel's form: version 2, then tag, permissions and ID of the
        // owner (rw), user 1000 (r), the group (none), the mask (r) and others
        // (none). The mask shows as the group's bits of the mode.
        let entry = |tag: u16, permissions: u16, id: u32| {
            let mut entry = [0; 8];
            entry[..2].copy_from_slice(&tag.to_le_bytes());
            entry[2..4].copy_from_slice(&permissions.to_le_bytes());
            entry[4..].copy_from_slice(&id.to_le_bytes());
            entry
        };
        let mut acl = 2u32.to_le_bytes().to_vec();
        for (tag, permissions, id) in [
            (0x01, 6, u32::MAX),
            (0x02, 4, 1000),
            (0x04, 0, u32::MAX),
            (0x10, 4, u32::MAX),
            (0x20, 0, u32::MAX),
        ] {
            acl.extend(entry(tag, permissions, id));
        }
        let file = File::open(&path).unwrap();
        ssp_net::set_acl(&file, Some(&acl)).unwrap();
        ssp_net::set_attribute(&file, c"user.origin", b"here").unwrap();

        replace_file(&path, Stamp::of(&path), b"two").unwrap();
        let file = File::open(&path).unwrap();
        let origin = ssp_net::attribute(&file, c"user.origin").unwrap();
        assert_eq!(origin.as_deref(), Some(&b"here"[..]));
        assert_eq!(fs::read(&path).unwrap(), b"two");
        assert_eq!(ssp_net::acl(&file).unwrap(), Some(acl));
        let mode = file.metadata().unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o640);
    }

    /// Setting an attribute takes write permission, which root alone does
    /// without.
    #[test]
    fn a_read_only_file_keeps_its_attributes() {
        let dir = Scratch::new("read-only");
        let path = dir.join("file");
        fs::write(&path, "one").unwrap();
        let file = File::open(&path).unwrap();
        ssp_net::set_attribute(&file, c"user.origin", b"here").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
        replace_file(&path, Stamp::of(&path), b"two").unwrap();
        let file = File::open(&path).unwrap();
        let origin = ssp_net::attribute(&file, c"user.origin").unwrap();
        assert_eq!(origin.as_deref(), Some(&b"here"[..]));
        let mode = file.metadata().unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o400);
    }

    #[test]
    fn a_file_without_an_access_control_list_gets_none() {
        let dir = Scratch::new("no-acl");
        let path = dir.join("file");
        fs::write(&path, "one").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o604)).unwrap();
        replace_file(&path, Stamp::of(&path), b"two").unwrap();
        let file = File::open(&path).unwrap();
        assert_eq!(ssp_net::acl(&file).unwrap(), None);
        let mode = file.metadata().unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o604);
    }

    #[test]
    fn a_leftover_in_the_way_is_named() {
        let dir = Scratch::new("leftover");
        let path = dir.join("file");
        fs::write(&path, "one").unwrap();
        // As an edit killed under the same process ID leaves it.
        let leftover = dir.join(format!("file.ssp-new.{}", std::process::id()));
        fs::write(&leftover, "two").unwrap();
        let e = replace_file(&path, Stamp::of(&path), b"three").unwrap_err();
        assert!(e.to_string().contains(leftover.to_str().unwrap()), "{e}");
        assert_eq!(fs::read(&path).unwrap(), b"one");
        assert_eq!(fs::read(&leftover).unwrap(), b"two");
    }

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
        // Changed since the first reading: not replaced, nothing left over.
        assert!(replace_file(&file, Some(first), b"other").is_err());
        assert_eq!(Stamp::of(&file), Some(second));
        assert_eq!(fs::read_dir(&*dir).unwrap().count(), 1);
        replace_file(&file, Some(second), b"other").unwrap();
        assert_ne!(Stamp::of(&file), Some(second));
    }
}
