//! Versions and write locks for files that more than one writer edits.
//!
//! A file's version is a short hash of its contents. `file_read` reports it,
//! and `file_write` and `file_edit` take it back as `expected_version`, to
//! refuse a write when the file has changed since it was read: another
//! writer's change is then not silently overwritten.
//!
//! Writers serialize on an advisory `flock` of [`DIR_LOCK`] in the target's
//! directory: one lock file per directory rather than per file, to keep
//! workspaces uncluttered, and not the target itself, which a write replaces
//! by rename. A version check and the write that follows are one step under
//! the lock. Other processes that edit the same files (scripts that maintain
//! an agent's memory, say) take the same lock, briefly, around their own
//! read-change-write.
//!
//! Readers never lock. Every writer replaces the file by rename, so a reader
//! sees the old contents or the new, never a mix of the two.

use cap_fs_ext::{FollowSymlinks, OpenOptionsFollowExt};
use cap_std::fs::Dir;
use sha2::{Digest, Sha256};
use std::io;
use std::path::Path;
use std::time::{Duration, Instant};

/// How long a writer waits for another to finish before giving up.
const LOCK_WAIT: Duration = Duration::from_secs(10);

/// The version of a file with these contents: 12 hex digits of its SHA-256.
pub fn content_version(bytes: &[u8]) -> String {
    hex::encode(&Sha256::digest(bytes)[..6])
}

/// The lock file writers take in a directory before changing a file in it.
pub const DIR_LOCK: &str = ".zeroclaw-write.lock";

/// Held while a file is being changed; released when dropped.
#[derive(Debug)]
pub(crate) struct WriteLock(#[allow(dead_code)] std::fs::File);

/// Take `dir`'s write lock, waiting up to [`LOCK_WAIT`] for another writer to
/// finish. Fails with `WouldBlock` if it does not.
pub(crate) fn lock_for_write(dir: &Dir) -> io::Result<WriteLock> {
    let mut options = cap_std::fs::OpenOptions::new();
    options.read(true).write(true).create(true);
    options.follow(FollowSymlinks::No);
    let file = dir.open_with(DIR_LOCK, &options)?.into_std();
    let deadline = Instant::now() + LOCK_WAIT;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(WriteLock(file)),
            Err(std::fs::TryLockError::WouldBlock) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(std::fs::TryLockError::WouldBlock) => {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "another process is still writing it",
                ));
            }
            Err(std::fs::TryLockError::Error(error)) => return Err(error),
        }
    }
}

/// Compare the file's current version with the one the caller read. `None`
/// when they match; otherwise the message to give the caller instead of
/// writing. Call it holding the file's [`WriteLock`].
pub(crate) fn version_conflict(
    dir: &Dir,
    name: &Path,
    display_path: &str,
    expected: &str,
) -> io::Result<Option<String>> {
    let expected = expected.trim().to_ascii_lowercase();
    let current = match dir.read(name) {
        Ok(bytes) => Some(content_version(&bytes)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(error),
    };
    Ok(match current {
        Some(current) if current == expected => None,
        Some(current) => Some(format!(
            "Not written: {display_path} has changed since version {expected} (it is now \
             version {current}). Read it again and redo your change on what it holds now."
        )),
        None => Some(format!(
            "Not written: {display_path} no longer exists, so it is not version {expected}. \
             Check what happened to it before writing."
        )),
    })
}

/// The message for a lock that could not be taken.
pub(crate) fn lock_busy_message(display_path: &str) -> String {
    format!("Not written: another process is writing {display_path}. Try again shortly.")
}

#[cfg(test)]
mod tests {
    use super::*;
    use cap_std::ambient_authority;

    #[test]
    fn version_is_stable_and_content_sensitive() {
        assert_eq!(content_version(b"abc"), content_version(b"abc"));
        assert_ne!(content_version(b"abc"), content_version(b"abd"));
        assert_eq!(content_version(b"abc").len(), 12);
    }

    #[test]
    fn second_writer_waits_for_the_first() {
        let root = tempfile::tempdir().unwrap();
        let dir = Dir::open_ambient_dir(root.path(), ambient_authority()).unwrap();
        let held = lock_for_write(&dir).unwrap();
        let path = root.path().to_path_buf();
        let waiter = std::thread::spawn(move || {
            let dir = Dir::open_ambient_dir(&path, ambient_authority()).unwrap();
            let started = Instant::now();
            let _lock = lock_for_write(&dir).unwrap();
            started.elapsed()
        });
        std::thread::sleep(Duration::from_millis(300));
        drop(held);
        assert!(waiter.join().unwrap() >= Duration::from_millis(250));
    }

    #[test]
    fn conflict_reported_for_changed_or_missing_file() {
        let root = tempfile::tempdir().unwrap();
        let dir = Dir::open_ambient_dir(root.path(), ambient_authority()).unwrap();
        std::fs::write(root.path().join("f.md"), b"one").unwrap();
        let v1 = content_version(b"one");
        assert!(
            version_conflict(&dir, Path::new("f.md"), "f.md", &v1)
                .unwrap()
                .is_none()
        );
        // tolerant of case and surrounding whitespace
        assert!(
            version_conflict(&dir, Path::new("f.md"), "f.md", &format!(" {} ", v1.to_uppercase()))
                .unwrap()
                .is_none()
        );
        std::fs::write(root.path().join("f.md"), b"two").unwrap();
        let msg = version_conflict(&dir, Path::new("f.md"), "f.md", &v1)
            .unwrap()
            .unwrap();
        assert!(msg.contains(&content_version(b"two")), "{msg}");
        std::fs::remove_file(root.path().join("f.md")).unwrap();
        let msg = version_conflict(&dir, Path::new("f.md"), "f.md", &v1)
            .unwrap()
            .unwrap();
        assert!(msg.contains("no longer exists"), "{msg}");
    }
}
