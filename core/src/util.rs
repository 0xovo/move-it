//! Small shared helpers.

use std::path::{Path, PathBuf};

use crate::{Error, Result};

/// Copy a browser database (plus its -wal and -shm files) into a private temp folder, so
/// reading never fights a running browser's locks and never changes the original.
/// The folder is removed when the returned guard drops.
pub(crate) fn snapshot_db(path: &Path) -> Result<(tempfile::TempDir, PathBuf)> {
    let dir = tempfile::Builder::new()
        .prefix("moveit-read-")
        .tempdir()
        .map_err(|e| Error::Io(format!("cannot make a scratch folder: {e}")))?;
    let name = path.file_name().ok_or_else(|| Error::Corrupt(format!("bad database path {}", path.display())))?;
    let copy = dir.path().join(name);
    for suffix in ["", "-wal", "-shm"] {
        let mut src = path.as_os_str().to_owned();
        src.push(suffix);
        let src = PathBuf::from(src);
        if src.exists() {
            let mut dst = copy.as_os_str().to_owned();
            dst.push(suffix);
            std::fs::copy(&src, PathBuf::from(dst))
                .map_err(|e| Error::Io(format!("cannot copy {}: {e}", src.display())))?;
        }
    }
    Ok((dir, copy))
}

/// Write `bytes` to `path` so a crash never leaves a torn file: a unique
/// temp file in the same folder, fsynced, renamed over the target, and the
/// folder fsynced after it (where the platform allows). The temp name is
/// unique per process and call, so two writers never share one.
pub(crate) fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "moveit".to_string());
    let tmp = path.with_file_name(format!(".{name}.tmp-{}-{seq}", std::process::id()));
    let write = (|| -> Result<()> {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp).map_err(io_err)?;
        f.write_all(bytes).map_err(io_err)?;
        f.sync_all().map_err(io_err)?;
        Ok(())
    })();
    if let Err(e) = write {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(io_err(e));
    }
    #[cfg(unix)]
    {
        if let Some(dir) = path.parent() {
            if let Ok(d) = std::fs::File::open(dir) {
                let _ = d.sync_all();
            }
        }
    }
    Ok(())
}

/// Publish `bytes` at `path` so an existing target can NEVER be replaced,
/// not even by a file planted after an earlier existence check: the bytes
/// go to a unique temp file in the destination folder (fsynced, like
/// [`atomic_write`]), then the temp is hard-linked to the target name.
/// The link itself is the publish: it fails with AlreadyExists if the
/// target exists at that moment, so there is no check-then-rename window.
/// The temp name is removed afterwards either way, and the folder is
/// fsynced on success (where the platform allows).
pub(crate) fn publish_no_replace(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "moveit".to_string());
    let tmp = path.with_file_name(format!(".{name}.tmp-{}-{seq}", std::process::id()));
    let write = (|| -> Result<()> {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp).map_err(io_err)?;
        f.write_all(bytes).map_err(io_err)?;
        f.sync_all().map_err(io_err)?;
        Ok(())
    })();
    if let Err(e) = write {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    let linked = std::fs::hard_link(&tmp, path);
    if let Err(e) = linked {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            let _ = std::fs::remove_file(&tmp);
            return Err(Error::Io(format!("{} already exists", path.display())));
        }
        if !link_not_supported(&e) {
            let _ = std::fs::remove_file(&tmp);
            return Err(io_err(e));
        }
        // The filesystem cannot hard-link (FAT32/exFAT USB sticks, many
        // SMB shares): fall back to writing the target itself with
        // create_new, so the create is still the no-replace check and
        // there is still no rename (a rename would replace). Any other
        // link error refuses above; there is no rename fallback, ever.
        let copied = publish_via_copy(&tmp, path);
        let _ = std::fs::remove_file(&tmp);
        copied?;
    } else {
        let _ = std::fs::remove_file(&tmp);
    }
    #[cfg(unix)]
    {
        if let Some(dir) = path.parent() {
            if let Ok(d) = std::fs::File::open(dir) {
                let _ = d.sync_all();
            }
        }
    }
    Ok(())
}

/// Whether a hard-link failure means this filesystem does not support
/// hard links (EPERM, EXDEV, EOPNOTSUPP, or the platform equivalent),
/// as opposed to a real refusal the caller must see.
fn link_not_supported(e: &std::io::Error) -> bool {
    if e.kind() == std::io::ErrorKind::Unsupported
        || e.kind() == std::io::ErrorKind::PermissionDenied
    {
        return true;
    }
    // EPERM=1, EXDEV=18, EACCES=13 (may surface as the link being
    // forbidden), EOPNOTSUPP=95 on Linux / 102 on macOS, and the
    // Windows ERROR_NOT_SAME_DEVICE=17 / ERROR_NOT_SUPPORTED=50.
    matches!(e.raw_os_error(), Some(1) | Some(13) | Some(17) | Some(18) | Some(50) | Some(95) | Some(102))
}

/// The no-hard-link fallback for [`publish_no_replace`]: copy the temp
/// file's bytes into the target itself, opened with create_new
/// (O_EXCL), so the create is the no-replace check. An existing target
/// fails that open with AlreadyExists and maps to the same refusal as
/// the link path; a copy that fails partway removes the target it
/// created, so no torn file is left behind.
pub(crate) fn publish_via_copy(tmp: &Path, path: &Path) -> Result<()> {
    use std::io::Write;
    let mut src = std::fs::File::open(tmp).map_err(io_err)?;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut dst = opts.open(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            Error::Io(format!("{} already exists", path.display()))
        } else {
            io_err(e)
        }
    })?;
    let copied = std::io::copy(&mut src, &mut dst)
        .and_then(|_| dst.flush())
        .and_then(|_| dst.sync_all());
    if let Err(e) = copied {
        drop(dst);
        let _ = std::fs::remove_file(path);
        return Err(io_err(e));
    }
    Ok(())
}

fn io_err(e: std::io::Error) -> Error {
    Error::Io(e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn publish_no_replace_never_replaces_an_existing_target() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("work-brave.moveit");
        publish_no_replace(&target, b"first").unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"first");
        // A file planted after any existence check (here: the target
        // itself, already published) can never be replaced.
        let err = publish_no_replace(&target, b"second").unwrap_err();
        assert!(format!("{err}").contains("already exists"), "{err}");
        assert_eq!(std::fs::read(&target).unwrap(), b"first");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1, "temp file must be cleaned up");
    }

    #[test]
    fn publish_via_copy_refuses_an_existing_target_and_writes_exact_bytes() {
        // Regression (attack pass 3, P2): the O_EXCL fallback used when
        // hard links are unsupported (FAT32/exFAT/SMB). Exercised
        // directly here because a link-capable test filesystem cannot
        // reach it through publish_no_replace.
        let dir = tempfile::tempdir().unwrap();
        let tmp = dir.path().join("tmp.bin");
        std::fs::write(&tmp, b"exact bytes \x00\xff").unwrap();
        let target = dir.path().join("work-brave.moveit");
        publish_via_copy(&tmp, &target).unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"exact bytes \x00\xff");
        let err = publish_via_copy(&tmp, &target).unwrap_err();
        assert!(format!("{err}").contains("already exists"), "{err}");
        assert_eq!(std::fs::read(&target).unwrap(), b"exact bytes \x00\xff", "existing target must be untouched");
    }

    #[test]
    fn link_not_supported_classifies_filesystem_errors() {
        let from_raw = |code: i32| std::io::Error::from_raw_os_error(code);
        #[cfg(unix)]
        {
            assert!(link_not_supported(&from_raw(1)), "EPERM");
            assert!(link_not_supported(&from_raw(18)), "EXDEV");
            assert!(link_not_supported(&from_raw(95)), "EOPNOTSUPP");
            assert!(!link_not_supported(&from_raw(28)), "ENOSPC must refuse, not fall back");
            assert!(!link_not_supported(&from_raw(2)), "ENOENT must refuse, not fall back");
        }
        let exists = std::io::Error::from(std::io::ErrorKind::AlreadyExists);
        assert!(!link_not_supported(&exists));
    }
}
