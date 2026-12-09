//! Files written whole or not at all: a unique temporary file, then a rename

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// Hidden temporary file next to `path`, unique to this process and call
/// (a glob such as `sites/*.caddy` never takes it)
fn temporary(path: &Path) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    let name = path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
    path.with_file_name(format!(".{name}.{}-{}.tmp-ui", std::process::id(), N.fetch_add(1, Ordering::Relaxed)))
}

/// `fill` writes the temporary file, which then takes the place of `path`;
/// on a failure, the temporary file is taken away
fn replace(path: &Path, fill: impl FnOnce(&Path) -> std::io::Result<()>) -> std::io::Result<()> {
    let tmp = temporary(path);
    let done = fill(&tmp).and_then(|_| std::fs::rename(&tmp, path));
    if done.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    done
}

/// Atomic write, owned like `owner_of`
pub fn write_owned(path: &Path, content: &[u8], owner_of: &Path) -> std::io::Result<()> {
    replace(path, |tmp| {
        std::fs::write(tmp, content)?;
        if let Ok(meta) = std::fs::metadata(owner_of) {
            let _ = std::os::unix::fs::chown(tmp, Some(meta.uid()), Some(meta.gid()));
        }
        Ok(())
    })
}

/// Atomic write, readable by this user only, its folder made if needed
pub fn write_private(path: &Path, text: &str) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    replace(path, |tmp| {
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(tmp)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn writes() {
        let dir = std::env::temp_dir().join(format!("csu-fs-{}", std::process::id()));
        let p = dir.join("sub/secret");
        write_private(&p, "a").unwrap();
        write_private(&p, "b").unwrap();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "b");
        assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
        let o = dir.join("owned");
        write_owned(&o, b"x", &dir).unwrap();
        assert_eq!(std::fs::read(&o).unwrap(), b"x");
        // Nothing left behind
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 2);
        assert!(write_owned(&dir.join("none/x"), b"x", &dir).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
