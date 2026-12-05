use anyhow::{Context, Result};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::RwLock;

static DATA_DIR: RwLock<Option<PathBuf>> = RwLock::new(None);

/// Expand a leading `~` or `~/` to the user's home directory.
pub fn expand_tilde(path: &str) -> PathBuf {
    if path == "~" {
        if let Some(home) = home::home_dir() {
            return home;
        }
    } else if let Some(rest) = path.strip_prefix("~/") {
        if let Some(home) = home::home_dir() {
            return home.join(rest);
        }
    }
    PathBuf::from(path)
}

/// Set the process-wide data directory (from `--data-dir`).
pub fn set_data_dir(dir: PathBuf) {
    if let Ok(mut guard) = DATA_DIR.write() {
        *guard = Some(dir);
    }
}

/// Return the configured data directory, defaulting to `$HOME/.crack-ng`.
pub fn get_data_dir() -> PathBuf {
    if let Ok(guard) = DATA_DIR.read() {
        if let Some(ref dir) = *guard {
            return dir.clone();
        }
    }
    let mut path = home::home_dir().unwrap_or_else(|| PathBuf::from("."));
    path.push(".crack-ng");
    path
}

/// Ensure a directory exists with owner-only (`0o700`) permissions on Unix.
pub fn ensure_private_dir(path: &Path) -> Result<()> {
    fs::create_dir_all(path)
        .with_context(|| format!("Failed to create directory {:?}", path))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

/// Atomically write sensitive bytes to `path` with `0o600` permissions at creation time
/// (no TOCTOU window where the file exists with permissive umask).
pub fn write_private_file_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            fs::create_dir_all(parent)
                .with_context(|| format!("Failed to create parent directory {:?}", parent))?;
        }
    }

    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "file".to_string());
    let tmp_name = format!(
        ".{}.tmp.{}.{}",
        file_name,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    );
    let tmp_path = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.join(tmp_name),
        _ => PathBuf::from(tmp_name),
    };

    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let write_res = (|| -> Result<()> {
        let mut f = opts
            .open(&tmp_path)
            .with_context(|| format!("Failed to create temp file {:?}", tmp_path))?;
        f.write_all(bytes)?;
        f.sync_all().ok();
        Ok(())
    })();

    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }

    fs::rename(&tmp_path, path)
        .with_context(|| format!("Failed to rename {:?} to {:?}", tmp_path, path))?;
    Ok(())
}

/// Copy a sensitive file creating `dst` with `0o600` permissions from the start.
pub fn copy_private_file(src: &Path, dst: &Path) -> Result<()> {
    let data = fs::read(src).with_context(|| format!("Failed to read {:?}", src))?;
    write_private_file_atomic(dst, &data)
}

/// Safely request termination of a child process by PID.
/// Cross-platform: sends SIGTERM on Unix; no-op on non-Unix platforms.
pub fn terminate_pid(pid: u32) {
    #[cfg(unix)]
    {
        if pid > 0 && pid <= i32::MAX as u32 {
            unsafe {
                libc::kill(pid as i32, libc::SIGTERM);
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_expand_tilde() {
        let expanded = expand_tilde("~/.crack-ng");
        assert!(!expanded.to_string_lossy().starts_with('~'));
        assert!(expanded.ends_with(".crack-ng"));

        let abs = expand_tilde("/tmp/custom-dir");
        assert_eq!(abs, PathBuf::from("/tmp/custom-dir"));
    }

    #[test]
    fn test_write_private_file_atomic_permissions() {
        let dir = TempDir::new().unwrap();
        let target = dir.path().join("secret.json");
        write_private_file_atomic(&target, b"{\"secret\":true}").unwrap();

        assert_eq!(fs::read_to_string(&target).unwrap(), "{\"secret\":true}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn test_ensure_private_dir_permissions() {
        let dir = TempDir::new().unwrap();
        let priv_dir = dir.path().join("private");
        ensure_private_dir(&priv_dir).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&priv_dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700);
        }
    }
}
