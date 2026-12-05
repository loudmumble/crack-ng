use crate::fs_util::{
    copy_private_file, ensure_private_dir, get_data_dir, write_private_file_atomic,
};
use crate::state::CrackState;
use anyhow::{Context, Result};
use std::{fs, path::PathBuf};

pub fn get_session_dir() -> PathBuf {
    let data_dir = get_data_dir();
    let _ = ensure_private_dir(&data_dir);
    let path = data_dir.join("sessions");
    let _ = ensure_private_dir(&path);
    path
}

fn validate_session_name(name: &str) -> Result<()> {
    if name.is_empty() {
        anyhow::bail!("Session name must not be empty");
    }
    if name.len() > 128 {
        anyhow::bail!("Session name too long (max 128 characters)");
    }
    if name == "." || name == ".." {
        anyhow::bail!("Session name must not be '.' or '..'");
    }
    if name.contains('/') || name.contains('\\') || name.contains("..") {
        anyhow::bail!("Invalid session name: must not contain path separators or '..'");
    }
    if name.chars().any(|c| c.is_control()) {
        anyhow::bail!("Session name must not contain control characters");
    }
    Ok(())
}

pub fn save_session(session_name: &str, state: &CrackState) -> Result<()> {
    save_session_in(&get_session_dir(), session_name, state)
}

pub fn save_session_in(base_sessions_dir: &std::path::Path, session_name: &str, state: &CrackState) -> Result<()> {
    validate_session_name(session_name)?;
    let session_dir = base_sessions_dir.join(session_name);
    ensure_private_dir(&session_dir)?;

    let mut persisted_state = state.clone();
    for job in &mut persisted_state.jobs {
        let src = PathBuf::from(&job.hash_file_path);
        if src.exists() && !src.starts_with(&session_dir) {
            let dest = session_dir.join(format!("job_{}.hashes", job.id));
            copy_private_file(&src, &dest)?;
            job.hash_file_path = dest.to_string_lossy().to_string();
        }
    }

    let json_path = session_dir.join("session.json");
    let json = serde_json::to_string_pretty(&persisted_state)?;
    write_private_file_atomic(&json_path, json.as_bytes())?;
    Ok(())
}

pub fn load_session(session_name: &str) -> Result<CrackState> {
    load_session_in(&get_session_dir(), session_name)
}

pub fn load_session_in(base_sessions_dir: &std::path::Path, session_name: &str) -> Result<CrackState> {
    validate_session_name(session_name)?;
    let mut path = base_sessions_dir.join(session_name).join("session.json");
    if !path.exists() {
        path = base_sessions_dir.join(format!("{}.json", session_name));
    }
    let json =
        fs::read_to_string(&path).context(format!("Could not find session at {:?}", path))?;
    let state: CrackState = serde_json::from_str(&json)?;
    Ok(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::Job;
    use tempfile::TempDir;

    #[test]
    fn test_validate_session_name_rejects_traversal() {
        assert!(validate_session_name("").is_err());
        assert!(validate_session_name(".").is_err());
        assert!(validate_session_name("..").is_err());
        assert!(validate_session_name("../evil").is_err());
        assert!(validate_session_name("a/b").is_err());
        assert!(validate_session_name("a\\b").is_err());
        assert!(validate_session_name("ok_session-1").is_ok());
    }

    #[test]
    fn test_save_and_load_session_permissions() {
        let tmp = TempDir::new().unwrap();
        let sessions_base = tmp.path().join("sessions");
        ensure_private_dir(&sessions_base).unwrap();

        let hash_file = tmp.path().join("input.hashes");
        fs::write(&hash_file, "5f4dcc3b5aa765d61d8327deb882cf99\n").unwrap();

        let mut st = CrackState::default();
        st.jobs.push(Job {
            id: 0,
            algo_name: "MD5".into(),
            hashcat_mode: Some("0".into()),
            jtr_format: Some("raw-md5".into()),
            hash_file_path: hash_file.to_string_lossy().to_string(),
            total_hashes: 1,
            status: "Pending".into(),
            speed: "-".into(),
            eta: "-".into(),
            eta_seconds: 0,
            cracked: 0,
            engine_used: "Pending".into(),
        });

        save_session_in(&sessions_base, "perm_test", &st).unwrap();
        let loaded = load_session_in(&sessions_base, "perm_test").unwrap();
        assert_eq!(loaded.jobs.len(), 1);
        assert!(loaded.jobs[0].hash_file_path.ends_with("job_0.hashes"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let sdir = sessions_base.join("perm_test");
            assert_eq!(fs::metadata(&sdir).unwrap().permissions().mode() & 0o777, 0o700);
            assert_eq!(
                fs::metadata(sdir.join("session.json")).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert_eq!(
                fs::metadata(sdir.join("job_0.hashes")).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }
}
