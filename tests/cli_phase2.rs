use std::fs;
use std::process::Command;
use tempfile::TempDir;

fn crack_ng_bin() -> &'static str {
    env!("CARGO_BIN_EXE_crack-ng")
}

#[test]
fn test_list_modes_shows_all_signatures() {
    let out = Command::new(crack_ng_bin())
        .arg("--list-modes")
        .output()
        .expect("failed to run crack-ng");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Bcrypt ($2*)"));
    assert!(stdout.contains("PBKDF2-SHA256 (Passlib)"));
    assert!(stdout.contains("signatures total."));
}

#[test]
fn test_identify_direct_hash_and_mode_override() {
    // Without -m: 32-char hex identifies as MD5
    let out = Command::new(crack_ng_bin())
        .args(["--identify", "5f4dcc3b5aa765d61d8327deb882cf99"])
        .output()
        .expect("failed to run crack-ng");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("MD5"), "Expected MD5 in:\n{}", stdout);

    // With -m 1000: 32-char hex overrides to NTLM (Mode 1000) / john --format=nt
    let out = Command::new(crack_ng_bin())
        .args(["--identify", "32ed87b87c427c7a25c2ba7f01a6812b", "-m", "1000"])
        .output()
        .expect("failed to run crack-ng");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("NTLM (Mode 1000)"), "Expected NTLM override in:\n{}", stdout);
    assert!(stdout.contains("john --format=nt"), "Expected john --format=nt in:\n{}", stdout);
}

#[test]
fn test_identify_mixed_file_mode_override_preserves_unambiguous() {
    let dir = TempDir::new().unwrap();
    let hashes = dir.path().join("mixed.txt");
    fs::write(
        &hashes,
        "32ed87b87c427c7a25c2ba7f01a6812b\n$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy\n",
    )
    .unwrap();

    let out = Command::new(crack_ng_bin())
        .args(["--identify", hashes.to_str().unwrap(), "-m", "1000"])
        .output()
        .expect("failed to run crack-ng");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("NTLM (Mode 1000)"), "stdout:\n{}", stdout);
    assert!(stdout.contains("Bcrypt ($2*)"), "stdout:\n{}", stdout);
}

#[test]
fn test_binary_detection_only_for_existing_files() {
    let dir = TempDir::new().unwrap();
    let existing_zip = dir.path().join("archive.zip");
    fs::write(&existing_zip, b"PK\x03\x04dummy").unwrap();

    let out = Command::new(crack_ng_bin())
        .args(["--identify", existing_zip.to_str().unwrap()])
        .output()
        .expect("failed to run crack-ng");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("zip2john"), "stdout:\n{}", stdout);

    let missing_zip = dir.path().join("does_not_exist.zip");
    let out2 = Command::new(crack_ng_bin())
        .args(["--identify", missing_zip.to_str().unwrap()])
        .output()
        .expect("failed to run crack-ng");
    assert!(!out2.status.success(), "missing .zip should fail, not print extraction guidance");
}
