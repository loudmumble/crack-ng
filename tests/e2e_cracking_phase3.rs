use std::fs;
use std::process::Command;
use tempfile::TempDir;

fn crack_ng_bin() -> &'static str {
    env!("CARGO_BIN_EXE_crack-ng")
}

fn has_john(home_dir: &std::path::Path) -> bool {
    Command::new("john")
        .env("HOME", home_dir)
        .arg("--list=build-info")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

#[test]
fn test_e2e_dictionary_crack_session_export_report_and_db_viewer() {
    let tmp = TempDir::new().unwrap();
    if !has_john(tmp.path()) {
        eprintln!("Skipping E2E cracking test: john not available");
        return;
    }
    let data_dir = tmp.path().join("data");
    let hashes = tmp.path().join("hashes.txt");
    let wordlist = tmp.path().join("words.txt");
    let csv_out = tmp.path().join("out.csv");
    let json_out = tmp.path().join("out.json");
    let html_out = tmp.path().join("audit.html");

    // MD5("password") = 5f4dcc3b5aa765d61d8327deb882cf99
    // MD5("=test:123") computed via md5sum or we can use MD5("hello") = 5d41402abc4b2a76b9719d911017c592
    // Let's also include MD5("a:b") = 9c8b47047a2726040b30562683c2b106? Let's test known MD5("password") and MD5("hello").
    fs::write(
        &hashes,
        "5f4dcc3b5aa765d61d8327deb882cf99\n5d41402abc4b2a76b9719d911017c592\n",
    )
    .unwrap();
    fs::write(&wordlist, "nope\npassword\nhello\n123456\n").unwrap();

    // Run dictionary attack with session, CSV export, and HTML report
    let out = Command::new(crack_ng_bin())
        .env("HOME", tmp.path())
        .args([
            hashes.to_str().unwrap(),
            wordlist.to_str().unwrap(),
            "--force-cpu",
            "--no-tui",
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--session",
            "e2e_run",
            "--export",
            csv_out.to_str().unwrap(),
            "--report",
            html_out.to_str().unwrap(),
        ])
        .output()
        .expect("failed to execute crack-ng");

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "crack-ng failed:\nSTDOUT:\n{}\nSTDERR:\n{}",
        stdout,
        stderr
    );
    assert!(stdout.contains("password"), "Expected 'password' in stdout:\n{}", stdout);
    assert!(stdout.contains("hello"), "Expected 'hello' in stdout:\n{}", stdout);

    // Verify CSV export exists, has 0600 permissions, and contains both plaintexts
    let csv_content = fs::read_to_string(&csv_out).unwrap();
    assert!(csv_content.contains("password"));
    assert!(csv_content.contains("hello"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&csv_out).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(fs::metadata(&html_out).unwrap().permissions().mode() & 0o777, 0o600);
    }

    // Verify HTML report rendered properly
    let html_content = fs::read_to_string(&html_out).unwrap();
    assert!(html_content.contains("crack-ng Password Audit Report"));
    assert!(html_content.contains("100.0%"));

    // Verify DB viewer (--no-tui with no hash file) reads the saved session and exports JSON
    let db_out = Command::new(crack_ng_bin())
        .env("HOME", tmp.path())
        .args([
            "--no-tui",
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--export",
            json_out.to_str().unwrap(),
        ])
        .output()
        .expect("failed to execute db viewer");
    assert!(db_out.status.success());
    let db_stdout = String::from_utf8_lossy(&db_out.stdout);
    assert!(db_stdout.contains("Recovered 2 unique hashes"), "db stdout:\n{}", db_stdout);
    let json_content = fs::read_to_string(&json_out).unwrap();
    assert!(json_content.contains("password"));
    assert!(json_content.contains("hello"));

    // Verify --resume restores the session cleanly
    let resume_out = Command::new(crack_ng_bin())
        .env("HOME", tmp.path())
        .args([
            "--resume",
            "e2e_run",
            "--force-cpu",
            "--no-tui",
            "--data-dir",
            data_dir.to_str().unwrap(),
        ])
        .output()
        .expect("failed to execute --resume");
    assert!(resume_out.status.success());
    let resume_stdout = String::from_utf8_lossy(&resume_out.stdout);
    assert!(resume_stdout.contains("Recovered 2 hashes"), "resume stdout:\n{}", resume_stdout);
}

#[test]
fn test_e2e_cascade_mode_cracks_and_exits_early() {
    let tmp = TempDir::new().unwrap();
    if !has_john(tmp.path()) {
        eprintln!("Skipping E2E cascade test: john not available");
        return;
    }
    let data_dir = tmp.path().join("data");
    let hashes = tmp.path().join("hashes.txt");
    let wordlist = tmp.path().join("words.txt");

    // MD5("hello") = 5d41402abc4b2a76b9719d911017c592
    fs::write(&hashes, "5d41402abc4b2a76b9719d911017c592\n").unwrap();
    fs::write(&wordlist, "hello\n").unwrap();

    let out = Command::new(crack_ng_bin())
        .env("HOME", tmp.path())
        .args([
            hashes.to_str().unwrap(),
            wordlist.to_str().unwrap(),
            "--cascade",
            "--force-cpu",
            "--no-tui",
            "--data-dir",
            data_dir.to_str().unwrap(),
        ])
        .output()
        .expect("failed to run cascade");

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "cascade failed:\nSTDOUT:\n{}\nSTDERR:\n{}",
        stdout,
        stderr
    );
    assert!(stdout.contains("hello"), "cascade stdout:\n{}", stdout);
}

#[test]
fn test_e2e_secretsdump_account_correlation_and_reuse_report() {
    let tmp = TempDir::new().unwrap();
    if !has_john(tmp.path()) {
        return;
    }

    let data_dir = tmp.path().join("data");
    let ntds = tmp.path().join("ntds.txt");
    let wordlist = tmp.path().join("words.txt");
    let csv_out = tmp.path().join("ntds.csv");
    let html_out = tmp.path().join("ntds.html");

    // NTLM("password") = 8846f7eaee8fb117ad06bdd830b7586c
    fs::write(
        &ntds,
        "CORP\\alice:1001:aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c:::\n\
         CORP\\bob:1002:aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c:::\n",
    )
    .unwrap();
    fs::write(&wordlist, "password\n").unwrap();

    let out = Command::new(crack_ng_bin())
        .env("HOME", tmp.path())
        .args([
            ntds.to_str().unwrap(),
            wordlist.to_str().unwrap(),
            "--force-cpu",
            "--no-tui",
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--export",
            csv_out.to_str().unwrap(),
            "--report",
            html_out.to_str().unwrap(),
        ])
        .output()
        .expect("failed to run secretsdump crack");

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "STDOUT:\n{}\nSTDERR:\n{}", stdout, stderr);
    assert!(stdout.contains("CORP\\alice"), "stdout:\n{}", stdout);
    assert!(stdout.contains("CORP\\bob"), "stdout:\n{}", stdout);

    let csv_content = fs::read_to_string(&csv_out).unwrap();
    assert!(csv_content.contains("CORP\\alice; CORP\\bob"), "csv:\n{}", csv_content);

    let html_content = fs::read_to_string(&html_out).unwrap();
    assert!(html_content.contains("Password Reuse Analysis"), "html:\n{}", html_content);
    assert!(html_content.contains("CORP\\alice, CORP\\bob"), "html:\n{}", html_content);
}

#[test]
fn test_e2e_adaptive_base_word_cascade_cracks_derived_password() {
    let tmp = TempDir::new().unwrap();
    if !has_john(tmp.path()) {
        return;
    }

    let data_dir = tmp.path().join("data");
    let hashes = tmp.path().join("hashes.txt");
    let wordlist = tmp.path().join("words.txt");

    // MD5("Summer2024") = e90664c0af74160644d29e4d6147969b (in initial wordlist)
    // MD5("Summer1")    = 8a5f1e2bd269a9254cc2bdd7023a7d5b (NOT in initial wordlist; cracked via adaptive seed + rules!)
    fs::write(
        &hashes,
        "e90664c0af74160644d29e4d6147969b\n8a5f1e2bd269a9254cc2bdd7023a7d5b\n",
    )
    .unwrap();
    fs::write(&wordlist, "Summer2024\n").unwrap();

    let out = Command::new(crack_ng_bin())
        .env("HOME", tmp.path())
        .args([
            hashes.to_str().unwrap(),
            wordlist.to_str().unwrap(),
            "--cascade",
            "--force-cpu",
            "--no-tui",
            "--data-dir",
            data_dir.to_str().unwrap(),
        ])
        .output()
        .expect("failed to run adaptive cascade");

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "STDOUT:\n{}\nSTDERR:\n{}", stdout, stderr);
    assert!(stdout.contains("Summer2024"), "stdout:\n{}", stdout);
    assert!(
        stdout.contains("Summer1"),
        "Adaptive base-word + rules stage should have cracked Summer1!\nSTDOUT:\n{}",
        stdout
    );
}

#[test]
fn test_e2e_stage_timeout_bounds_uncrackable_cascade() {
    let tmp = TempDir::new().unwrap();
    if !has_john(tmp.path()) {
        return;
    }

    let data_dir = tmp.path().join("data");
    let hashes = tmp.path().join("uncrackable.txt");
    let wordlist = tmp.path().join("tiny.txt");

    // Uncrackable random 32-char MD5 (not in tiny wordlist or 1-2s masks/brute)
    fs::write(&hashes, "deadbeefcafebabe0123456789abcdef\n").unwrap();
    fs::write(&wordlist, "notthis\n").unwrap();

    let started = std::time::Instant::now();
    let out = Command::new(crack_ng_bin())
        .env("HOME", tmp.path())
        .args([
            hashes.to_str().unwrap(),
            wordlist.to_str().unwrap(),
            "--cascade",
            "--stage-timeout",
            "1",
            "--force-cpu",
            "--no-tui",
            "--data-dir",
            data_dir.to_str().unwrap(),
        ])
        .output()
        .expect("failed to run bounded cascade");

    let elapsed = started.elapsed();
    assert!(out.status.success(), "bounded cascade should exit cleanly");
    assert!(
        elapsed.as_secs() < 15,
        "cascade with --stage-timeout 1 took too long: {:?}",
        elapsed
    );
}

#[test]
fn test_e2e_mask_rules_and_show_mode() {
    let tmp = TempDir::new().unwrap();
    if !has_john(tmp.path()) {
        return;
    }

    let data_dir = tmp.path().join("data");
    let mask_hash = tmp.path().join("mask.txt");
    let rule_hash = tmp.path().join("rule.txt");
    let wl = tmp.path().join("wl.txt");
    let show_csv = tmp.path().join("shown.csv");

    // 1. --mask '?l?l?l' cracks MD5("cat") = d077f244def8a70e5ea758bd8352fcd8
    fs::write(&mask_hash, "d077f244def8a70e5ea758bd8352fcd8\n").unwrap();
    let out1 = Command::new(crack_ng_bin())
        .env("HOME", tmp.path())
        .args([
            mask_hash.to_str().unwrap(),
            "--mask",
            "?l?l?l",
            "--force-cpu",
            "--no-tui",
            "--session",
            "mask_sess",
            "--data-dir",
            data_dir.to_str().unwrap(),
        ])
        .output()
        .expect("failed to run --mask");
    let stdout1 = String::from_utf8_lossy(&out1.stdout);
    assert!(out1.status.success(), "mask stdout:\n{}", stdout1);
    assert!(stdout1.contains("cat"), "expected 'cat' in:\n{}", stdout1);

    // 2. --rules Wordlist cracks MD5("Summer1") = 8a5f1e2bd269a9254cc2bdd7023a7d5b from base word "Summer"
    fs::write(&rule_hash, "8a5f1e2bd269a9254cc2bdd7023a7d5b\n").unwrap();
    fs::write(&wl, "Summer\n").unwrap();
    let out2 = Command::new(crack_ng_bin())
        .env("HOME", tmp.path())
        .args([
            rule_hash.to_str().unwrap(),
            wl.to_str().unwrap(),
            "--rules",
            "Wordlist",
            "--force-cpu",
            "--no-tui",
            "--data-dir",
            data_dir.to_str().unwrap(),
        ])
        .output()
        .expect("failed to run --rules");
    let stdout2 = String::from_utf8_lossy(&out2.stdout);
    assert!(out2.status.success(), "rules stdout:\n{}", stdout2);
    assert!(stdout2.contains("Summer1"), "expected 'Summer1' in:\n{}", stdout2);

    // 3. --show recovers both from potfile/saved sessions instantly & exports CSV
    let both = tmp.path().join("both.txt");
    fs::write(
        &both,
        "d077f244def8a70e5ea758bd8352fcd8\n8a5f1e2bd269a9254cc2bdd7023a7d5b\n",
    )
    .unwrap();
    let out3 = Command::new(crack_ng_bin())
        .env("HOME", tmp.path())
        .args([
            "--show",
            both.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--export",
            show_csv.to_str().unwrap(),
        ])
        .output()
        .expect("failed to run --show");
    let stdout3 = String::from_utf8_lossy(&out3.stdout);
    assert!(out3.status.success(), "show stdout:\n{}", stdout3);
    assert!(stdout3.contains("Showing 2/2 cracked hashes"), "show stdout:\n{}", stdout3);
    assert!(stdout3.contains("cat"));
    assert!(stdout3.contains("Summer1"));
    let csv = fs::read_to_string(&show_csv).unwrap();
    assert!(csv.contains("cat"));
    assert!(csv.contains("Summer1"));
}
