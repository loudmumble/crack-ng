use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};
use tempfile::TempDir;

fn crack_ng_bin() -> &'static str {
    env!("CARGO_BIN_EXE_crack-ng")
}

#[test]
fn test_mcp_stdio_protocol_conformance_and_security() {
    let tmp = TempDir::new().unwrap();
    let data_dir = tmp.path().join("data");
    let hashes = tmp.path().join("h.txt");
    let wordlist = tmp.path().join("w.txt");
    fs::write(&hashes, "5f4dcc3b5aa765d61d8327deb882cf99\n").unwrap();
    fs::write(&wordlist, "password\n").unwrap();

    let mut child = Command::new(crack_ng_bin())
        .env("HOME", tmp.path())
        .arg("--mcp-server")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn mcp server");

    {
        let stdin = child.stdin.as_mut().unwrap();
        // 1. initialize
        writeln!(stdin, "{}", json!({"jsonrpc":"2.0","id":1,"method":"initialize"})).unwrap();
        // 2. notification (MUST produce NO response)
        writeln!(stdin, "{}", json!({"jsonrpc":"2.0","method":"notifications/initialized"})).unwrap();
        // 3. tools/list
        writeln!(stdin, "{}", json!({"jsonrpc":"2.0","id":2,"method":"tools/list"})).unwrap();
        // 4. crackng_identify direct hash with mode override
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"crackng_identify","arguments":{"input":"5f4dcc3b5aa765d61d8327deb882cf99","mode":"1000"}}})
        )
        .unwrap();
        // 5. flag injection attempt on crackng_identify (must NOT execute --list-modes)
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"crackng_identify","arguments":{"input":"--list-modes"}}})
        )
        .unwrap();
        // 6. malformed JSON (must return -32700 and keep serving)
        writeln!(stdin, "{{bad json").unwrap();
        // 7. crackng_crack real hash + wordlist + session persistence
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"crackng_crack","arguments":{"hashes":hashes.to_str().unwrap(),"wordlist":wordlist.to_str().unwrap(),"force_cpu":true,"session":"mcp_sess","data_dir":data_dir.to_str().unwrap()}}})
        )
        .unwrap();
        // 8. crackng_db_dump reads back the saved session
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"crackng_db_dump","arguments":{"data_dir":data_dir.to_str().unwrap()}}})
        )
        .unwrap();
    }

    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    let lines: Vec<Value> = stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("every stdout line must be valid JSON-RPC"))
        .collect();

    // Expect exactly 7 responses (notification produced 0 responses)
    assert_eq!(lines.len(), 7, "stdout:\n{}", stdout);
    assert_eq!(lines[0]["id"], 1);
    assert_eq!(lines[0]["result"]["serverInfo"]["name"], "crack-ng");

    assert_eq!(lines[1]["id"], 2);
    assert_eq!(lines[1]["result"]["tools"].as_array().unwrap().len(), 4);

    assert_eq!(lines[2]["id"], 3);
    let id_text = lines[2]["result"]["content"][0]["text"].as_str().unwrap();
    assert!(id_text.contains("NTLM (Mode 1000)"), "identify text:\n{}", id_text);

    // Flag injection attempt MUST fail (error), NOT succeed with mode list
    assert_eq!(lines[3]["id"], 4);
    assert!(lines[3].get("error").is_some(), "flag injection should error: {:?}", lines[3]);

    // Malformed JSON -> -32700
    assert_eq!(lines[4]["error"]["code"], -32700);

    // Real crackng_crack call recovered 'password'
    assert_eq!(lines[5]["id"], 5);
    let crack_text = lines[5]["result"]["content"][0]["text"].as_str().unwrap();
    assert!(crack_text.contains("password"), "crack text:\n{}", crack_text);

    // crackng_db_dump returns saved session credential
    assert_eq!(lines[6]["id"], 6);
    let dump_text = lines[6]["result"]["content"][0]["text"].as_str().unwrap();
    assert!(dump_text.contains("password"), "dump text:\n{}", dump_text);
}
