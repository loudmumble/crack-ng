//! Model Context Protocol (MCP) server over stdio, JSON-RPC 2.0 — the fleet-standard
//! agentic surface, hand-rolled (no SDK) to mirror the Go fleet servers. Reads one JSON
//! request per line from stdin and writes one response per line to stdout. Tool handlers
//! re-invoke this binary's own flags (identify / list-modes / crack), so no internal
//! coupling is introduced.

use serde_json::{json, Value};
use std::io::{BufRead, Read, Write};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const DEFAULT_TOOL_TIMEOUT_SECS: u64 = 300;

/// Tool schema definitions exposed to agents.
fn tools() -> Value {
    json!([
        {
            "name": "crackng_identify",
            "description": "Identify the hash type(s) of a hash string or hash file. Read-only, no cracking.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "input":  { "type": "string", "description": "A hash string or path to a hash file" },
                    "mode":   { "type": "string", "description": "Optional Hashcat mode override for ambiguous hex hashes (e.g. '1000' for NTLM)" },
                    "format": { "type": "string", "description": "Optional input format hint: auto, ntds, shadow, kerberoast, asrep, responder" }
                },
                "required": ["input"]
            }
        },
        {
            "name": "crackng_list_modes",
            "description": "List all supported hash types/modes (63+).",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "crackng_crack",
            "description": "Crack a hash file or hash string in headless/batch mode. Auto-selects hashcat (GPU) or John (CPU).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "hashes":        { "type": "string",  "description": "Path to the hash file or raw hash string" },
                    "wordlist":      { "type": "string",  "description": "Optional path to a wordlist" },
                    "mode":          { "type": "string",  "description": "Optional Hashcat mode override (e.g. '1000')" },
                    "format":        { "type": "string",  "description": "Optional input format hint: auto, ntds, shadow, kerberoast, asrep, responder" },
                    "rules":         { "type": "string",  "description": "Optional rule file path or JtR rule section name" },
                    "mask":          { "type": "string",  "description": "Optional mask pattern (e.g. '?l?l?l')" },
                    "cascade":       { "type": "boolean", "description": "Enable smart multi-stage cascade attack" },
                    "stage_timeout": { "type": "integer", "description": "Maximum runtime in seconds per attack / cascade stage" },
                    "force_cpu":     { "type": "boolean", "description": "Force CPU cracking via John the Ripper" },
                    "session":       { "type": "string",  "description": "Optional session name to persist progress" },
                    "data_dir":      { "type": "string",  "description": "Optional data directory for sessions and cache" },
                    "timeout_secs":  { "type": "integer", "description": "Overall MCP tool execution timeout in seconds (default 300)" }
                },
                "required": ["hashes"]
            }
        },
        {
            "name": "crackng_db_dump",
            "description": "List all previously recovered credentials across saved crack-ng sessions (read-only).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "data_dir": { "type": "string", "description": "Optional data directory containing saved sessions" }
                }
            }
        }
    ])
}

/// Execute a crack-ng operation by re-invoking this binary with a bounded timeout; returns stdout.
fn call_tool(name: &str, args: &Value) -> Result<String, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut cmd = Command::new(exe);
    match name {
        "crackng_identify" => {
            let input = args
                .get("input")
                .and_then(Value::as_str)
                .ok_or("input is required")?;
            // Use `--flag=<val>` so values starting with '-' cannot be parsed as flags.
            cmd.args(["--identify", "--no-tui", &format!("--hashes={}", input)]);
            if let Some(m) = args.get("mode").and_then(Value::as_str) {
                cmd.arg(format!("--mode={}", m));
            }
            if let Some(f) = args.get("format").and_then(Value::as_str) {
                cmd.arg(format!("--format={}", f));
            }
        }
        "crackng_list_modes" => {
            cmd.arg("--list-modes");
        }
        "crackng_crack" => {
            let hashes = args
                .get("hashes")
                .and_then(Value::as_str)
                .ok_or("hashes is required")?;
            cmd.args([&format!("--hashes={}", hashes), "--no-tui"]);
            if let Some(wl) = args.get("wordlist").and_then(Value::as_str) {
                cmd.arg(format!("--wordlist={}", wl));
            }
            if let Some(m) = args.get("mode").and_then(Value::as_str) {
                cmd.arg(format!("--mode={}", m));
            }
            if let Some(f) = args.get("format").and_then(Value::as_str) {
                cmd.arg(format!("--format={}", f));
            }
            if let Some(r) = args.get("rules").and_then(Value::as_str) {
                cmd.arg(format!("--rules={}", r));
            }
            if let Some(mask) = args.get("mask").and_then(Value::as_str) {
                cmd.arg(format!("--mask={}", mask));
            }
            if args.get("cascade").and_then(Value::as_bool).unwrap_or(false) {
                cmd.arg("--cascade");
            }
            if let Some(st) = args.get("stage_timeout").and_then(Value::as_u64) {
                cmd.arg(format!("--stage-timeout={}", st.max(1)));
            }
            if args.get("force_cpu").and_then(Value::as_bool).unwrap_or(false) {
                cmd.arg("--force-cpu");
            }
            if let Some(sn) = args.get("session").and_then(Value::as_str) {
                cmd.arg(format!("--session={}", sn));
            }
            if let Some(dd) = args.get("data_dir").and_then(Value::as_str) {
                cmd.arg(format!("--data-dir={}", dd));
            }
        }
        "crackng_db_dump" => {
            cmd.arg("--no-tui");
            if let Some(dd) = args.get("data_dir").and_then(Value::as_str) {
                cmd.arg(format!("--data-dir={}", dd));
            }
        }
        other => return Err(format!("unknown tool: {other}")),
    }

    let timeout_secs = args
        .get("timeout_secs")
        .and_then(Value::as_u64)
        .or_else(|| {
            std::env::var("CRACK_NG_MCP_TIMEOUT_SECS")
                .ok()
                .and_then(|v| v.parse().ok())
        })
        .unwrap_or(DEFAULT_TOOL_TIMEOUT_SECS);
    let timeout = Duration::from_secs(timeout_secs.max(1));

    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn().map_err(|e| e.to_string())?;
    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();

    let out_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut s) = stdout_pipe.take() {
            let _ = s.read_to_end(&mut buf);
        }
        buf
    });
    let err_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut s) = stderr_pipe.take() {
            let _ = s.read_to_end(&mut buf);
        }
        buf
    });

    let start = Instant::now();
    let status = loop {
        match child.try_wait().map_err(|e| e.to_string())? {
            Some(status) => break status,
            None if start.elapsed() >= timeout => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("{name} timed out after {}s", timeout.as_secs()));
            }
            None => std::thread::sleep(Duration::from_millis(25)),
        }
    };

    let stdout_bytes = out_thread.join().unwrap_or_default();
    let stderr_bytes = err_thread.join().unwrap_or_default();
    let stdout = String::from_utf8_lossy(&stdout_bytes).to_string();
    if !status.success() && stdout.is_empty() {
        let stderr = String::from_utf8_lossy(&stderr_bytes).to_string();
        return Err(if stderr.is_empty() {
            format!("{name} failed")
        } else {
            stderr
        });
    }
    Ok(stdout)
}

fn result(id: Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}
fn error(id: Value, code: i64, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}

/// Dispatch a single decoded request to its response (split out for testability).
/// Returns `None` for JSON-RPC 2.0 notifications (requests with no `id` field).
pub fn dispatch(req: &Value) -> Option<Value> {
    // JSON-RPC 2.0 notification (no `id`): MUST NOT send a response
    let id = req.get("id")?.clone();
    let resp = match req.get("method").and_then(Value::as_str).unwrap_or("") {
        "initialize" => result(id, json!({
            "protocolVersion": "2024-11-05",
            "serverInfo": { "name": "crack-ng", "version": VERSION },
            "capabilities": { "tools": {}, "resources": {} }
        })),
        "tools/list" => result(id, json!({ "tools": tools() })),
        "tools/call" => {
            let params = req.get("params").cloned().unwrap_or_else(|| json!({}));
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            if name.is_empty() {
                return Some(error(id, -32602, "tool name is required"));
            }
            let empty = json!({});
            let args = params.get("arguments").unwrap_or(&empty);
            match call_tool(name, args) {
                Ok(text) => result(id, json!({ "content": [{ "type": "text", "text": text }] })),
                Err(e) => error(id, -32603, &e),
            }
        }
        "resources/list" => result(id, json!({ "resources": [] })),
        "resources/read" => error(id, -32601, "no static resources; use tools/call"),
        other => error(id, -32601, &format!("method not found: {other}")),
    };
    Some(resp)
}

/// Run the stdio JSON-RPC loop until stdin is exhausted.
pub fn run() -> anyhow::Result<()> {
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    for line in stdin.lock().lines() {
        let line = line?;
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let resp_opt = match serde_json::from_str::<Value>(line) {
            Ok(req) => dispatch(&req),
            Err(e) => Some(json!({ "jsonrpc": "2.0", "id": Value::Null, "error": { "code": -32700, "message": format!("parse error: {e}") } })),
        };
        if let Some(resp) = resp_opt {
            writeln!(stdout, "{resp}")?;
            stdout.flush()?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initialize_and_tools_list() {
        let init = dispatch(&json!({"jsonrpc":"2.0","id":1,"method":"initialize"})).unwrap();
        assert_eq!(init["result"]["serverInfo"]["name"], "crack-ng");
        let list = dispatch(&json!({"jsonrpc":"2.0","id":2,"method":"tools/list"})).unwrap();
        assert_eq!(list["result"]["tools"].as_array().unwrap().len(), 4);
    }

    #[test]
    fn notifications_produce_no_response() {
        let resp = dispatch(&json!({"jsonrpc":"2.0","method":"notifications/initialized"}));
        assert!(resp.is_none());
    }

    #[test]
    fn unknown_method_and_tool_errors() {
        let m = dispatch(&json!({"jsonrpc":"2.0","id":3,"method":"nope"})).unwrap();
        assert_eq!(m["error"]["code"], -32601);
        let t = dispatch(&json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{}})).unwrap();
        assert_eq!(t["error"]["code"], -32602);
    }
}
