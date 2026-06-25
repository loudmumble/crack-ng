//! Model Context Protocol (MCP) server over stdio, JSON-RPC 2.0 — the fleet-standard
//! agentic surface, hand-rolled (no SDK) to mirror the Go fleet servers. Reads one JSON
//! request per line from stdin and writes one response per line to stdout. Tool handlers
//! re-invoke this binary's own flags (identify / list-modes / crack), so no internal
//! coupling is introduced.

use serde_json::{json, Value};
use std::io::{BufRead, Write};
use std::process::Command;

const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Tool schema definitions exposed to agents.
fn tools() -> Value {
    json!([
        {
            "name": "crackng_identify",
            "description": "Identify the hash type(s) of a hash string or hash file. Read-only, no cracking.",
            "inputSchema": {
                "type": "object",
                "properties": { "input": { "type": "string", "description": "A hash string or path to a hash file" } },
                "required": ["input"]
            }
        },
        {
            "name": "crackng_list_modes",
            "description": "List all supported hash types/modes (60+).",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "crackng_crack",
            "description": "Crack a hash file with a wordlist in headless/batch mode. Auto-selects hashcat (GPU) or John (CPU).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "hashes":   { "type": "string", "description": "Path to the hash file" },
                    "wordlist": { "type": "string", "description": "Path to the wordlist" }
                },
                "required": ["hashes", "wordlist"]
            }
        }
    ])
}

/// Execute a crack-ng operation by re-invoking this binary; returns its stdout.
fn call_tool(name: &str, args: &Value) -> Result<String, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut cmd = Command::new(exe);
    match name {
        "crackng_identify" => {
            let input = args.get("input").and_then(Value::as_str).ok_or("input is required")?;
            cmd.args(["--identify", input, "--no-tui"]);
        }
        "crackng_list_modes" => {
            cmd.arg("--list-modes");
        }
        "crackng_crack" => {
            let hashes = args.get("hashes").and_then(Value::as_str).ok_or("hashes is required")?;
            let wordlist = args.get("wordlist").and_then(Value::as_str).ok_or("wordlist is required")?;
            cmd.args(["-H", hashes, "-w", wordlist, "--no-tui"]);
        }
        other => return Err(format!("unknown tool: {other}")),
    }
    let out = cmd.output().map_err(|e| e.to_string())?;
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    if !out.status.success() && stdout.is_empty() {
        let stderr = String::from_utf8_lossy(&out.stderr).to_string();
        return Err(if stderr.is_empty() { format!("{name} failed") } else { stderr });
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
pub fn dispatch(req: &Value) -> Value {
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    match req.get("method").and_then(Value::as_str).unwrap_or("") {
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
                return error(id, -32602, "tool name is required");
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
    }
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
        let resp = match serde_json::from_str::<Value>(line) {
            Ok(req) => dispatch(&req),
            Err(e) => json!({ "jsonrpc": "2.0", "id": Value::Null, "error": { "code": -32700, "message": format!("parse error: {e}") } }),
        };
        writeln!(stdout, "{resp}")?;
        stdout.flush()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initialize_and_tools_list() {
        let init = dispatch(&json!({"jsonrpc":"2.0","id":1,"method":"initialize"}));
        assert_eq!(init["result"]["serverInfo"]["name"], "crack-ng");
        let list = dispatch(&json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}));
        assert_eq!(list["result"]["tools"].as_array().unwrap().len(), 3);
    }

    #[test]
    fn unknown_method_and_tool_errors() {
        let m = dispatch(&json!({"jsonrpc":"2.0","id":3,"method":"nope"}));
        assert_eq!(m["error"]["code"], -32601);
        let t = dispatch(&json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{}}));
        assert_eq!(t["error"]["code"], -32602);
    }
}
