use crate::cascade::{inject_dynamic_masks, inject_targeted_wordlist, CascadeConfig, CascadeStage};
use crate::mask::{analyze_cracked_passwords, generate_targeted_seed_words};
use crate::session::save_session;
use crate::state::{Args, CrackState, ExportRecord};
use chrono::Local;
use std::process::Stdio;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use tokio::sync::Mutex;
use tokio::task::JoinHandle;

/// Minimum interval (seconds) between session saves to avoid I/O storms.
const SAVE_DEBOUNCE_SECS: i64 = 5;

/// Separator character for hashcat output. Using tab avoids ambiguity with
/// colon-containing hash formats (NetNTLMv2, LM:NT pairs, etc.).
const HASHCAT_SEPARATOR: char = '\t';

// ---------------------------------------------------------------------------
// Hardware detection and optimization
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct HardwareProfile {
    pub has_gpu: bool,
    pub gpu_name: String,
    pub gpu_memory_mb: u64,
    /// Hashcat workload profile (1=low, 2=default, 3=high, 4=nightmare)
    pub workload_profile: u8,
    /// Whether to enable -O (optimized kernels, limits passwords to 32 chars)
    pub use_optimized_kernels: bool,
}

/// Parse `hashcat -I` output to discover the best GPU across CUDA, HIP (AMD ROCm),
/// Metal (Apple Silicon), and OpenCL backends. Explicitly skips CPU-only OpenCL devices.
pub fn parse_hashcat_devices(output: &str) -> Option<(String, u64)> {
    let mut best: Option<(String, u64)> = None;
    let mut in_cuda_or_hip = false;
    let mut cur_is_gpu: Option<bool> = None;
    let mut cur_name: Option<String> = None;
    let mut cur_mem_mb: Option<u64> = None;

    let flush_device = |is_gpu: Option<bool>,
                        in_ch: bool,
                        name: &mut Option<String>,
                        mem: &mut Option<u64>,
                        best: &mut Option<(String, u64)>| {
        let gpu_ok = is_gpu.unwrap_or(in_ch);
        if gpu_ok {
            if let Some(n) = name.take() {
                let m = mem.take().unwrap_or(0);
                #[allow(clippy::unnecessary_map_or)]
                if best.as_ref().map_or(true, |(_, bm)| m >= *bm) {
                    *best = Some((n, m));
                }
                return;
            }
        }
        *name = None;
        *mem = None;
    };

    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.starts_with("CUDA Info:") || line.starts_with("HIP Info:") {
            flush_device(cur_is_gpu, in_cuda_or_hip, &mut cur_name, &mut cur_mem_mb, &mut best);
            in_cuda_or_hip = true;
            cur_is_gpu = None;
            continue;
        }
        if line.starts_with("OpenCL Info:") || line.starts_with("Metal Info:") {
            flush_device(cur_is_gpu, in_cuda_or_hip, &mut cur_name, &mut cur_mem_mb, &mut best);
            in_cuda_or_hip = false;
            cur_is_gpu = None;
            continue;
        }
        if line.starts_with("Backend Device ID #") {
            flush_device(cur_is_gpu, in_cuda_or_hip, &mut cur_name, &mut cur_mem_mb, &mut best);
            cur_is_gpu = if in_cuda_or_hip { Some(true) } else { None };
            continue;
        }
        if let Some((_, val)) = line.split_once(':') {
            let key = line.split(':').next().unwrap_or("").trim().trim_end_matches('.');
            let val = val.trim();
            match key {
                "Type" => {
                    cur_is_gpu = Some(val.eq_ignore_ascii_case("GPU"));
                }
                "Name" => {
                    if !val.is_empty() {
                        cur_name = Some(val.to_string());
                    }
                }
                "Memory.Total" => {
                    // Format: "24564 MB (limited to ...)" or "36864 MB"
                    if let Some(num_str) = val.split_whitespace().next() {
                        if let Ok(mb) = num_str.parse::<u64>() {
                            cur_mem_mb = Some(mb);
                        }
                    }
                }
                _ => {}
            }
        }
    }

    flush_device(cur_is_gpu, in_cuda_or_hip, &mut cur_name, &mut cur_mem_mb, &mut best);
    best
}

pub fn detect_hardware() -> HardwareProfile {
    // Fast path: NVIDIA GPU via nvidia-smi
    let nvidia = match std::process::Command::new("nvidia-smi")
        .arg("--query-gpu=name,memory.total")
        .arg("--format=csv,noheader,nounits")
        .output()
    {
        Ok(out) if out.status.success() => {
            let output = String::from_utf8_lossy(&out.stdout);
            let line = output.lines().next().unwrap_or("").trim().to_string();
            let parts: Vec<&str> = line.split(", ").collect();
            let name = parts.first().unwrap_or(&"Unknown GPU").to_string();
            let mem: u64 = parts
                .get(1)
                .and_then(|s| s.trim().parse().ok())
                .unwrap_or(0);
            if !name.is_empty() {
                Some((name, mem))
            } else {
                None
            }
        }
        _ => None,
    };

    // Fallback: multi-vendor GPU detection via `hashcat -I` (AMD ROCm/HIP, OpenCL, Apple Metal)
    let detected = nvidia.or_else(|| {
        std::process::Command::new("hashcat")
            .arg("-I")
            .output()
            .ok()
            .and_then(|out| {
                let combined = format!(
                    "{}\n{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                );
                parse_hashcat_devices(&combined)
            })
    });

    let (has_gpu, gpu_name, gpu_memory) = match detected {
        Some((name, mem)) => (true, name, mem),
        None => (false, String::new(), 0),
    };

    // Workload profile based on VRAM:
    //   8GB+ (RTX 3070+, RTX 4090, etc.) -> 4 (nightmare, max throughput)
    //   4-8GB (GTX 1070, RTX 2060, etc.) -> 3 (high)
    //   <4GB -> 2 (default)
    let workload_profile = if gpu_memory >= 8000 {
        4
    } else if gpu_memory >= 4000 {
        3
    } else {
        2
    };

    HardwareProfile {
        has_gpu,
        gpu_name,
        gpu_memory_mb: gpu_memory,
        workload_profile,
        use_optimized_kernels: has_gpu,
    }
}

/// Apply auto-tuned optimization flags to a hashcat command.
/// These are added BEFORE passthrough args so the user can override (hashcat uses last-wins).
fn apply_hashcat_optimizations(cmd: &mut Command, hw: &HardwareProfile) {
    cmd.arg("-w").arg(hw.workload_profile.to_string());
    if hw.use_optimized_kernels {
        cmd.arg("-O");
    }
}

// ---------------------------------------------------------------------------
// Shared engine output parsing
// ---------------------------------------------------------------------------

/// Parse a single line of engine stdout and update state accordingly.
/// Returns true if a new hash was cracked on this line.
fn parse_engine_line(
    s: &mut CrackState,
    line: &str,
    is_hashcat: bool,
    job_idx: usize,
    algo_name: &str,
) -> bool {
    if is_hashcat {
        parse_hashcat_line(s, line, job_idx, algo_name)
    } else {
        parse_jtr_line(s, line, job_idx, algo_name)
    }
}

fn parse_hashcat_line(
    s: &mut CrackState,
    line: &str,
    job_idx: usize,
    algo_name: &str,
) -> bool {
    // Try JSON status first (--status-json output)
    if line.starts_with('{') && line.contains("\"status\"") {
        parse_hashcat_status_json(s, line, job_idx);
        return false;
    }

    // Legacy machine-readable status lines
    if line.starts_with("STATUS") || line.split('\t').count() > 3 {
        let parts: Vec<&str> = line.split('\t').collect();
        if parts.len() > 5 {
            s.jobs[job_idx].speed = format!("{} H/s", parts[4]);
        }
        return false;
    }

    // Skip known hashcat informational lines that contain colons
    if line.starts_with("Session")
        || line.starts_with("Status")
        || line.starts_with("Time")
        || line.starts_with("Speed")
        || line.starts_with("Recovered")
        || line.starts_with("Progress")
        || line.starts_with("Rejected")
        || line.starts_with("Restore")
        || line.starts_with("Candidates")
        || line.starts_with("HWMon")
        || line.starts_with("Device")
        || line.starts_with("Watchdog")
        || line.starts_with("Hash.")
        || line.starts_with("Guess.")
    {
        return false;
    }

    // Cracked hash output: hash<TAB>plaintext (using custom --separator)
    if line.contains(HASHCAT_SEPARATOR) {
        let parts: Vec<&str> = line.splitn(2, HASHCAT_SEPARATOR).collect();
        if parts.len() == 2 && !parts[0].is_empty() {
            let record = ExportRecord {
                hash: parts[0].to_string(),
                plaintext: parts[1].to_string(),
                algo: algo_name.to_string(),
                timestamp: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
                ..Default::default()
            };
            if s.insert_recovered(record) {
                s.jobs[job_idx].cracked += 1;
                return true;
            }
        }
        return false;
    }

    false
}

/// Format a hash speed into human-readable units (H/s, kH/s, MH/s, GH/s, TH/s).
fn format_speed(hashes_per_sec: u64) -> String {
    if hashes_per_sec >= 1_000_000_000_000 {
        format!("{:.1} TH/s", hashes_per_sec as f64 / 1_000_000_000_000.0)
    } else if hashes_per_sec >= 1_000_000_000 {
        format!("{:.1} GH/s", hashes_per_sec as f64 / 1_000_000_000.0)
    } else if hashes_per_sec >= 1_000_000 {
        format!("{:.1} MH/s", hashes_per_sec as f64 / 1_000_000.0)
    } else if hashes_per_sec >= 1_000 {
        format!("{:.1} kH/s", hashes_per_sec as f64 / 1_000.0)
    } else {
        format!("{} H/s", hashes_per_sec)
    }
}

fn parse_hashcat_status_json(s: &mut CrackState, line: &str, job_idx: usize) {
    let val: serde_json::Value = match serde_json::from_str(line) {
        Ok(v) => v,
        Err(_) => return,
    };

    // Extract aggregate speed and max GPU temp across all devices
    let mut total_speed: u64 = 0;
    let mut max_temp: Option<u64> = None;

    if let Some(devices) = val.get("devices").and_then(|d| d.as_array()) {
        for dev in devices {
            if let Some(spd) = dev.get("speed").and_then(|v| v.as_u64()) {
                total_speed = total_speed.saturating_add(spd);
            }
            if let Some(temp) = dev.get("temp").and_then(|v| v.as_u64()) {
                max_temp = Some(max_temp.map_or(temp, |cur| cur.max(temp)));
            }
        }
    }

    // Update speed (always recompute from base speed so [tempC] never accumulates)
    if total_speed > 0 {
        let base = format_speed(total_speed);
        s.jobs[job_idx].speed = match max_temp {
            Some(temp) => format!("{} [{}C]", base, temp),
            None => base,
        };
    } else if let Some(temp) = max_temp {
        // Strip any prior " [NNNC]" suffix before appending current temp
        let prev = s.jobs[job_idx]
            .speed
            .split(" [")
            .next()
            .unwrap_or("-")
            .to_string();
        s.jobs[job_idx].speed = format!("{} [{}C]", prev, temp);
    }

    // Compute ETA from progress[current, total] and speed
    if total_speed > 0 {
        if let Some(prog) = val.get("progress").and_then(|p| p.as_array()) {
            if prog.len() == 2 {
                if let (Some(cur), Some(tot)) = (prog[0].as_u64(), prog[1].as_u64()) {
                    if tot > 0 && cur < tot {
                        let remaining_secs = (tot - cur).checked_div(total_speed).unwrap_or(0);
                        s.jobs[job_idx].eta_seconds = remaining_secs as i64;
                        if remaining_secs == 0 {
                            s.jobs[job_idx].eta = "<1s".to_string();
                        } else {
                            let h = remaining_secs / 3600;
                            let m = (remaining_secs % 3600) / 60;
                            let sec = remaining_secs % 60;
                            s.jobs[job_idx].eta = format!("{:02}:{:02}:{:02}", h, m, sec);
                        }
                    } else {
                        s.jobs[job_idx].eta_seconds = 0;
                        s.jobs[job_idx].eta = "<1s".to_string();
                    }
                }
            }
        }
    }
}

/// Parse an ETA duration string (`HH:MM:SS` or `D:HH:MM:SS`) into total seconds.
pub fn parse_eta_to_seconds(eta: &str) -> Option<i64> {
    let parts: Vec<i64> = eta
        .trim()
        .split(':')
        .map(|p| p.trim().parse::<i64>().ok())
        .collect::<Option<Vec<_>>>()?;
    match parts.as_slice() {
        [h, m, s] => Some(h * 3600 + m * 60 + s),
        [d, h, m, s] => Some(d * 86400 + h * 3600 + m * 60 + s),
        _ => None,
    }
}

/// Parse a JtR `--progress-every` status line (emitted to stderr or stdout):
/// e.g. `0g 0:00:00:05 12.34% (ETA: 00:00:35) 0g/s 1234Kp/s 1234Kc/s 1234KC/s ...`
/// Returns `true` if the line was recognized as a JtR status update.
pub fn parse_jtr_status_line(s: &mut CrackState, line: &str, job_idx: usize) -> bool {
    // Must contain a candidate speed token ending in "p/s" (e.g. "4560p/s", "1234Kp/s")
    let speed_tok = line
        .split_whitespace()
        .find(|t| t.ends_with("p/s") && t.len() > 3 && t.chars().next().is_some_and(|c| c.is_ascii_digit()));
    let Some(speed) = speed_tok else {
        return false;
    };

    let pct_tok = line
        .split_whitespace()
        .find(|t| t.ends_with('%') && t.chars().next().is_some_and(|c| c.is_ascii_digit()));

    if job_idx < s.jobs.len() {
        s.jobs[job_idx].speed = match pct_tok {
            Some(pct) => format!("{} ({})", speed, pct),
            None => speed.to_string(),
        };

        if let Some(eta_pos) = line.find("(ETA:") {
            let after = &line[eta_pos + 5..];
            if let Some(end_paren) = after.find(')') {
                let eta = after[..end_paren].trim();
                if !eta.is_empty() {
                    s.jobs[job_idx].eta = eta.to_string();
                    if let Some(secs) = parse_eta_to_seconds(eta) {
                        s.jobs[job_idx].eta_seconds = secs;
                    }
                }
            }
        }
    }
    true
}

fn parse_jtr_line(
    s: &mut CrackState,
    line: &str,
    job_idx: usize,
    _algo_name: &str,
) -> bool {
    if parse_jtr_status_line(s, line, job_idx) {
        return false;
    }

    // Skip JtR informational/status lines
    if line.contains("Loaded")
        || line.contains("remaining")
        || line.contains("No password hashes")
        || line.contains("Warning")
        || line.starts_with("Using ")
        || line.starts_with("Press ")
        || line.starts_with("Session ")
        || line.starts_with("Proceeding ")
        || line.starts_with("Node ")
        || line.contains("guesses:")
        || line.contains(" p/s")
    {
        return false;
    }

    // JtR real-time cracked output: "password     (username)" or just "password"
    // The password is left-aligned, optionally followed by spaces and (username).
    // We detect this by looking for the (username) suffix pattern.
    // Note: JtR's real-time output doesn't include the hash, so we record a
    // placeholder. The definitive results are harvested via `john --show` after
    // the child process exits (see harvest_jtr_results).
    if line.ends_with(')') {
        if let Some(paren_start) = line.rfind('(') {
            let password = line[..paren_start].trim_end();
            if !password.is_empty() && !password.contains("DONE") && !password.contains("Session") {
                // This is a real-time crack notification; log it but don't add to
                // recovered -- harvest_jtr_results will capture the definitive
                // hash:password mapping after JtR exits.
                s.push_log(format!("[+] JtR cracked: {} ({})", password, &line[paren_start + 1..line.len() - 1]));
                return false;
            }
        }
    }

    // Generic log line (skip empty lines and lines that look like status summaries)
    if !line.trim().is_empty() {
        s.push_log(line.to_string());
    }
    false
}

/// Harvest cracked results from JtR by running `john --show` after execution.
/// Falls back to potfile cross-referencing when `--show` returns `?` as the hash
/// (which happens for raw hash formats without usernames).
fn harvest_jtr_results(
    s: &mut CrackState,
    job_idx: usize,
    hash_file: &str,
    jtr_format: Option<&str>,
    algo_name: &str,
) {
    let mut cmd = std::process::Command::new("john");
    if let Some(fmt) = jtr_format {
        cmd.arg(format!("--format={}", fmt));
    }
    cmd.arg("--show");
    cmd.arg(hash_file);

    let output = match cmd.output() {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).to_string(),
        Ok(o) => {
            let stderr = String::from_utf8_lossy(&o.stderr);
            s.push_log(format!("[!] JtR --show failed: {}", stderr.lines().next().unwrap_or("")));
            return;
        }
        Err(e) => {
            s.push_log(format!("[!] JtR --show exec failed: {}", e));
            return;
        }
    };

    // Build a set of original hashes from the hash file for potfile cross-referencing.
    // Lowercased for case-insensitive matching against potfile entries.
    let original_hashes: std::collections::HashSet<String> =
        std::fs::read_to_string(hash_file)
            .unwrap_or_default()
            .lines()
            .map(|l| l.trim().to_lowercase())
            .filter(|l| !l.is_empty())
            .collect();

    let before = s.jobs[job_idx].cracked;

    // Check if --show output contains `?` placeholders (raw hash formats).
    // When JtR shows `?:plaintext`, it means the hash file had no username field,
    // so we need to cross-reference with the potfile to recover the actual hashes.
    let has_placeholder = output.lines().any(|l| {
        let l = l.trim();
        !l.is_empty() && !l.contains("password hash") && l.starts_with("?:")
    });

    if has_placeholder {
        // Potfile cross-reference: read JtR potfiles and match against our hash file
        harvest_from_potfiles(s, job_idx, &original_hashes, algo_name);
    } else {
        // Standard parsing: hash:plaintext from --show output (preserving colons inside plaintext)
        for line in output.lines() {
            let line = line.trim_end_matches(['\r', '\n']);
            if line.trim().is_empty() || line.contains("password hash") {
                continue;
            }
            if let Some((hash_part, plain_part)) = crate::potfile::split_hash_and_plaintext(line) {
                if !hash_part.is_empty() && !plain_part.is_empty() {
                    let record = ExportRecord {
                        hash: hash_part.to_string(),
                        plaintext: plain_part.to_string(),
                        algo: algo_name.to_string(),
                        timestamp: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
                        ..Default::default()
                    };
                    if s.insert_recovered(record) {
                        s.jobs[job_idx].cracked += 1;
                    }
                }
            }
        }
    }

    let harvested = s.jobs[job_idx].cracked - before;
    if harvested > 0 {
        s.push_log(format!(
            "[+] Harvested {} cracked hashes from JtR for {}",
            harvested, algo_name
        ));
    }
}

/// Cross-reference JtR potfiles against a set of original hashes to recover
/// hash:plaintext mappings. JtR potfile entries may have format prefixes like
/// `$dynamic_0$hash:plaintext` that need to be stripped to match raw hashes.
fn harvest_from_potfiles(
    s: &mut CrackState,
    job_idx: usize,
    original_hashes: &std::collections::HashSet<String>,
    algo_name: &str,
) {
    let mut potfile_paths = Vec::new();

    // JtR stores pot in its run directory ($JOHN/john.pot)
    if let Ok(john_path) = std::process::Command::new("which")
        .arg("john")
        .output()
    {
        if john_path.status.success() {
            let john_bin = String::from_utf8_lossy(&john_path.stdout).trim().to_string();
            let john_dir = std::path::Path::new(&john_bin)
                .parent()
                .unwrap_or(std::path::Path::new("."));
            let pot = john_dir.join("john.pot");
            if pot.exists() {
                potfile_paths.push(pot);
            }
            // If it's a shell wrapper script (starts with "#!"), also check the target binary's dir.
            // Never read ELF binaries into memory.
            let is_script = std::fs::File::open(&john_bin)
                .ok()
                .and_then(|mut f| {
                    use std::io::Read;
                    let mut magic = [0u8; 2];
                    f.read_exact(&mut magic).ok().map(|_| magic == *b"#!")
                })
                .unwrap_or(false);
            if is_script {
                if let Ok(content) = std::fs::read_to_string(&john_bin) {
                    for line in content.lines() {
                        if line.contains("exec ") || line.contains("john") {
                            for word in line.split_whitespace() {
                                if word.contains("/john") && !word.starts_with('#') {
                                    let real_dir = std::path::Path::new(word)
                                        .parent()
                                        .unwrap_or(std::path::Path::new("."));
                                    let pot = real_dir.join("john.pot");
                                    if pot.exists() {
                                        potfile_paths.push(pot);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // Also check standard locations
    if let Some(home) = home::home_dir() {
        let pot = home.join(".john").join("john.pot");
        if pot.exists() {
            potfile_paths.push(pot);
        }
    }

    // Deduplicate
    potfile_paths.sort();
    potfile_paths.dedup();

    for pot_path in &potfile_paths {
        let content = match std::fs::read_to_string(pot_path) {
            Ok(c) => c,
            Err(_) => continue,
        };
        for line in content.lines() {
            let line = line.trim_end_matches(['\r', '\n']);
            if line.trim().is_empty() {
                continue;
            }
            if let Some((hash_part, plain_part)) = crate::potfile::split_hash_and_plaintext(line) {
                if hash_part.is_empty() || plain_part.is_empty() {
                    continue;
                }
                let raw_hash = crate::potfile::strip_jtr_prefix(hash_part);
                if original_hashes.contains(&raw_hash.to_lowercase()) {
                    let record = ExportRecord {
                        hash: raw_hash.to_string(),
                        plaintext: plain_part.to_string(),
                        algo: algo_name.to_string(),
                        timestamp: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
                        ..Default::default()
                    };
                    if s.insert_recovered(record) {
                        s.jobs[job_idx].cracked += 1;
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Shared child process runner
// ---------------------------------------------------------------------------

/// Spawn stdout and stderr reader tasks, returning their JoinHandles.
fn spawn_output_readers(
    stdout: tokio::process::ChildStdout,
    stderr: tokio::process::ChildStderr,
    state: Arc<Mutex<CrackState>>,
    job_idx: usize,
    algo_name: String,
    session_name: Option<String>,
    is_hashcat: bool,
) -> (JoinHandle<()>, JoinHandle<()>) {
    let st_out = state.clone();
    let algo_out = algo_name;
    let session_out = session_name;

    let stdout_handle = tokio::spawn(async move {
        let mut reader = BufReader::new(stdout).lines();
        while let Ok(Some(line)) = reader.next_line().await {
            let save_needed = {
                let mut s = st_out.lock().await;
                let cracked = parse_engine_line(&mut s, &line, is_hashcat, job_idx, &algo_out);
                if cracked {
                    if let Some(sn) = &session_out {
                        let now = Local::now().timestamp();
                        if now - s.last_save_time >= SAVE_DEBOUNCE_SECS {
                            s.last_save_time = now;
                            Some(sn.clone())
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                } else {
                    None
                }
            }; // lock dropped here
            // Perform file I/O outside the lock scope
            if let Some(sn) = save_needed {
                let s = st_out.lock().await;
                let _ = save_session(&sn, &s);
            }
        }
    });

    let st_err = state;
    let stderr_handle = tokio::spawn(async move {
        let mut reader = BufReader::new(stderr).lines();
        while let Ok(Some(line)) = reader.next_line().await {
            let mut s = st_err.lock().await;
            if !is_hashcat && parse_jtr_status_line(&mut s, &line, job_idx) {
                continue;
            }
            s.push_log(format!("[!] {}", line));
        }
    });

    (stdout_handle, stderr_handle)
}

/// Run a child process: spawn it, read output, wait for exit, join readers.
/// Returns the exit success status.
async fn run_child(
    mut cmd: Command,
    state: Arc<Mutex<CrackState>>,
    job_idx: usize,
    algo_name: String,
    session_name: Option<String>,
    is_hashcat: bool,
) -> Option<i32> {
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            let mut s = state.lock().await;
            s.jobs[job_idx].status = "Failed".to_string();
            s.push_log(format!("[!] Engine spawn failed: {}", e));
            return None;
        }
    };

    // Store child PID so TUI can signal termination on quit
    {
        let mut s = state.lock().await;
        s.active_child_pid = child.id();
    }

    let stdout = child.stdout.take().expect("stdout must be piped");
    let stderr = child.stderr.take().expect("stderr must be piped");

    let (stdout_handle, stderr_handle) = spawn_output_readers(
        stdout,
        stderr,
        state.clone(),
        job_idx,
        algo_name,
        session_name.clone(),
        is_hashcat,
    );

    let status = match child.wait().await {
        Ok(s) => s,
        Err(e) => {
            let mut s = state.lock().await;
            s.push_log(format!("[!] Failed to wait on child process: {}", e));
            return Some(-1);
        }
    };

    // Clear active PID
    {
        let mut s = state.lock().await;
        s.active_child_pid = None;
    }

    // Wait for readers to drain all buffered output before proceeding
    let _ = stdout_handle.await;
    let _ = stderr_handle.await;

    // Final session save after child exits (catches anything debounced)
    if let Some(sn) = &session_name {
        let s = state.lock().await;
        let _ = save_session(sn, &s);
    }

    Some(status.code().unwrap_or(-1))
}

/// Spin-wait while `is_paused` is true. Checks every 250ms.
/// Updates overall_status to "Paused" while waiting, restores `prev_status` on resume.
async fn wait_if_paused(state: &Arc<Mutex<CrackState>>) {
    let is_paused = { state.lock().await.is_paused };
    if !is_paused {
        return;
    }
    let prev_status = {
        let mut s = state.lock().await;
        let prev = s.overall_status.clone();
        s.overall_status = "Paused".to_string();
        prev
    };
    loop {
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        let s = state.lock().await;
        if !s.is_paused || s.quit_requested {
            break;
        }
    }
    {
        let mut s = state.lock().await;
        s.overall_status = prev_status;
    }
}

// ---------------------------------------------------------------------------
// Standard orchestrator
// ---------------------------------------------------------------------------

/// Deterministic FNV-1a 64-bit hash for invariant cascade checkpoint keys.
fn fnv1a_hash(s: &str) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in s.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

/// Compute an invariant per-attack checkpoint base path for cascade mode.
/// Keyed by `(job_id, stage_label, attack_label)` rather than mutable `stage_idx` so
/// dynamically injected adaptive stages never shift or collide with prior checkpoints.
pub fn cascade_checkpoint_base_path(
    session_name: &str,
    job_id: usize,
    stage_label: &str,
    attack_label: &str,
) -> (std::path::PathBuf, String) {
    let ckpt_dir = crate::session::get_session_dir()
        .join(session_name)
        .join("checkpoints");
    let _ = crate::fs_util::ensure_private_dir(&ckpt_dir);
    let key_hash = fnv1a_hash(&format!("{}|{}", stage_label, attack_label));
    let fname = format!("job_{}_c{:016x}", job_id, key_hash);
    let session_key = format!("crackng_{}_{}", session_name, fname);
    (ckpt_dir.join(fname), session_key)
}

/// Compute a per-job checkpoint base path inside `<session_dir>/<name>/checkpoints/`.
pub fn checkpoint_base_path(
    session_name: &str,
    job_id: usize,
    stage_idx: Option<usize>,
) -> std::path::PathBuf {
    let ckpt_dir = crate::session::get_session_dir()
        .join(session_name)
        .join("checkpoints");
    let _ = crate::fs_util::ensure_private_dir(&ckpt_dir);
    let fname = match stage_idx {
        Some(s) => format!("job_{}_s{}", job_id, s),
        None => format!("job_{}", job_id),
    };
    ckpt_dir.join(fname)
}

/// Apply native engine checkpointing (`--session`) or mid-attack restore (`--restore`)
/// when a checkpoint file already exists. Returns `(command, restored_from_checkpoint)`.
pub fn apply_checkpoint_or_restore(
    mut cmd: Command,
    is_hashcat: bool,
    ckpt_base: &std::path::Path,
    session_key: &str,
    stage_timeout: Option<u64>,
) -> (Command, bool) {
    if is_hashcat {
        let hc_restore_exists = home::home_dir().is_some_and(|h| {
            h.join(".local")
                .join("share")
                .join("hashcat")
                .join("sessions")
                .join(format!("{}.restore", session_key))
                .exists()
                || h.join(".hashcat")
                    .join(format!("{}.restore", session_key))
                    .exists()
        });
        if hc_restore_exists {
            let mut restore = Command::new("hashcat");
            restore.arg(format!("--session={}", session_key));
            restore.arg("--restore");
            restore.arg("--status").arg("--status-json").arg("--status-timer=5").arg("--quiet");
            restore.arg("--separator").arg(format!("{}", HASHCAT_SEPARATOR));
            if let Some(secs) = stage_timeout {
                restore.arg(format!("--runtime={}", secs.max(1)));
            }
            return (restore, true);
        }
        cmd.arg(format!("--session={}", session_key));
        (cmd, false)
    } else {
        let rec_path = ckpt_base.with_extension("rec");
        if rec_path.exists() {
            let mut restore = Command::new("john");
            restore.arg(format!("--restore={}", ckpt_base.display()));
            restore.arg("--progress-every=5");
            if let Some(secs) = stage_timeout {
                restore.arg(format!("--max-run-time={}", secs.max(1)));
            }
            return (restore, true);
        }
        cmd.arg(format!("--session={}", ckpt_base.display()));
        (cmd, false)
    }
}

fn cleanup_checkpoint(ckpt_base: &std::path::Path) {
    let _ = std::fs::remove_file(ckpt_base.with_extension("rec"));
    let _ = std::fs::remove_file(ckpt_base.with_extension("log"));
}

fn jtr_rule_arg(rule: &std::path::Path) -> String {
    let s = rule.to_string_lossy();
    // Hashcat .rule file paths are incompatible with JtR's --rules=<section>; map to Wordlist.
    if s.ends_with(".rule") || s.contains('/') || s.contains('\\') {
        "--rules=Wordlist".to_string()
    } else {
        format!("--rules={}", s)
    }
}

/// Build the standard (non-cascade) Hashcat or JtR command for a job.
/// Ensures Hashcat receives `<hashfile>` BEFORE any wordlist or brute-force mask.
fn build_standard_command(
    args: &Args,
    job: &crate::state::Job,
    resolved_wordlist: Option<&std::path::PathBuf>,
    use_gpu: bool,
    hw: &HardwareProfile,
) -> (Command, bool) {
    if let (true, Some(mode)) = (use_gpu, &job.hashcat_mode) {
        let mut c = Command::new("hashcat");
        c.arg("-m").arg(mode);
        let default_brute =
            args.attack_mode.is_none() && args.mask.is_none() && resolved_wordlist.is_none();
        if let Some(a) = &args.attack_mode {
            c.arg("-a").arg(a);
        } else if args.mask.is_some() {
            c.arg("-a").arg("3");
        } else if resolved_wordlist.is_some() {
            c.arg("-a").arg("0");
        } else {
            c.arg("-a").arg("3");
        }
        // Hashcat requires <hashfile> BEFORE <wordlist|mask>
        c.arg(&job.hash_file_path);
        if let Some(m) = &args.mask {
            c.arg(m);
        } else if let Some(w) = resolved_wordlist {
            c.arg(w);
            if let Some(r) = &args.rules {
                c.arg("-r").arg(r);
            }
        } else if default_brute {
            c.arg("?a?a?a?a?a?a");
        }
        c.arg("--status").arg("--status-json").arg("--status-timer=5").arg("--quiet");
        c.arg("--separator").arg(format!("{}", HASHCAT_SEPARATOR));
        if let Some(secs) = args.stage_timeout {
            c.arg(format!("--runtime={}", secs.max(1)));
        }
        apply_hashcat_optimizations(&mut c, hw);
        for a in &args.passthrough {
            c.arg(a);
        }
        (c, true)
    } else {
        let mut c = Command::new("john");
        if let Some(fmt) = &job.jtr_format {
            c.arg(format!("--format={}", fmt));
        }
        c.arg("--progress-every=5");
        if let Some(m) = &args.mask {
            c.arg(format!("--mask={}", m));
        } else if let Some(w) = resolved_wordlist {
            c.arg(format!("--wordlist={}", w.display()));
            if let Some(r) = &args.rules {
                c.arg(jtr_rule_arg(r));
            }
        }
        if let Some(secs) = args.stage_timeout {
            c.arg(format!("--max-run-time={}", secs.max(1)));
        }
        for a in &args.passthrough {
            c.arg(a);
        }
        c.arg(&job.hash_file_path);
        (c, false)
    }
}

pub async fn run_orchestrator(args: &Args, state: Arc<Mutex<CrackState>>) {
    let num_jobs = state.lock().await.jobs.len();
    let hw = detect_hardware();
    let use_gpu = if args.force_gpu {
        true
    } else if args.force_cpu {
        false
    } else {
        hw.has_gpu
    };

    if hw.has_gpu {
        let mut s = state.lock().await;
        s.push_log(format!(
            "[*] GPU: {} ({} MB) -- workload: {}, optimized kernels: on",
            hw.gpu_name, hw.gpu_memory_mb, hw.workload_profile
        ));
    }

    {
        let mut s = state.lock().await;
        s.overall_status = "Cracking".to_string();
    }

    for i in 0..num_jobs {
        if state.lock().await.quit_requested { break; }
        wait_if_paused(&state).await;
        {
            let mut s = state.lock().await;
            if s.jobs[i].status == "Complete"
                || s.jobs[i].status == "Exhausted"
                || s.jobs[i].status.contains("Skipped")
            {
                continue;
            }
            s.active_job_idx = Some(i);
            s.jobs[i].status = "Cracking".to_string();
            let algo = s.jobs[i].algo_name.clone();
            s.push_log(format!(
                "[*] Starting batch job {}/{} ({})",
                i + 1, num_jobs, algo
            ));

            if use_gpu && s.jobs[i].hashcat_mode.is_some() {
                s.jobs[i].engine_used = "Hashcat GPU".to_string();
            } else if s.jobs[i].jtr_format.is_some() {
                s.jobs[i].engine_used = "Jumbo John".to_string();
            } else {
                s.jobs[i].status = "Skipped (No Engine)".to_string();
                continue;
            }
        }

        let job = state.lock().await.jobs[i].clone();

        // Resolve user wordlist: decompress if needed (engines can't read .gz/.bz2/.xz)
        let resolved_wordlist: Option<std::path::PathBuf> = args.wordlist.as_ref().map(|w| {
            if crate::wordlist::is_compressed(w) {
                crate::wordlist::decompress_path(w).unwrap_or_else(|| w.clone())
            } else {
                w.clone()
            }
        });

        let (mut cmd, is_hashcat) =
            build_standard_command(args, &job, resolved_wordlist.as_ref(), use_gpu, &hw);

        // Wire native engine checkpointing / mid-attack restore when a named session is active
        let ckpt_base = if let Some(ref sn) = args.session {
            let base = checkpoint_base_path(sn, job.id, None);
            let key = format!("crackng_{}_j{}", sn, job.id);
            let (new_cmd, restored) =
                apply_checkpoint_or_restore(cmd, is_hashcat, &base, &key, args.stage_timeout);
            cmd = new_cmd;
            Some((base, restored))
        } else {
            None
        };
        if let Some((_, true)) = ckpt_base {
            let mut s = state.lock().await;
            s.push_log(format!(
                "[*] Restoring mid-attack checkpoint for job {} ({})",
                i + 1, job.algo_name
            ));
        }

        let success = run_child(
            cmd,
            state.clone(),
            i,
            job.algo_name.clone(),
            args.session.clone(),
            is_hashcat,
        )
        .await;

        if let Some(exit_code) = success {
            // Remove checkpoint files when attack completes cleanly (cracked or exhausted)
            if let Some((ref base, _)) = ckpt_base {
                let completed_cleanly = if is_hashcat {
                    exit_code == 0 || exit_code == 1
                } else {
                    exit_code == 0
                };
                if completed_cleanly {
                    cleanup_checkpoint(base);
                }
            }
            let mut s = state.lock().await;
            // Harvest JtR results via --show (JtR doesn't emit hash:password in real-time)
            if !is_hashcat {
                harvest_jtr_results(
                    &mut s,
                    i,
                    &job.hash_file_path,
                    job.jtr_format.as_deref(),
                    &job.algo_name,
                );
            }
            s.jobs[i].status = if is_hashcat {
                // Hashcat exit codes: 0=cracked, 1=exhausted, 2=aborted, 4=runtime limit, other=error
                match exit_code {
                    0 => "Complete".to_string(),
                    1 => "Exhausted".to_string(),
                    4 => "Timeout".to_string(),
                    _ => format!("Failed (exit {})", exit_code),
                }
            } else {
                // JtR exit codes: 0=success (cracked or exhausted), 1+=error
                match exit_code {
                    0 => if s.jobs[i].cracked > 0 {
                        "Complete".to_string()
                    } else {
                        "Exhausted".to_string()
                    },
                    _ => format!("Failed (exit {})", exit_code),
                }
            };
            s.push_log(format!("[*] Batch job {} finished.", i + 1));
        }
    }

    let mut s = state.lock().await;
    s.overall_status = "Finished".to_string();
    s.end_time = Some(Local::now().timestamp());
    s.active_job_idx = None;
    if let Some(sn) = &args.session {
        let _ = save_session(sn, &s);
    }
}

// ---------------------------------------------------------------------------
// Cascade orchestrator with live adaptive mask injection
// ---------------------------------------------------------------------------

pub async fn run_cascade_orchestrator(
    args: &Args,
    state: Arc<Mutex<CrackState>>,
    mut config: CascadeConfig,
) {
    let num_jobs = state.lock().await.jobs.len();
    let hw = detect_hardware();
    let use_gpu = if args.force_gpu {
        true
    } else if args.force_cpu {
        false
    } else {
        hw.has_gpu
    };

    if hw.has_gpu {
        let mut s = state.lock().await;
        s.push_log(format!(
            "[*] GPU: {} ({} MB) -- workload: {}, optimized kernels: on",
            hw.gpu_name, hw.gpu_memory_mb, hw.workload_profile
        ));
    }

    {
        let mut s = state.lock().await;
        s.overall_status = "Cascade Running".to_string();
    }

    // Resume from the last completed stage if restoring a session
    let resume_from = {
        let s = state.lock().await;
        s.cascade_completed_idx
    };
    let mut stage_idx = resume_from;
    if stage_idx > 0 {
        let mut s = state.lock().await;
        s.push_log(format!(
            "[*] Cascade: resuming from stage {} (skipping {} completed)",
            stage_idx + 1,
            stage_idx
        ));
    }
    // Track adaptive base-word seeds & temp files so they are cleaned up on cascade exit
    let mut tried_seed_words: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut _adaptive_wordlists: Vec<tempfile::TempPath> = Vec::new();
    let adaptive_rule: Option<std::path::PathBuf> = {
        let rules = crate::wordlist::find_rules();
        rules
            .iter()
            .find(|r| {
                r.file_name()
                    .map(|f| f == "best64.rule" || f == "OneRuleToRuleThemAll.rule" || f == "toggles1.rule")
                    .unwrap_or(false)
            })
            .cloned()
            .or_else(|| {
                // On CPU/JtR, pass a marker so build_stage_attacks enables `--rules=Wordlist`
                if !use_gpu {
                    Some(std::path::PathBuf::from("Wordlist"))
                } else {
                    None
                }
            })
    };

    while stage_idx < config.stages.len() {
        // Early exit: check if all non-skipped jobs are done before entering next stage
        let (all_done, any_cracked) = {
            let s = state.lock().await;
            let non_skipped: Vec<&crate::state::Job> = s.jobs.iter().filter(|j| !j.status.contains("Skipped")).collect();
            if non_skipped.is_empty() {
                (true, false)
            } else {
                let done = non_skipped.iter().all(|j| j.cracked >= j.total_hashes);
                let cracked = non_skipped.iter().any(|j| j.cracked > 0);
                (done, cracked)
            }
        };
        if all_done {
            let mut s = state.lock().await;
            if any_cracked {
                s.push_log("[+] All hashes cracked! Skipping remaining cascade stages.".to_string());
            } else {
                s.push_log("[*] No actionable jobs remaining. Ending cascade.".to_string());
            }
            break;
        }

        let stage = config.stages[stage_idx].clone();

        {
            let mut s = state.lock().await;
            let label = describe_stage(&stage);
            s.cascade_stage = Some(format!(
                "Stage {}/{}: {}",
                stage_idx + 1,
                config.stages.len(),
                label
            ));
            s.push_log(format!(
                "[*] Cascade stage {}/{}: {}",
                stage_idx + 1,
                config.stages.len(),
                label
            ));
            // Record stage start time
            while s.stage_times.len() <= stage_idx {
                s.stage_times.push((0, None));
            }
            s.stage_times[stage_idx] = (Local::now().timestamp(), None);
            s.skip_stage_requested = false;
            s.stage_attack_progress = (0, 0, 0);
        }

        if matches!(stage, CascadeStage::PotfileCheck) {
            // Run --show for each job to recover previously-cracked hashes from potfile
            for i in 0..num_jobs {
                let (hc_mode, jtr_fmt, hash_file, algo_name) = {
                    let s = state.lock().await;
                    let job = &s.jobs[i];
                    if job.status.contains("Skipped") {
                        continue;
                    }
                    (
                        job.hashcat_mode.clone(),
                        job.jtr_format.clone(),
                        job.hash_file_path.clone(),
                        job.algo_name.clone(),
                    )
                };

                // Try hashcat --show first (GPU path), then JtR --show as fallback
                // Each engine uses a different separator for unambiguous parsing.
                let sep_str = format!("{}", HASHCAT_SEPARATOR);
                let show_output = if use_gpu {
                    if let Some(mode) = &hc_mode {
                        std::process::Command::new("hashcat")
                            .arg("-m").arg(mode)
                            .arg(&hash_file)
                            .arg("--show")
                            .arg("--quiet")
                            .arg("--separator").arg(&sep_str)
                            .output()
                            .ok()
                            .filter(|o| o.status.success())
                            .map(|o| (String::from_utf8_lossy(&o.stdout).to_string(), HASHCAT_SEPARATOR))
                    } else {
                        None
                    }
                } else {
                    None
                };

                let show_output = show_output.or_else(|| {
                    if let Some(fmt) = &jtr_fmt {
                        std::process::Command::new("john")
                            .arg(format!("--format={}", fmt))
                            .arg("--show")
                            .arg(&hash_file)
                            .output()
                            .ok()
                            .filter(|o| o.status.success())
                            .map(|o| (String::from_utf8_lossy(&o.stdout).to_string(), ':'))
                    } else {
                        None
                    }
                });

                if let Some((text, sep)) = show_output {
                    // Check for JtR `?` placeholder (raw hash formats without usernames)
                    let has_jtr_placeholder = sep == ':' && text.lines().any(|l| {
                        let l = l.trim();
                        !l.is_empty() && !l.contains("password hash") && l.starts_with("?:")
                    });

                    if has_jtr_placeholder {
                        // Use potfile cross-reference for raw hash formats
                        let original_hashes: std::collections::HashSet<String> =
                            std::fs::read_to_string(&hash_file)
                                .unwrap_or_default()
                                .lines()
                                .map(|l| l.trim().to_lowercase())
                                .filter(|l| !l.is_empty())
                                .collect();
                        let mut s = state.lock().await;
                        let before = s.jobs[i].cracked;
                        harvest_from_potfiles(&mut s, i, &original_hashes, &algo_name);
                        let stage_recovered = s.jobs[i].cracked - before;
                        if stage_recovered > 0 {
                            s.push_log(format!(
                                "[+] Potfile: recovered {} hashes for {} via potfile cross-reference",
                                stage_recovered, algo_name
                            ));
                        }
                    } else {
                        let mut s = state.lock().await;
                        let before = s.jobs[i].cracked;
                        for line in text.lines() {
                            let line = line.trim();
                            if line.is_empty() {
                                continue;
                            }
                            // Skip JtR summary line: "N password hashes cracked, M left"
                            if line.contains("password hash") {
                                continue;
                            }
                            if !line.contains(sep) {
                                continue;
                            }
                            // Hashcat uses tab separator (unambiguous). JtR uses ':' where
                            // the password is the LAST field -- use rfind to handle
                            // hashes that contain colons (NetNTLMv2, shadow, etc.).
                            let (hash_part, plain_part) = if sep == HASHCAT_SEPARATOR {
                                let parts: Vec<&str> = line.splitn(2, sep).collect();
                                if parts.len() == 2 { (parts[0], parts[1]) } else { continue }
                            } else if let Some(pair) = crate::potfile::split_hash_and_plaintext(line) {
                                pair
                            } else {
                                continue
                            };
                            if !hash_part.is_empty() {
                                let record = ExportRecord {
                                    hash: hash_part.to_string(),
                                    plaintext: plain_part.to_string(),
                                    algo: algo_name.clone(),
                                    timestamp: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
                                    ..Default::default()
                                };
                                if s.insert_recovered(record) {
                                    s.jobs[i].cracked += 1;
                                }
                            }
                        }
                        let stage_recovered = s.jobs[i].cracked - before;
                        let engine_name = if sep == HASHCAT_SEPARATOR { "hashcat" } else { "john" };
                        if stage_recovered > 0 {
                            s.push_log(format!(
                                "[+] Potfile: recovered {} hashes for {} via {} --show",
                                stage_recovered, algo_name, engine_name
                            ));
                        }
                    }
                }
            }
            // Record completed stage for session resume
            {
                let mut s = state.lock().await;
                s.cascade_completed_idx = stage_idx + 1;
                if let Some(t) = s.stage_times.get_mut(stage_idx) {
                    t.1 = Some(Local::now().timestamp());
                }
            }
            stage_idx += 1;
            continue;
        }

        let stage_started = std::time::Instant::now();
        let mut stage_skipped = false;
        for i in 0..num_jobs {
            // Check if user requested stage skip or stage timeout elapsed
            if let Some(limit) = args.stage_timeout {
                if stage_started.elapsed().as_secs() >= limit {
                    break;
                }
            }
            {
                let s = state.lock().await;
                if s.skip_stage_requested {
                    stage_skipped = true;
                    break;
                }
            }

            let remaining_budget = args.stage_timeout.map(|limit| {
                limit.saturating_sub(stage_started.elapsed().as_secs()).max(1)
            });

            // Single lock: check skip conditions + build attacks + get algo_name
            let (attacks, algo_name) = {
                let mut s = state.lock().await;
                if s.jobs[i].cracked >= s.jobs[i].total_hashes
                    || s.jobs[i].status.contains("Skipped")
                {
                    continue;
                }
                let job = &s.jobs[i];
                let a = build_stage_attacks(job, &stage, use_gpu, &hw, remaining_budget);
                let name = job.algo_name.clone();
                // Accumulate total attack count for this stage across all jobs
                s.stage_attack_progress.1 += a.len();
                (a, name)
            };

            let stage_desc = describe_stage(&stage);
            for (mut cmd, is_hashcat, attack_label) in attacks {
                if let Some(limit) = args.stage_timeout {
                    if stage_started.elapsed().as_secs() >= limit {
                        break;
                    }
                }
                // Wait if paused, check skip/quit before each attack
                wait_if_paused(&state).await;
                {
                    let s = state.lock().await;
                    if s.quit_requested {
                        stage_skipped = true;
                        break;
                    }
                    if s.skip_stage_requested {
                        stage_skipped = true;
                        break;
                    }
                }

                // Single lock: set active job + status + engine
                let job_id = {
                    let mut s = state.lock().await;
                    s.active_job_idx = Some(i);
                    s.jobs[i].status = format!("Cascade: {}", attack_label);
                    s.jobs[i].engine_used = if is_hashcat {
                        "Hashcat GPU".to_string()
                    } else {
                        "Jumbo John".to_string()
                    };
                    s.jobs[i].id
                };

                for a in &args.passthrough {
                    cmd.arg(a);
                }

                // Wire native engine checkpointing / mid-attack restore for cascade attacks
                let cascade_ckpt = if let Some(ref sn) = args.session {
                    let (base, key) =
                        cascade_checkpoint_base_path(sn, job_id, &stage_desc, &attack_label);
                    let (new_cmd, restored) = apply_checkpoint_or_restore(
                        cmd,
                        is_hashcat,
                        &base,
                        &key,
                        remaining_budget,
                    );
                    cmd = new_cmd;
                    if restored {
                        let mut s = state.lock().await;
                        s.push_log(format!(
                            "[*] Restoring cascade checkpoint for '{}' (job {})",
                            attack_label, i + 1
                        ));
                    }
                    Some(base)
                } else {
                    None
                };

                let success = run_child(
                    cmd,
                    state.clone(),
                    i,
                    algo_name.clone(),
                    args.session.clone(),
                    is_hashcat,
                )
                .await;

                if let (Some(ref base), Some(exit_code)) = (&cascade_ckpt, success) {
                    let completed_cleanly = if is_hashcat {
                        exit_code == 0 || exit_code == 1
                    } else {
                        exit_code == 0
                    };
                    if completed_cleanly {
                        cleanup_checkpoint(base);
                    }
                }

                // Single lock: harvest JtR results + log + check if fully cracked or skipped
                let should_break = {
                    let mut s = state.lock().await;
                    // Harvest JtR results via --show (JtR doesn't emit hash:password in real-time)
                    if !is_hashcat {
                        let hash_file = s.jobs[i].hash_file_path.clone();
                        let jtr_fmt = s.jobs[i].jtr_format.clone();
                        harvest_jtr_results(
                            &mut s,
                            i,
                            &hash_file,
                            jtr_fmt.as_deref(),
                            &algo_name,
                        );
                    }
                    if let Some(exit_code) = success {
                        if is_hashcat {
                            match exit_code {
                                0 => {} // cracked successfully
                                1 => s.push_log(format!(
                                    "[*] Attack '{}' exhausted for job {}",
                                    attack_label, i + 1
                                )),
                                4 => s.push_log(format!(
                                    "[*] Attack '{}' reached stage timeout for job {}",
                                    attack_label, i + 1
                                )),
                                _ => s.push_log(format!(
                                    "[!] Attack '{}' failed (exit {}) for job {}",
                                    attack_label, exit_code, i + 1
                                )),
                            }
                        } else {
                            // JtR: 0=success, 1+=error
                            if exit_code != 0 {
                                s.push_log(format!(
                                    "[!] Attack '{}' failed (exit {}) for job {}",
                                    attack_label, exit_code, i + 1
                                ));
                            }
                        }
                    }
                    s.stage_attack_progress.0 += 1;
                    s.stage_attack_progress.2 = Local::now().timestamp();
                    s.jobs[i].cracked >= s.jobs[i].total_hashes || s.skip_stage_requested
                };
                if should_break {
                    if state.lock().await.skip_stage_requested {
                        stage_skipped = true;
                    }
                    break;
                }
            }
            if stage_skipped {
                break;
            }
        }

        if stage_skipped {
            let mut s = state.lock().await;
            s.push_log(format!(
                "[*] Stage {} skipped by user.",
                stage_idx + 1
            ));
            s.skip_stage_requested = false;
        }

        // --- Live Adaptive Cascade: inject targeted base-word wordlist + dynamic masks ---
        // Collect plaintexts and account tokens under lock, then release before CPU-bound analysis
        let (plaintexts, account_tokens) = {
            let s = state.lock().await;
            let pts = s.recovered.iter().map(|r| r.plaintext.clone()).collect::<Vec<_>>();
            let accts = s
                .hash_accounts
                .values()
                .flat_map(|v| v.iter().cloned())
                .collect::<Vec<_>>();
            (pts, accts)
        };

        let mut plan_updated = false;

        // 1) Targeted base-word + account-name seed wordlist with fast rules
        if !plaintexts.is_empty() || !account_tokens.is_empty() {
            let all_seeds = generate_targeted_seed_words(&plaintexts, &account_tokens);
            let new_seeds: Vec<String> = all_seeds
                .into_iter()
                .filter(|w| tried_seed_words.insert(w.clone()))
                .collect();
            if !new_seeds.is_empty() {
                if let Ok(mut tmp) = tempfile::NamedTempFile::new() {
                    use std::io::Write as _;
                    let mut ok = true;
                    for w in &new_seeds {
                        if writeln!(tmp, "{}", w).is_err() {
                            ok = false;
                            break;
                        }
                    }
                    if ok {
                        let tp = tmp.into_temp_path();
                        let path = tp.to_path_buf();
                        _adaptive_wordlists.push(tp);
                        inject_targeted_wordlist(&mut config, path, adaptive_rule.clone(), stage_idx);
                        plan_updated = true;
                        let mut s = state.lock().await;
                        s.push_log(format!(
                            "[+] Adaptive cascade: injected targeted wordlist ({} base/account seeds) + rules",
                            new_seeds.len()
                        ));
                    }
                }
            }
        }

        // 2) Dynamic character-class masks from cracked passwords
        if !plaintexts.is_empty() {
            let dynamic_masks = analyze_cracked_passwords(&plaintexts);
            if !dynamic_masks.is_empty() {
                let new_count = dynamic_masks.len();
                inject_dynamic_masks(&mut config, dynamic_masks, stage_idx);
                plan_updated = true;
                let mut s = state.lock().await;
                s.push_log(format!(
                    "[+] Adaptive cascade: injected {} dynamic mask patterns from cracked passwords",
                    new_count
                ));
            }
        }

        if plan_updated {
            let mut s = state.lock().await;
            s.cascade_plan = config
                .stages
                .iter()
                .enumerate()
                .map(|(i, stage)| format!("Stage {}: {}", i + 1, describe_stage(stage)))
                .collect();
            if let Some(ref mut cs) = s.cascade_stage {
                let current_label = describe_stage(&config.stages[stage_idx]);
                *cs = format!(
                    "Stage {}/{}: {}",
                    stage_idx + 1,
                    config.stages.len(),
                    current_label
                );
            }
        }

        // Record completed stage for session resume and stage end time
        {
            let mut s = state.lock().await;
            s.cascade_completed_idx = stage_idx + 1;
            if let Some(t) = s.stage_times.get_mut(stage_idx) {
                t.1 = Some(Local::now().timestamp());
            }
        }

        stage_idx += 1;
    }

    let mut s = state.lock().await;
    for job in &mut s.jobs {
        if job.status.starts_with("Cascade:") {
            job.status = if job.cracked >= job.total_hashes {
                "Complete".to_string()
            } else {
                "Exhausted".to_string()
            };
        }
    }
    s.overall_status = "Finished".to_string();
    s.end_time = Some(Local::now().timestamp());
    s.active_job_idx = None;
    s.cascade_stage = None;
    if let Some(sn) = &args.session {
        let _ = save_session(sn, &s);
    }
}

fn describe_stage(stage: &CascadeStage) -> String {
    match stage {
        CascadeStage::PotfileCheck => "Potfile lookup".to_string(),
        CascadeStage::WordlistAttack { wordlist, rules } => {
            let wl_name = wordlist.file_name().unwrap_or_default().to_string_lossy();
            match rules {
                Some(r) => format!(
                    "Wordlist ({}) + Rules ({})",
                    wl_name,
                    r.file_name().unwrap_or_default().to_string_lossy()
                ),
                None => format!("Wordlist ({})", wl_name),
            }
        }
        CascadeStage::MaskAttack { masks } => format!("Mask attack ({} patterns)", masks.len()),
        CascadeStage::IncrementalBrute {
            min_len,
            max_len,
            charset,
        } => {
            format!("Brute force {}-{} chars ({})", min_len, max_len, charset)
        }
    }
}

// ---------------------------------------------------------------------------
// Hash-type-aware cascade attack builder
// ---------------------------------------------------------------------------

/// Hash modes considered "slow" (< 100kH/s). Skip heavy rules, prefer targeted attacks.
const SLOW_HASH_MODES: &[&str] = &[
    "3200",  // bcrypt
    "1800",  // sha512crypt
    "7400",  // sha256crypt
    "10000", // PBKDF2-SHA256
    "500",   // md5crypt
    "400",   // phpass
    "9200",  // Cisco Type 8
    "9300",  // Cisco Type 9
    "2100",  // DCC2
    "8900",  // scrypt
    "7200",  // GRUB PBKDF2
    "13400", // KeePass
    "14600", // LUKS
    "22100", // BitLocker
    "16700", // FileVault 2
];

fn is_slow_hash(hashcat_mode: Option<&str>) -> bool {
    hashcat_mode.is_some_and(|m| SLOW_HASH_MODES.contains(&m))
}

fn build_stage_attacks(
    job: &crate::state::Job,
    stage: &CascadeStage,
    use_gpu: bool,
    hw: &HardwareProfile,
    stage_timeout: Option<u64>,
) -> Vec<(Command, bool, String)> {
    let mut attacks = Vec::new();

    let hashcat_mode = job.hashcat_mode.as_deref();
    let jtr_format = job.jtr_format.as_deref();

    // Need at least one engine mode to proceed
    if hashcat_mode.is_none() && jtr_format.is_none() {
        return attacks;
    }

    let slow = is_slow_hash(hashcat_mode);

    match stage {
        CascadeStage::PotfileCheck => {}
        CascadeStage::WordlistAttack { wordlist, rules } => {
            // For slow hashes, skip heavy rule files (keep only fast rules)
            let skip_rules = slow
                && rules.as_ref().is_some_and(|r| {
                    let name = r.file_name().unwrap_or_default().to_string_lossy();
                    // Skip dive.rule, rockyou-30000.rule, etc. for slow hashes
                    name.contains("dive") || name.contains("30000") || name.contains("d3ad0ne")
                });

            if let (true, Some(mode)) = (use_gpu, hashcat_mode) {
                let mut c = Command::new("hashcat");
                c.arg("-m").arg(mode);
                c.arg("-a").arg("0");
                c.arg(&job.hash_file_path);
                c.arg(wordlist);
                if !skip_rules {
                    if let Some(r) = rules {
                        c.arg("-r").arg(r);
                    }
                }
                c.arg("--status").arg("--status-json").arg("--status-timer=5").arg("--quiet");
                c.arg("--separator").arg(format!("{}", HASHCAT_SEPARATOR));
                if let Some(secs) = stage_timeout {
                    c.arg(format!("--runtime={}", secs.max(1)));
                }
                apply_hashcat_optimizations(&mut c, hw);
                let label = if skip_rules {
                    "Wordlist (no rules, slow hash)".to_string()
                } else {
                    "Wordlist+Rules".to_string()
                };
                attacks.push((c, true, label));
            } else if let Some(fmt) = jtr_format {
                let mut c = Command::new("john");
                c.arg(format!("--format={}", fmt));
                c.arg("--progress-every=5");
                c.arg(format!("--wordlist={}", wordlist.display()));
                // JtR --rules expects a section name (e.g. --rules=Wordlist), not a file path.
                // Hashcat .rule files are incompatible with JtR, so we use JtR's built-in rules.
                if !skip_rules && rules.is_some() {
                    c.arg("--rules=Wordlist");
                }
                if let Some(secs) = stage_timeout {
                    c.arg(format!("--max-run-time={}", secs.max(1)));
                }
                c.arg(&job.hash_file_path);
                let label = if skip_rules {
                    "Wordlist (no rules, slow hash) (JtR)".to_string()
                } else if rules.is_some() {
                    "Wordlist+Rules (JtR)".to_string()
                } else {
                    "Wordlist (JtR)".to_string()
                };
                attacks.push((c, false, label));
            }
        }
        CascadeStage::MaskAttack { masks } => {
            // For slow hashes, limit mask count to avoid days-long runs
            let effective_masks = if slow { &masks[..masks.len().min(3)] } else { masks };
            let per_mask_timeout = stage_timeout.map(|secs| (secs / effective_masks.len().max(1) as u64).max(1));
            if let (true, Some(mode)) = (use_gpu, hashcat_mode) {
                for mask in effective_masks {
                    let mut c = Command::new("hashcat");
                    c.arg("-m").arg(mode);
                    c.arg("-a").arg("3");
                    c.arg(&job.hash_file_path);
                    c.arg(mask);
                    c.arg("--status").arg("--status-json").arg("--status-timer=5").arg("--quiet");
                    c.arg("--separator").arg(format!("{}", HASHCAT_SEPARATOR));
                    if let Some(secs) = per_mask_timeout {
                        c.arg(format!("--runtime={}", secs));
                    }
                    apply_hashcat_optimizations(&mut c, hw);
                    attacks.push((c, true, format!("Mask: {}", mask)));
                }
            } else if let Some(fmt) = jtr_format {
                // JtR natively supports hashcat-style masks (?u, ?l, ?d, ?s, ?a) via --mask=
                for mask in effective_masks {
                    let mut c = Command::new("john");
                    c.arg(format!("--format={}", fmt));
                    c.arg("--progress-every=5");
                    c.arg(format!("--mask={}", mask));
                    if let Some(secs) = per_mask_timeout {
                        c.arg(format!("--max-run-time={}", secs));
                    }
                    c.arg(&job.hash_file_path);
                    attacks.push((c, false, format!("Mask: {} (JtR)", mask)));
                }
            }
        }
        CascadeStage::IncrementalBrute {
            min_len,
            max_len,
            charset,
        } => {
            // For slow hashes, cap brute force at 6 characters
            let effective_max = if slow { (*max_len).min(6) } else { *max_len };

            if let (true, Some(mode)) = (use_gpu, hashcat_mode) {
                let mask: String = charset.as_str().repeat(effective_max as usize);
                let mut c = Command::new("hashcat");
                c.arg("-m").arg(mode);
                c.arg("-a").arg("3");
                c.arg(&job.hash_file_path);
                c.arg(&mask);
                c.arg("--increment");
                c.arg(format!("--increment-min={}", min_len));
                c.arg(format!("--increment-max={}", effective_max));
                c.arg("--status").arg("--status-json").arg("--status-timer=5").arg("--quiet");
                c.arg("--separator").arg(format!("{}", HASHCAT_SEPARATOR));
                if let Some(secs) = stage_timeout {
                    c.arg(format!("--runtime={}", secs.max(1)));
                }
                apply_hashcat_optimizations(&mut c, hw);
                attacks.push((c, true, format!("Brute {}-{}", min_len, effective_max)));
            } else if let Some(fmt) = jtr_format {
                let mut c = Command::new("john");
                c.arg(format!("--format={}", fmt));
                c.arg("--progress-every=5");
                c.arg("--incremental");
                c.arg(format!("--min-length={}", min_len));
                c.arg(format!("--max-length={}", effective_max));
                if let Some(secs) = stage_timeout {
                    c.arg(format!("--max-run-time={}", secs.max(1)));
                }
                c.arg(&job.hash_file_path);
                attacks.push((c, false, "Incremental (JtR)".to_string()));
            }
        }
    }

    attacks
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::Job;
    use clap::Parser;

    fn sample_job() -> Job {
        Job {
            id: 0,
            algo_name: "MD5".into(),
            hashcat_mode: Some("0".into()),
            jtr_format: Some("raw-md5".into()),
            hash_file_path: "/tmp/test.hashes".into(),
            total_hashes: 1,
            status: "Pending".into(),
            speed: "-".into(),
            eta: "-".into(),
            eta_seconds: 0,
            cracked: 0,
            engine_used: "Pending".into(),
        }
    }

    #[test]
    fn test_hashcat_brute_force_arg_order() {
        let args = Args::parse_from(["crack-ng", "/tmp/test.hashes"]);
        let job = sample_job();
        let hw = HardwareProfile {
            has_gpu: true,
            gpu_name: "Test GPU".into(),
            gpu_memory_mb: 12000,
            workload_profile: 4,
            use_optimized_kernels: true,
        };
        let (cmd, is_hc) = build_standard_command(&args, &job, None, true, &hw);
        assert!(is_hc);
        let argv: Vec<String> = cmd
            .as_std()
            .get_args()
            .map(|a| a.to_string_lossy().to_string())
            .collect();
        let hash_pos = argv.iter().position(|a| a == "/tmp/test.hashes").unwrap();
        let mask_pos = argv.iter().position(|a| a == "?a?a?a?a?a?a").unwrap();
        assert!(
            hash_pos < mask_pos,
            "Hashcat requires hashfile before mask; got {:?}",
            argv
        );
    }

    #[test]
    fn test_cascade_mask_attack_supports_cpu_jtr() {
        let job = sample_job();
        let hw = HardwareProfile {
            has_gpu: false,
            gpu_name: String::new(),
            gpu_memory_mb: 0,
            workload_profile: 2,
            use_optimized_kernels: false,
        };
        let stage = CascadeStage::MaskAttack {
            masks: vec!["?d?d?d?d".into(), "?l?l?l?l".into()],
        };
        let attacks = build_stage_attacks(&job, &stage, false, &hw, Some(10));
        assert_eq!(attacks.len(), 2);
        assert!(!attacks[0].1); // is_hashcat == false (JtR)
        let argv: Vec<String> = attacks[0]
            .0
            .as_std()
            .get_args()
            .map(|a| a.to_string_lossy().to_string())
            .collect();
        assert!(argv.contains(&"--format=raw-md5".to_string()));
        assert!(argv.contains(&"--mask=?d?d?d?d".to_string()));
        assert!(argv.contains(&"--max-run-time=5".to_string()));
    }

    #[test]
    fn test_parse_hashcat_status_json_no_temp_accumulation() {
        let mut st = CrackState::default();
        st.jobs.push(sample_job());

        let tick1 = r#"{"status":3,"progress":[500,1000],"devices":[{"speed":0,"temp":65}]}"#;
        parse_hashcat_status_json(&mut st, tick1, 0);
        parse_hashcat_status_json(&mut st, tick1, 0);
        assert_eq!(st.jobs[0].speed, "- [65C]");

        let tick2 = r#"{"status":3,"progress":[500,1000],"devices":[{"speed":1000000,"temp":70},{"speed":500000,"temp":68}]}"#;
        parse_hashcat_status_json(&mut st, tick2, 0);
        assert_eq!(st.jobs[0].speed, "1.5 MH/s [70C]");
        assert_eq!(st.jobs[0].eta, "<1s");
    }

    #[test]
    fn test_parse_hashcat_devices_multi_vendor() {
        let amd_opencl = "\
OpenCL Info:
============
Platform ID #1
  Backend Device ID #1
    Type...........: CPU
    Name...........: AMD Ryzen 9 7950X
    Memory.Total...: 65536 MB
  Backend Device ID #2
    Type...........: GPU
    Name...........: AMD Radeon RX 7900 XTX
    Memory.Total...: 24576 MB (limited to 8192 MB)
";
        assert_eq!(
            parse_hashcat_devices(amd_opencl),
            Some(("AMD Radeon RX 7900 XTX".to_string(), 24576))
        );

        let apple_metal = "\
Metal Info:
===========
Backend Device ID #1
  Type...........: GPU
  Name...........: Apple M3 Max
  Memory.Total...: 36864 MB
";
        assert_eq!(
            parse_hashcat_devices(apple_metal),
            Some(("Apple M3 Max".to_string(), 36864))
        );

        let cpu_only = "\
OpenCL Info:
============
Backend Device ID #1
  Type...........: CPU
  Name...........: Intel Core i9
  Memory.Total...: 32768 MB
";
        assert_eq!(parse_hashcat_devices(cpu_only), None);
        assert_eq!(parse_hashcat_devices("CL_PLATFORM_NOT_FOUND_KHR"), None);
    }

    #[test]
    fn test_parse_jtr_status_line_updates_speed_and_eta() {
        let mut st = CrackState::default();
        st.jobs.push(sample_job());

        let line1 = "0g 0:00:00:05 12.34% (ETA: 00:00:35) 0g/s 1234Kp/s 1234Kc/s 1234KC/s pass1..pass2";
        assert!(parse_jtr_status_line(&mut st, line1, 0));
        assert_eq!(st.jobs[0].speed, "1234Kp/s (12.34%)");
        assert_eq!(st.jobs[0].eta, "00:00:35");
        assert_eq!(st.jobs[0].eta_seconds, 35);
        assert_eq!(parse_eta_to_seconds("1:02:03:04"), Some(86400 + 7200 + 180 + 4));

        let line2 = "1g 0:00:00:10 0.1000g/s 4560p/s 4560c/s 4560C/s foo..bar";
        assert!(parse_jtr_status_line(&mut st, line2, 0));
        assert_eq!(st.jobs[0].speed, "4560p/s");

        assert!(!parse_jtr_status_line(&mut st, "Loaded 1 password hash (Raw-MD5)", 0));
    }

    #[test]
    fn test_checkpoint_session_vs_restore_for_jtr() {
        let dir = tempfile::TempDir::new().unwrap();
        let ckpt = dir.path().join("job_0");

        // Before .rec exists -> attaches --session=<ckpt>
        let cmd1 = Command::new("john");
        let (c1, restored1) = apply_checkpoint_or_restore(cmd1, false, &ckpt, "k", Some(30));
        assert!(!restored1);
        let args1: Vec<String> = c1
            .as_std()
            .get_args()
            .map(|a| a.to_string_lossy().to_string())
            .collect();
        assert!(args1.iter().any(|a| a.starts_with("--session=")));

        // Once .rec exists -> switches to --restore=<ckpt> + --progress-every=5 + --max-run-time=30
        std::fs::write(ckpt.with_extension("rec"), "dummy").unwrap();
        let cmd2 = Command::new("john");
        let (c2, restored2) = apply_checkpoint_or_restore(cmd2, false, &ckpt, "k", Some(30));
        assert!(restored2);
        let args2: Vec<String> = c2
            .as_std()
            .get_args()
            .map(|a| a.to_string_lossy().to_string())
            .collect();
        assert!(args2.iter().any(|a| a.starts_with("--restore=")));
        assert!(args2.contains(&"--progress-every=5".to_string()));
        assert!(args2.contains(&"--max-run-time=30".to_string()));
    }
}
