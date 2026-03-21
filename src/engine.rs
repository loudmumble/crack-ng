use crate::state::{Args, CrackState, ExportRecord};
use crate::session::save_session;
use crate::cascade::{CascadeConfig, CascadeStage};
use std::process::Stdio;
use std::sync::Arc;
use tokio::sync::Mutex;
use tokio::process::Command;
use tokio::io::{AsyncBufReadExt, BufReader};
use chrono::Local;

pub fn has_gpu() -> bool {
    std::process::Command::new("nvidia-smi").output().map(|out| out.status.success()).unwrap_or(false)
}

pub async fn run_orchestrator(args: &Args, state: Arc<Mutex<CrackState>>) {
    let num_jobs = state.lock().await.jobs.len();
    let use_gpu = if args.force_gpu { true } else if args.force_cpu { false } else { has_gpu() };

    for i in 0..num_jobs {
        {
            let mut s = state.lock().await;
            if s.jobs[i].status == "Complete" || s.jobs[i].status == "Exhausted" || s.jobs[i].status.contains("Skipped") { continue; }
            s.active_job_idx = Some(i);
            s.jobs[i].status = "Cracking".to_string();
            let msg = format!("[*] Starting batch job {}/{} ({})", i+1, num_jobs, s.jobs[i].algo_name);
            s.log.push(msg);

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

        let (mut cmd, is_hashcat) = if use_gpu && job.hashcat_mode.is_some() {
            let mut c = Command::new("hashcat");
            c.arg("-m").arg(job.hashcat_mode.as_ref().unwrap());
            if let Some(a) = &args.attack_mode {
                c.arg("-a").arg(a);
            } else if args.wordlist.is_some() {
                c.arg("-a").arg("0");
            } else {
                c.arg("-a").arg("3");
                c.arg("?a?a?a?a?a?a");
            }
            c.arg(&job.hash_file_path);
            if let Some(w) = &args.wordlist { c.arg(w); }
            c.arg("--machine-readable").arg("--quiet");
            for a in &args.passthrough { c.arg(a); }
            (c, true)
        } else {
            let mut c = Command::new("john");
            if let Some(fmt) = &job.jtr_format { c.arg(format!("--format={}", fmt)); }
            if let Some(w) = &args.wordlist { c.arg(format!("--wordlist={}", w.display())); }
            for a in &args.passthrough { c.arg(a); }
            c.arg(&job.hash_file_path);
            (c, false)
        };

        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                let mut s = state.lock().await;
                s.jobs[i].status = "Failed".to_string();
                s.log.push(format!("[!] Engine spawn failed: {}", e));
                continue;
            }
        };

        let stdout = child.stdout.take().unwrap();
        let stderr = child.stderr.take().unwrap();

        let st_out = state.clone();
        let algo_name_out = job.algo_name.clone();
        let session_name_out = args.session.clone();

        tokio::spawn(async move {
            let mut reader = BufReader::new(stdout).lines();
            while let Ok(Some(line)) = reader.next_line().await {
                let mut s = st_out.lock().await;
                if is_hashcat {
                    if line.starts_with("STATUS") || line.split('\t').count() > 3 {
                        let parts: Vec<&str> = line.split('\t').collect();
                        if parts.len() > 5 { s.jobs[i].speed = format!("{} H/s", parts[4]); }
                    } else if line.contains(':') {
                        let parts: Vec<&str> = line.splitn(2, ':').collect();
                        let pt = parts[1].to_string();
                        if !s.recovered.iter().any(|r| r.plaintext == pt && r.hash == parts[0]) {
                            s.recovered.push(ExportRecord { hash: parts[0].to_string(), plaintext: pt, algo: algo_name_out.clone(), timestamp: Local::now().format("%Y-%m-%d %H:%M:%S").to_string() });
                            s.jobs[i].cracked += 1;

                            if let Some(sn) = &session_name_out {
                                let _ = save_session(sn, &s);
                            }
                        }
                    } else {
                        s.log.push(line.clone());
                    }
                } else if line.contains("Loaded") || line.contains("remaining") {
                    // JtR running
                } else if line.contains(':') && !line.contains("No password hashes") && !line.contains("Warning") {
                    let parts: Vec<&str> = line.splitn(2, ':').collect();
                    let pt = parts[1].to_string();
                    if !s.recovered.iter().any(|r| r.plaintext == pt && r.hash == parts[0]) {
                        s.recovered.push(ExportRecord { hash: parts[0].to_string(), plaintext: pt, algo: algo_name_out.clone(), timestamp: Local::now().format("%Y-%m-%d %H:%M:%S").to_string() });
                        s.jobs[i].cracked += 1;
                        if let Some(sn) = &session_name_out {
                            let _ = save_session(sn, &s);
                        }
                    }
                } else {
                    s.log.push(line.clone());
                }
                if s.log.len() > 100 { s.log.remove(0); }
            }
        });

        let st_err = state.clone();
        tokio::spawn(async move {
            let mut reader = BufReader::new(stderr).lines();
            while let Ok(Some(line)) = reader.next_line().await {
                let mut s = st_err.lock().await;
                s.log.push(format!("[!] {}", line));
                if s.log.len() > 100 { s.log.remove(0); }
            }
        });

        let status = child.wait().await.unwrap_or_default();
        let mut s = state.lock().await;
        s.jobs[i].status = if status.success() { "Complete".to_string() } else { "Exhausted".to_string() };
        s.log.push(format!("[*] Batch job {} finished.", i+1));

        if let Some(sn) = &args.session { let _ = save_session(sn, &s); }
    }

    let mut s = state.lock().await;
    s.overall_status = "Finished".to_string();
    s.active_job_idx = None;
    if let Some(sn) = &args.session { let _ = save_session(sn, &s); }
}

pub async fn run_cascade_orchestrator(
    args: &Args,
    state: Arc<Mutex<CrackState>>,
    config: CascadeConfig,
) {
    let num_jobs = state.lock().await.jobs.len();
    let use_gpu = if args.force_gpu { true } else if args.force_cpu { false } else { has_gpu() };

    for (stage_idx, stage) in config.stages.iter().enumerate() {
        {
            let mut s = state.lock().await;
            let label = describe_stage(stage);
            s.cascade_stage = Some(format!("Stage {}/{}: {}", stage_idx + 1, config.stages.len(), label));
            s.log.push(format!("[*] Cascade stage {}/{}: {}", stage_idx + 1, config.stages.len(), label));
        }

        if matches!(stage, CascadeStage::PotfileCheck) { continue; }

        for i in 0..num_jobs {
            {
                let s = state.lock().await;
                if s.jobs[i].cracked >= s.jobs[i].total_hashes { continue; }
                if s.jobs[i].status.contains("Skipped") { continue; }
            }

            let attacks = {
                let s = state.lock().await;
                let job = &s.jobs[i];
                build_stage_attacks(job, stage, use_gpu)
            };

            for (mut cmd, is_hashcat, attack_label) in attacks {
                {
                    let mut s = state.lock().await;
                    s.active_job_idx = Some(i);
                    s.jobs[i].status = format!("Cascade: {}", attack_label);
                    if is_hashcat {
                        s.jobs[i].engine_used = "Hashcat GPU".to_string();
                    } else {
                        s.jobs[i].engine_used = "Jumbo John".to_string();
                    }
                }

                {
                    let s = state.lock().await;
                    let passthrough_args: Vec<String> = args.passthrough.clone();
                    for a in &passthrough_args { cmd.arg(a); }
                    let _ = &s;
                }

                cmd.stdout(Stdio::piped()).stderr(Stdio::piped());

                let mut child = match cmd.spawn() {
                    Ok(c) => c,
                    Err(e) => {
                        let mut s = state.lock().await;
                        s.log.push(format!("[!] Cascade engine spawn failed: {}", e));
                        continue;
                    }
                };

                let stdout = child.stdout.take().unwrap();
                let stderr = child.stderr.take().unwrap();

                let st_out = state.clone();
                let algo_name_out = state.lock().await.jobs[i].algo_name.clone();
                let session_name_out = args.session.clone();

                tokio::spawn(async move {
                    let mut reader = BufReader::new(stdout).lines();
                    while let Ok(Some(line)) = reader.next_line().await {
                        let mut s = st_out.lock().await;
                        if is_hashcat {
                            if line.starts_with("STATUS") || line.split('\t').count() > 3 {
                                let parts: Vec<&str> = line.split('\t').collect();
                                if parts.len() > 5 { s.jobs[i].speed = format!("{} H/s", parts[4]); }
                            } else if line.contains(':') {
                                let parts: Vec<&str> = line.splitn(2, ':').collect();
                                let pt = parts[1].to_string();
                                if !s.recovered.iter().any(|r| r.plaintext == pt && r.hash == parts[0]) {
                                    s.recovered.push(ExportRecord { hash: parts[0].to_string(), plaintext: pt, algo: algo_name_out.clone(), timestamp: Local::now().format("%Y-%m-%d %H:%M:%S").to_string() });
                                    s.jobs[i].cracked += 1;
                                    if let Some(sn) = &session_name_out {
                                        let _ = save_session(sn, &s);
                                    }
                                }
                            } else {
                                s.log.push(line.clone());
                            }
                        } else if line.contains("Loaded") || line.contains("remaining") {
                            // JtR status
                        } else if line.contains(':') && !line.contains("No password hashes") && !line.contains("Warning") {
                            let parts: Vec<&str> = line.splitn(2, ':').collect();
                            let pt = parts[1].to_string();
                            if !s.recovered.iter().any(|r| r.plaintext == pt && r.hash == parts[0]) {
                                s.recovered.push(ExportRecord { hash: parts[0].to_string(), plaintext: pt, algo: algo_name_out.clone(), timestamp: Local::now().format("%Y-%m-%d %H:%M:%S").to_string() });
                                s.jobs[i].cracked += 1;
                                if let Some(sn) = &session_name_out {
                                    let _ = save_session(sn, &s);
                                }
                            }
                        } else {
                            s.log.push(line.clone());
                        }
                        if s.log.len() > 100 { s.log.remove(0); }
                    }
                });

                let st_err = state.clone();
                tokio::spawn(async move {
                    let mut reader = BufReader::new(stderr).lines();
                    while let Ok(Some(line)) = reader.next_line().await {
                        let mut s = st_err.lock().await;
                        s.log.push(format!("[!] {}", line));
                        if s.log.len() > 100 { s.log.remove(0); }
                    }
                });

                let status = child.wait().await.unwrap_or_default();
                let mut s = state.lock().await;
                if !status.success() {
                    s.log.push(format!("[*] Attack '{}' exhausted for job {}", attack_label, i + 1));
                }
                if let Some(sn) = &args.session { let _ = save_session(sn, &s); }

                // If all hashes in this job are cracked, skip remaining attacks
                if s.jobs[i].cracked >= s.jobs[i].total_hashes { break; }
            }
        }

        // Check if all jobs fully cracked
        let all_done = {
            let s = state.lock().await;
            s.jobs.iter().all(|j| j.cracked >= j.total_hashes || j.status.contains("Skipped"))
        };
        if all_done {
            let mut s = state.lock().await;
            s.log.push("[+] All hashes cracked! Skipping remaining cascade stages.".to_string());
            break;
        }
    }

    let mut s = state.lock().await;
    // Mark remaining incomplete jobs
    for job in &mut s.jobs {
        if job.status.starts_with("Cascade:") {
            job.status = if job.cracked >= job.total_hashes { "Complete".to_string() } else { "Exhausted".to_string() };
        }
    }
    s.overall_status = "Finished".to_string();
    s.active_job_idx = None;
    s.cascade_stage = None;
    if let Some(sn) = &args.session { let _ = save_session(sn, &s); }
}

fn describe_stage(stage: &CascadeStage) -> String {
    match stage {
        CascadeStage::PotfileCheck => "Potfile lookup".to_string(),
        CascadeStage::WordlistAttack { wordlist, rules } => {
            let wl_name = wordlist.file_name().unwrap_or_default().to_string_lossy();
            match rules {
                Some(r) => format!("Wordlist ({}) + Rules ({})", wl_name, r.file_name().unwrap_or_default().to_string_lossy()),
                None => format!("Wordlist ({})", wl_name),
            }
        }
        CascadeStage::MaskAttack { masks } => format!("Mask attack ({} patterns)", masks.len()),
        CascadeStage::IncrementalBrute { min_len, max_len, charset } => {
            format!("Brute force {}-{} chars ({})", min_len, max_len, charset)
        }
    }
}

fn build_stage_attacks(
    job: &crate::state::Job,
    stage: &CascadeStage,
    use_gpu: bool,
) -> Vec<(Command, bool, String)> {
    let mut attacks = Vec::new();

    let hashcat_mode = match &job.hashcat_mode {
        Some(m) => m.clone(),
        None => return attacks,
    };

    match stage {
        CascadeStage::PotfileCheck => {}
        CascadeStage::WordlistAttack { wordlist, rules } => {
            if use_gpu {
                let mut c = Command::new("hashcat");
                c.arg("-m").arg(&hashcat_mode);
                c.arg("-a").arg("0");
                c.arg(&job.hash_file_path);
                c.arg(wordlist);
                if let Some(r) = rules { c.arg("-r").arg(r); }
                c.arg("--machine-readable").arg("--quiet");
                let label = format!("Wordlist+Rules");
                attacks.push((c, true, label));
            } else if let Some(fmt) = &job.jtr_format {
                let mut c = Command::new("john");
                c.arg(format!("--format={}", fmt));
                c.arg(format!("--wordlist={}", wordlist.display()));
                if let Some(r) = rules {
                    c.arg(format!("--rules={}", r.display()));
                }
                c.arg(&job.hash_file_path);
                attacks.push((c, false, "Wordlist+Rules (JtR)".to_string()));
            }
        }
        CascadeStage::MaskAttack { masks } => {
            if use_gpu {
                for mask in masks {
                    let mut c = Command::new("hashcat");
                    c.arg("-m").arg(&hashcat_mode);
                    c.arg("-a").arg("3");
                    c.arg(&job.hash_file_path);
                    c.arg(mask);
                    c.arg("--machine-readable").arg("--quiet");
                    attacks.push((c, true, format!("Mask: {}", mask)));
                }
            }
        }
        CascadeStage::IncrementalBrute { min_len, max_len, charset } => {
            if use_gpu {
                let mask: String = std::iter::repeat(charset.as_str()).take(*max_len as usize).collect();
                let mut c = Command::new("hashcat");
                c.arg("-m").arg(&hashcat_mode);
                c.arg("-a").arg("3");
                c.arg(&job.hash_file_path);
                c.arg(&mask);
                c.arg("--increment");
                c.arg(format!("--increment-min={}", min_len));
                c.arg(format!("--increment-max={}", max_len));
                c.arg("--machine-readable").arg("--quiet");
                attacks.push((c, true, format!("Brute {}-{}", min_len, max_len)));
            } else if let Some(fmt) = &job.jtr_format {
                let mut c = Command::new("john");
                c.arg(format!("--format={}", fmt));
                c.arg("--incremental");
                c.arg(format!("--min-length={}", min_len));
                c.arg(format!("--max-length={}", max_len));
                c.arg(&job.hash_file_path);
                attacks.push((c, false, "Incremental (JtR)".to_string()));
            }
        }
    }

    attacks
}
