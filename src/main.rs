use anyhow::{Context, Result};
use clap::Parser;
use regex::Regex;
use std::process::Stdio;
use std::{fs, path::PathBuf};
use lazy_static::lazy_static;
use tokio::process::Command;
use tokio::io::{AsyncBufReadExt, BufReader};
use std::sync::Arc;
use tokio::sync::Mutex;
use std::collections::HashMap;
use ratatui::{
    backend::CrosstermBackend,
    widgets::{Block, Borders, Paragraph, List, ListItem, Clear, BorderType, Table, Row},
    layout::{Layout, Constraint, Direction, Rect, Alignment},
    Terminal, style::{Style, Color, Modifier},
    text::{Span, Line},
};
use crossterm::{
    event::{self, Event, KeyCode, KeyModifiers},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use serde::{Serialize, Deserialize};
use std::io::Write;
use tempfile::NamedTempFile;
use chrono::Local;

#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
struct Args {
    #[arg(short = 'H', long)]
    hashes: Option<PathBuf>,

    #[arg(short = 'w', long)]
    wordlist: Option<PathBuf>,

    #[arg(long)]
    force_cpu: bool,

    #[arg(long)]
    force_gpu: bool,

    #[arg(short = 'a', long)]
    attack_mode: Option<String>,

    /// Universal Fallback Mode. E.g., "-m 1000" for NTLM. Applied to any "Unknown" hashes.
    #[arg(short = 'm', long)]
    mode: Option<String>,

    #[arg(long)]
    no_tui: bool,

    #[arg(long)]
    export: Option<PathBuf>,

    /// Save the current session so it can be resumed later
    #[arg(long)]
    session: Option<String>,

    /// Resume a previously saved session
    #[arg(long)]
    resume: Option<String>,

    #[arg(last = true)]
    passthrough: Vec<String>,
}

#[derive(Debug, Clone)]
struct HashSignature {
    name: &'static str,
    regex: Regex,
    hashcat_mode: Option<&'static str>,
    jtr_format: Option<&'static str>,
}

lazy_static! {
    static ref SIGNATURES: Vec<HashSignature> = vec![
        HashSignature { name: "MD5", regex: Regex::new(r"^[a-fA-F0-9]{32}$").unwrap(), hashcat_mode: Some("0"), jtr_format: Some("raw-md5") },
        HashSignature { name: "SHA1", regex: Regex::new(r"^[a-fA-F0-9]{40}$").unwrap(), hashcat_mode: Some("100"), jtr_format: Some("raw-sha1") },
        HashSignature { name: "SHA256", regex: Regex::new(r"^[a-fA-F0-9]{64}$").unwrap(), hashcat_mode: Some("1400"), jtr_format: Some("raw-sha256") },
        HashSignature { name: "SHA512", regex: Regex::new(r"^[a-fA-F0-9]{128}$").unwrap(), hashcat_mode: Some("1700"), jtr_format: Some("raw-sha512") },
        HashSignature { name: "Bcrypt ($2*)", regex: Regex::new(r"^\$2[abyx]\$\d{2}\$[./A-Za-z0-9]{53}$").unwrap(), hashcat_mode: Some("3200"), jtr_format: Some("bcrypt") },
        HashSignature { name: "NTLM", regex: Regex::new(r"^[a-fA-F0-9]{32}$").unwrap(), hashcat_mode: Some("1000"), jtr_format: Some("nt") },
        HashSignature { name: "WPA/WPA2 (EAPOL)", regex: Regex::new(r"^[a-fA-F0-9]{32}:[a-fA-F0-9]{12}:[a-fA-F0-9]{12}:[a-fA-F0-9]+$").unwrap(), hashcat_mode: Some("22000"), jtr_format: Some("wpapsk") },
        HashSignature { name: "Kerberos 5 TGS-REP", regex: Regex::new(r"^\$krb5tgs\$\d+\$[a-zA-Z0-9.]+@[a-zA-Z0-9.]+:.*$").unwrap(), hashcat_mode: Some("13100"), jtr_format: Some("krb5tgs") },
        HashSignature { name: "Kerberos 5 AS-REP", regex: Regex::new(r"^\$krb5asrep\$\d+\$[a-zA-Z0-9.]+@[a-zA-Z0-9.]+:.*$").unwrap(), hashcat_mode: Some("19600"), jtr_format: Some("krb5asrep") },
    ];
}

#[derive(Clone, Serialize, Deserialize)]
struct Job {
    id: usize,
    algo_name: String,
    hashcat_mode: Option<String>,
    jtr_format: Option<String>,
    hash_file_path: String, // String for serialization
    total_hashes: usize,
    status: String,
    speed: String,
    eta: String,
    cracked: usize,
    engine_used: String,
}

#[derive(Clone, Default, Serialize, Deserialize)]
struct CrackState {
    jobs: Vec<Job>,
    active_job_idx: Option<usize>,
    log: Vec<String>,
    recovered: Vec<ExportRecord>,
    is_paused: bool,
    show_help: bool,
    active_tab: usize, 
    overall_status: String,
    start_time: Option<i64>,
}

#[derive(Serialize, Deserialize, Clone)]
struct ExportRecord {
    hash: String,
    plaintext: String,
    algo: String,
    timestamp: String,
}

fn centered_rect(percent_x: u16, percent_y: u16, r: Rect) -> Rect {
    let popup_layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage((100 - percent_y) / 2), Constraint::Percentage(percent_y), Constraint::Percentage((100 - percent_y) / 2)].as_ref())
        .split(r);
    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage((100 - percent_x) / 2), Constraint::Percentage(percent_x), Constraint::Percentage((100 - percent_x) / 2)].as_ref())
        .split(popup_layout[1])[1]
}

fn has_gpu() -> bool {
    std::process::Command::new("nvidia-smi").output().map(|out| out.status.success()).unwrap_or(false)
}

fn get_session_dir() -> PathBuf {
    let mut path = home::home_dir().unwrap_or_else(|| PathBuf::from("."));
    path.push(".crack-ng");
    path.push("sessions");
    fs::create_dir_all(&path).unwrap_or_default();
    path
}

fn save_session(session_name: &str, state: &CrackState) -> Result<()> {
    let mut path = get_session_dir();
    path.push(format!("{}.json", session_name));
    let json = serde_json::to_string_pretty(state)?;
    fs::write(path, json)?;
    Ok(())
}

fn load_session(session_name: &str) -> Result<CrackState> {
    let mut path = get_session_dir();
    path.push(format!("{}.json", session_name));
    let json = fs::read_to_string(&path).context(format!("Could not find session file at {:?}", path))?;
    let state: CrackState = serde_json::from_str(&json)?;
    Ok(state)
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    
    let mut initial_state = CrackState {
        overall_status: "Initializing".to_string(),
        start_time: Some(Local::now().timestamp()),
        log: vec!["[*] crack-ng v2.0 Started".to_string()],
        ..Default::default()
    };

    // If resuming, override initial state
    if let Some(session_name) = &args.resume {
        println!("[*] Resuming session: {}", session_name);
        initial_state = load_session(session_name)?;
        initial_state.log.push(format!("[*] Successfully restored session '{}'", session_name));
        initial_state.overall_status = "Resumed Orchestrator".to_string();
    } else {
        // New Job Parse Logic
        
    if args.hashes.is_none() {
        println!("[*] crack-ng - Starting in Database Viewer Mode...");
        run_db_viewer(args.no_tui, &args.export).await?;
        return Ok(());
    }
    
    let hash_file_path = args.hashes.as_ref().unwrap();
    let content = fs::read_to_string(hash_file_path).context("Failed to read hash file")?;

        let mut categorized_hashes: HashMap<String, Vec<String>> = HashMap::new();
        let mut unknown_hashes: Vec<String> = Vec::new();

        for line in content.lines() {
            let h = line.trim();
            if h.is_empty() { continue; }
            if let Some(sig) = SIGNATURES.iter().find(|s| s.regex.is_match(h)) {
                categorized_hashes.entry(sig.name.to_string()).or_default().push(h.to_string());
            } else {
                unknown_hashes.push(h.to_string());
            }
        }

        let mut job_counter = 0;
        let mut temp_paths = Vec::new(); // Keep alive for lifetime of app

        for (algo, hashes) in categorized_hashes {
            let sig = SIGNATURES.iter().find(|s| s.name == algo).unwrap();
            let mut tmp = NamedTempFile::new()?;
            for h in &hashes { writeln!(tmp, "{}", h)?; }
            let path = tmp.into_temp_path().keep()?; 

            initial_state.jobs.push(Job {
                id: job_counter,
                algo_name: algo.clone(),
                hashcat_mode: sig.hashcat_mode.map(|s| s.to_string()),
                jtr_format: sig.jtr_format.map(|s| s.to_string()),
                hash_file_path: path.to_string_lossy().to_string(),
                total_hashes: hashes.len(),
                status: "Pending".to_string(),
                speed: "-".to_string(),
                eta: "-".to_string(),
                cracked: 0,
                engine_used: "Pending".to_string(),
            });
            temp_paths.push(path);
            job_counter += 1;
        }

        if !unknown_hashes.is_empty() {
            let mut tmp = NamedTempFile::new()?;
            for h in &unknown_hashes { writeln!(tmp, "{}", h)?; }
            let path = tmp.into_temp_path().keep()?;

            let mut hc_mode = None;
            let mut jt_fmt = None;

            if let Some(m) = &args.mode {
                hc_mode = Some(m.clone());
                jt_fmt = Some(m.clone());
            }

            initial_state.jobs.push(Job {
                id: job_counter,
                algo_name: if args.mode.is_some() { format!("Fallback Mode: {}", args.mode.as_ref().unwrap()) } else { "Unknown (Skipped)".to_string() },
                hashcat_mode: hc_mode,
                jtr_format: jt_fmt,
                hash_file_path: path.to_string_lossy().to_string(),
                total_hashes: unknown_hashes.len(),
                status: if args.mode.is_some() { "Pending".to_string() } else { "Skipped".to_string() },
                speed: "-".to_string(),
                eta: "-".to_string(),
                cracked: 0,
                engine_used: "None".to_string(),
            });
        }
        
        initial_state.log.push(format!("[*] Loaded {} jobs across algorithms", initial_state.jobs.len()));
    }

    let state = Arc::new(Mutex::new(initial_state));

    if args.no_tui {
        println!("[*] crack-ng - Running in standard CLI batch mode...");
        run_orchestrator(&args, state.clone()).await;
        let s = state.lock().await;
        println!("\n[*] Recovered {} hashes", s.recovered.len());
        for r in &s.recovered { println!("{}: {}", r.hash, r.plaintext); }
        if let Some(export_path) = &args.export { export_results(export_path, &s.recovered)?; }
        return Ok(());
    }

    // 3. Ultra-Polished TUI Setup
    enable_raw_mode()?;
    let mut stdout = std::io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let state_bg = state.clone();
    let args_clone = Args {
        hashes: args.hashes.clone(),
        wordlist: args.wordlist.clone(),
        force_cpu: args.force_cpu,
        force_gpu: args.force_gpu,
        attack_mode: args.attack_mode.clone(),
        mode: args.mode.clone(),
        no_tui: args.no_tui,
        export: args.export.clone(),
        session: args.session.clone(),
        resume: args.resume.clone(),
        passthrough: args.passthrough.clone(),
    };

    tokio::spawn(async move {
        run_orchestrator(&args_clone, state_bg).await;
    });

    loop {
        let s = state.lock().await.clone();
        terminal.draw(|f| {
            let size = f.size();
            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints([Constraint::Length(3), Constraint::Min(10), Constraint::Length(1)].as_ref())
                .split(size);

            let session_txt = if let Some(sn) = &args.session { format!(" [Session: {}] ", sn) } else { " [Ephemeral Session] ".to_string() };
            let titles = vec![" [1] Live Dashboard ", " [2] Job Queue ", " [3] Recovered Plaintexts "];
            let tabs = ratatui::widgets::Tabs::new(titles.iter().cloned().map(Line::from).collect::<Vec<_>>())
                .select(s.active_tab)
                .block(Block::default().borders(Borders::ALL).border_type(BorderType::Rounded).title(format!(" crack-ng v2.0 - Ultimate Orchestrator{} ", session_txt)).title_alignment(Alignment::Center))
                .highlight_style(Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD))
                .divider(Span::raw("|"));
            f.render_widget(tabs, chunks[0]);

            match s.active_tab {
                0 => { // Live Dashboard
                    let dash_chunks = Layout::default().direction(Direction::Horizontal).constraints([Constraint::Percentage(70), Constraint::Percentage(30)].as_ref()).split(chunks[1]);
                    
                    let log_lines: Vec<ListItem> = s.log.iter().map(|l| {
                        if l.contains("Error") || l.contains("Warning") || l.contains("[!]") { ListItem::new(l.clone()).style(Style::default().fg(Color::Red)) }
                        else if l.starts_with("[+]") { ListItem::new(l.clone()).style(Style::default().fg(Color::Green)) }
                        else { ListItem::new(l.clone()).style(Style::default().fg(Color::DarkGray)) }
                    }).collect();
                    let log_list = List::new(log_lines).block(Block::default().title(" Event Stream ").borders(Borders::ALL).border_type(BorderType::Rounded));
                    f.render_widget(log_list, dash_chunks[0]);

                    let mut active_job_txt = vec![Line::from(vec![Span::styled("Overall Status: ", Style::default().fg(Color::DarkGray)), Span::styled(&s.overall_status, Style::default().fg(if s.overall_status == "Finished" {Color::Green} else {Color::Cyan}))])];
                    
                    let uptime = if let Some(start) = s.start_time {
                        let diff = Local::now().timestamp() - start;
                        format!("{:02}:{:02}:{:02}", diff / 3600, (diff % 3600) / 60, diff % 60)
                    } else { "00:00:00".to_string() };
                    active_job_txt.push(Line::from(vec![Span::styled("Uptime:         ", Style::default().fg(Color::DarkGray)), Span::raw(uptime)]));
                    active_job_txt.push(Line::from(""));

                    if let Some(idx) = s.active_job_idx {
                        let j = &s.jobs[idx];
                        active_job_txt.push(Line::from(vec![Span::styled("Active Algo: ", Style::default().fg(Color::DarkGray)), Span::styled(&j.algo_name, Style::default().fg(Color::Magenta))]));
                        active_job_txt.push(Line::from(vec![Span::styled("Engine:      ", Style::default().fg(Color::DarkGray)), Span::styled(&j.engine_used, Style::default().fg(Color::LightBlue))]));
                        active_job_txt.push(Line::from(vec![Span::styled("Job Status:  ", Style::default().fg(Color::DarkGray)), Span::styled(&j.status, Style::default().fg(Color::Yellow))]));
                        active_job_txt.push(Line::from(vec![Span::styled("Speed:       ", Style::default().fg(Color::DarkGray)), Span::raw(&j.speed)]));
                        
                        let pct = if j.total_hashes > 0 { (j.cracked as f64 / j.total_hashes as f64) * 100.0 } else { 0.0 };
                        active_job_txt.push(Line::from(vec![Span::styled("Job Cracked: ", Style::default().fg(Color::DarkGray)), Span::raw(format!("{}/{} ({:.1}%)", j.cracked, j.total_hashes, pct))]));
                        active_job_txt.push(Line::from(vec![Span::styled("Temp File:   ", Style::default().fg(Color::DarkGray)), Span::raw(&j.hash_file_path)]));
                    } else {
                        active_job_txt.push(Line::from("No active job running."));
                    }
                    active_job_txt.push(Line::from(""));
                    active_job_txt.push(Line::from(vec![Span::styled("Global Recovered: ", Style::default().fg(Color::Green).add_modifier(Modifier::BOLD)), Span::styled(format!("{}", s.recovered.len()), Style::default().fg(Color::Green))]));

                    let stats = Paragraph::new(active_job_txt).block(Block::default().title(" Telemetry ").borders(Borders::ALL).border_type(BorderType::Rounded));
                    f.render_widget(stats, dash_chunks[1]);
                },
                1 => { // Job Queue Table
                    let rows: Vec<Row> = s.jobs.iter().map(|j| {
                        let pct = if j.total_hashes > 0 { (j.cracked as f64 / j.total_hashes as f64) * 100.0 } else { 0.0 };
                        Row::new(vec![
                            j.algo_name.clone(),
                            j.engine_used.clone(),
                            j.total_hashes.to_string(),
                            format!("{:.1}%", pct),
                            j.status.clone(),
                            j.speed.clone(),
                        ]).style(if j.status == "Cracking" { Style::default().fg(Color::Yellow) } else if j.status == "Complete" { Style::default().fg(Color::Green) } else if j.status == "Exhausted" || j.status.contains("Skipped") { Style::default().fg(Color::DarkGray) } else { Style::default() })
                    }).collect();
                    let widths = [Constraint::Percentage(25), Constraint::Percentage(15), Constraint::Percentage(15), Constraint::Percentage(15), Constraint::Percentage(15), Constraint::Percentage(15)];
                    let table = Table::new(rows, widths)
                        .header(Row::new(vec!["Algorithm", "Engine", "Total Hashes", "Cracked", "Status", "Speed"]).style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)))
                        .block(Block::default().title(format!(" Batch Queue ({} Jobs) ", s.jobs.len())).borders(Borders::ALL).border_type(BorderType::Rounded));
                    f.render_widget(table, chunks[1]);
                },
                2 => { // Results Table
                    let rows: Vec<Row> = s.recovered.iter().map(|r| {
                        Row::new(vec![r.timestamp.clone(), r.algo.clone(), r.hash.clone(), r.plaintext.clone()]).style(Style::default().fg(Color::Green))
                    }).collect();
                    let widths = [Constraint::Percentage(15), Constraint::Percentage(15), Constraint::Percentage(35), Constraint::Percentage(35)];
                    let table = Table::new(rows, widths)
                        .header(Row::new(vec!["Timestamp", "Algorithm", "Hash", "Plaintext"]).style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)))
                        .block(Block::default().title(format!(" Recovered Database ({}) ", s.recovered.len())).borders(Borders::ALL).border_type(BorderType::Rounded));
                    f.render_widget(table, chunks[1]);
                },
                _ => {}
            }

            let footer = Paragraph::new(" [1-3] Switch Tabs | [Q/Ctrl+C] Quit | [?] Help | [S] Force Save Session ")
                .style(Style::default().fg(Color::DarkGray)).alignment(Alignment::Center);
            f.render_widget(footer, chunks[2]);

            if s.show_help {
                let area = centered_rect(50, 40, size);
                f.render_widget(Clear, area);
                let help = Paragraph::new(vec![
                    Line::from(Span::styled("Keyboard Shortcuts", Style::default().add_modifier(Modifier::BOLD))),
                    Line::from(""),
                    Line::from("Q / Ctrl+C : Gracefully terminate & exit"),
                    Line::from("1, 2, 3    : Navigate interface tabs"),
                    Line::from("S          : Force save current session to ~/.crack-ng/sessions/"),
                    Line::from("?          : Toggle this help menu"),
                    Line::from(""),
                    Line::from(Span::styled("Advanced Features", Style::default().add_modifier(Modifier::BOLD))),
                    Line::from("--session <name> : Saves job queue and cracked passwords to disk incrementally."),
                    Line::from("--resume <name>  : Skips hash parsing and instantly resumes a saved queue."),
                    Line::from("--export <file>  : Auto-dumps Recovered Database to JSON or CSV on exit."),
                    Line::from("--mode <id>      : Universal fallback mode for unidentified hashes in your file."),
                ])
                .block(Block::default().title(" Help & Operations ").borders(Borders::ALL).border_type(BorderType::Double).style(Style::default().fg(Color::Yellow)));
                f.render_widget(help, area);
            }
        })?;

        if event::poll(std::time::Duration::from_millis(150))? {
            if let Event::Key(key) = event::read()? {
                let mut st = state.lock().await;
                match key.code {
                    KeyCode::Char('q') => break,
                    KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => break,
                    KeyCode::Char('1') => st.active_tab = 0,
                    KeyCode::Char('2') => st.active_tab = 1,
                    KeyCode::Char('3') => st.active_tab = 2,
                    KeyCode::Char('?') => st.show_help = !st.show_help,
                    KeyCode::Char('s') => {
                        if let Some(session_name) = &args.session {
                            if let Err(e) = save_session(session_name, &st) {
                                st.log.push(format!("[!] Session save failed: {}", e));
                            } else {
                                st.log.push(format!("[+] Session '{}' forcefully saved to disk.", session_name));
                            }
                        } else {
                            st.log.push("[!] Cannot save: No --session <name> argument provided at startup.".to_string());
                        }
                    }
                    _ => {}
                }
            }
        }
        
        // Tab warping bug removed. User controls tabs manually.
    }

    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;

    let s = state.lock().await;
    
    // Auto-save session on exit if requested
    if let Some(session_name) = &args.session {
        if let Err(e) = save_session(session_name, &s) {
            println!("[-] Failed to auto-save session on exit: {}", e);
        } else {
            println!("[+] Session state automatically saved to '{}'", session_name);
        }
    }

    if let Some(export_path) = args.export {
        export_results(&export_path, &s.recovered)?;
        println!("[+] Exported {} hashes to {}", s.recovered.len(), export_path.display());
    }

    Ok(())
}

async fn run_orchestrator(args: &Args, state: Arc<Mutex<CrackState>>) {
    let num_jobs = state.lock().await.jobs.len();
    let use_gpu = if args.force_gpu { true } else if args.force_cpu { false } else { has_gpu() };

    for i in 0..num_jobs {
        {
            let mut s = state.lock().await;
            if s.jobs[i].status == "Complete" || s.jobs[i].status == "Exhausted" || s.jobs[i].status.contains("Skipped") { continue; } // Handle resumes
            s.active_job_idx = Some(i);
            s.jobs[i].status = "Cracking".to_string();
            let msg = format!("[*] Starting batch job {}/{} ({})", i+1, num_jobs, s.jobs[i].algo_name);
            s.log.push(msg);
            
            // Set engine string for UI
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
                // Smart fallback: If no wordlist and no attack mode, use Brute-force (3) for Hashcat
                c.arg("-a").arg("3");
                // Hashcat requires a mask for -a 3, if not provided it uses default, but let's be explicit for NTLM/MD5 quick cracks
                c.arg("?a?a?a?a?a?a"); // 6 char all-space bruteforce as a quick fallback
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
                    } else if line.contains(":") {
                        let parts: Vec<&str> = line.splitn(2, ':').collect();
                        let pt = parts[1].to_string();
                        // Only add if we haven't seen it
                        if !s.recovered.iter().any(|r| r.plaintext == pt && r.hash == parts[0]) {
                            s.recovered.push(ExportRecord { hash: parts[0].to_string(), plaintext: pt, algo: algo_name_out.clone(), timestamp: Local::now().format("%Y-%m-%d %H:%M:%S").to_string() });
                            s.jobs[i].cracked += 1;
                            
                            // Auto-save checkpoint
                            if let Some(sn) = &session_name_out {
                                let _ = save_session(sn, &s);
                            }
                        }
                    } else {
                        s.log.push(line.clone());
                    }
                } else {
                    if line.contains("Loaded") || line.contains("remaining") {
                        // JtR running
                    } else if line.contains(":") && !line.contains("No password hashes") && !line.contains("Warning") {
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
        
        // Save at end of each job
        if let Some(sn) = &args.session { let _ = save_session(sn, &s); }
    }

    let mut s = state.lock().await;
    s.overall_status = "Finished".to_string();
    s.active_job_idx = None;
    if let Some(sn) = &args.session { let _ = save_session(sn, &s); }
}

fn export_results(path: &PathBuf, recovered: &[ExportRecord]) -> Result<()> {
    if recovered.is_empty() { return Ok(()); }
    if path.extension().unwrap_or_default() == "json" {
        fs::write(path, serde_json::to_string_pretty(recovered)?)?;
    } else {
        let mut wtr = csv::Writer::from_path(path)?;
        wtr.write_record(&["timestamp", "algorithm", "hash", "plaintext"])?;
        for r in recovered { wtr.write_record(&[&r.timestamp, &r.algo, &r.hash, &r.plaintext])?; }
        wtr.flush()?;
    }
    Ok(())
}


async fn run_db_viewer(no_tui: bool, export_path: &Option<PathBuf>) -> Result<()> {
    let mut all_recovered: Vec<ExportRecord> = Vec::new();
    let session_dir = get_session_dir();
    if let Ok(entries) = fs::read_dir(&session_dir) {
        for entry in entries.flatten() {
            if entry.path().extension().unwrap_or_default() == "json" {
                if let Ok(json) = fs::read_to_string(entry.path()) {
                    if let Ok(state) = serde_json::from_str::<CrackState>(&json) {
                        for r in state.recovered {
                            if !all_recovered.iter().any(|existing| existing.hash == r.hash) {
                                all_recovered.push(r);
                            }
                        }
                    }
                }
            }
        }
    }

    if no_tui {
        println!("[*] crack-ng - Dumping Global Recovered Database...");
        println!("[*] Recovered {} unique hashes.", all_recovered.len());
        for r in &all_recovered {
            println!("{}: {}", r.hash, r.plaintext);
        }
        if let Some(path) = export_path {
            export_results(path, &all_recovered)?;
            println!("[+] Exported to {}", path.display());
        }
        return Ok(());
    }

    enable_raw_mode()?;
    let mut stdout = std::io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let mut show_help = false;

    loop {
        terminal.draw(|f| {
            let size = f.size();
            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints([Constraint::Length(3), Constraint::Min(10), Constraint::Length(1)].as_ref())
                .split(size);

            let header = Paragraph::new(vec![Line::from(vec![
                Span::styled(" crack-ng v2.0 - Global Recovered Database ", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD))
            ])]).block(Block::default().borders(Borders::ALL).border_type(BorderType::Rounded)).alignment(Alignment::Center);
            f.render_widget(header, chunks[0]);

            let rows: Vec<Row> = all_recovered.iter().map(|r| {
                Row::new(vec![r.timestamp.clone(), r.algo.clone(), r.hash.clone(), r.plaintext.clone()]).style(Style::default().fg(Color::Green))
            }).collect();
            
            let widths = [Constraint::Percentage(15), Constraint::Percentage(15), Constraint::Percentage(35), Constraint::Percentage(35)];
            let table = Table::new(rows, widths)
                .header(Row::new(vec!["Timestamp", "Algorithm", "Hash", "Plaintext"]).style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)))
                .block(Block::default().title(format!(" Recovered Credentials ({} Unique) ", all_recovered.len())).borders(Borders::ALL).border_type(BorderType::Rounded));
            f.render_widget(table, chunks[1]);

            let footer = Paragraph::new(" [Q/Esc] Exit | [?] Help | [E] Export All to CSV ")
                .style(Style::default().fg(Color::DarkGray)).alignment(Alignment::Center);
            f.render_widget(footer, chunks[2]);

            if show_help {
                let area = centered_rect(40, 30, size);
                f.render_widget(Clear, area);
                let help = Paragraph::new(vec![Line::from("Q / Esc : Exit Viewer"), Line::from("E : Export all to crack-ng-export.csv")])
                    .block(Block::default().title(" Help ").borders(Borders::ALL).border_type(BorderType::Double).style(Style::default().fg(Color::Yellow)));
                f.render_widget(help, area);
            }
        })?;

        if event::poll(std::time::Duration::from_millis(150))? {
            if let Event::Key(key) = event::read()? {
                match key.code {
                    KeyCode::Char('q') | KeyCode::Esc => break,
                    KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => break,
                    KeyCode::Char('?') => show_help = !show_help,
                    KeyCode::Char('e') => {
                        let _ = export_results(&PathBuf::from("crack-ng-export.csv"), &all_recovered);
                    }
                    _ => {}
                }
            }
        }
    }

    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;

    Ok(())
}

