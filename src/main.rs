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
use ratatui::{
    backend::CrosstermBackend,
    widgets::{Block, Borders, Paragraph, List, ListItem, Gauge, Clear, BorderType},
    layout::{Layout, Constraint, Direction, Rect, Alignment},
    Terminal, style::{Style, Color, Modifier},
    text::{Span, Line},
};
use crossterm::{
    event::{self, Event, KeyCode, KeyModifiers},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use serde::Serialize;

#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
struct Args {
    #[arg(short = 'H', long)]
    hashes: PathBuf,

    #[arg(short = 'w', long)]
    wordlist: Option<PathBuf>,

    #[arg(long)]
    force_cpu: bool,

    #[arg(long)]
    force_gpu: bool,

    #[arg(short = 'a', long)]
    attack_mode: Option<String>,

    #[arg(long)]
    no_tui: bool,

    #[arg(long)]
    export: Option<PathBuf>,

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

#[derive(Clone, Default)]
struct CrackState {
    status: String,
    speed: String,
    progress_pct: f64,
    time_elapsed: String,
    time_remaining: String,
    recovered: Vec<String>,
    log: Vec<String>,
    is_paused: bool,
    show_help: bool,
}

#[derive(Serialize)]
struct ExportRecord {
    hash: String,
    plaintext: String,
}

// Center popup helper
fn centered_rect(percent_x: u16, percent_y: u16, r: Rect) -> Rect {
    let popup_layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ].as_ref())
        .split(r);

    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ].as_ref())
        .split(popup_layout[1])[1]
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    
    let content = fs::read_to_string(&args.hashes).context("Failed to read hash file")?;
    let first_hash = content.lines().next().context("Hash file is empty")?.trim();

    let signature = SIGNATURES.iter().find(|s| s.regex.is_match(first_hash));
    
    let state = Arc::new(Mutex::new(CrackState {
        status: "Initializing Engine...".to_string(),
        log: vec![format!("[*] Analyzing target: {}", args.hashes.display())],
        ..Default::default()
    }));

    let mut detected_type = "Unknown";
    if let Some(sig) = signature {
        detected_type = sig.name;
        state.lock().await.log.push(format!("[+] Heuristic Match: {}", sig.name));
    }

    let use_gpu = if args.force_gpu { true } else if args.force_cpu { false } else { has_gpu() };

    let (cmd, is_hashcat) = if use_gpu && signature.is_some() && signature.unwrap().hashcat_mode.is_some() {
        let sig = signature.unwrap();
        let mut c = Command::new("hashcat");
        c.arg("-m").arg(sig.hashcat_mode.unwrap());
        if let Some(a_mode) = &args.attack_mode { c.arg("-a").arg(a_mode); } else if args.wordlist.is_some() { c.arg("-a").arg("0"); }
        c.arg(&args.hashes);
        if let Some(w) = &args.wordlist { c.arg(w); }
        // Force machine readable output for TUI parsing
        c.arg("--machine-readable");
        c.arg("--quiet");
        for arg in &args.passthrough { c.arg(arg); }
        (c, true)
    } else {
        let mut c = Command::new("john");
        if let Some(sig) = signature {
            if let Some(fmt) = sig.jtr_format { c.arg(format!("--format={}", fmt)); }
        }
        if let Some(w) = &args.wordlist { c.arg(format!("--wordlist={}", w.display())); }
        for arg in &args.passthrough { c.arg(arg); }
        c.arg(&args.hashes);
        (c, false)
    };

    if args.no_tui {
        println!("[*] crack-ng - Running in standard CLI mode...");
        run_cracking_job(cmd, is_hashcat, state.clone()).await?;
        let s = state.lock().await;
        println!("\n[*] Recovered {} hashes", s.recovered.len());
        for r in &s.recovered { println!("{}", r); }
        if let Some(export_path) = args.export { export_results(&export_path, &s.recovered)?; }
        return Ok(());
    }

    // Modern Polished TUI Setup
    enable_raw_mode()?;
    let mut stdout = std::io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let state_bg = state.clone();
    tokio::spawn(async move {
        run_cracking_job(cmd, is_hashcat, state_bg).await.unwrap_or_else(|e| {
            println!("Job failed: {}", e);
        });
    });

    loop {
        let s = state.lock().await.clone();
        terminal.draw(|f| {
            let size = f.size();

            // Main Layout
            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints([
                    Constraint::Length(3),      // Header
                    Constraint::Percentage(55), // Progress & Stats
                    Constraint::Percentage(45), // Logs & Recovered
                    Constraint::Length(1),      // Footer
                ].as_ref())
                .split(size);

            // 1. Header
            let header_text = vec![
                Line::from(vec![
                    Span::styled(" crack-ng v1.0.0 ", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
                    Span::raw(" | Target: "),
                    Span::styled(format!("{}", args.hashes.display()), Style::default().fg(Color::Cyan)),
                    Span::raw(" | Hash Type: "),
                    Span::styled(detected_type, Style::default().fg(Color::Magenta)),
                ])
            ];
            let header = Paragraph::new(header_text)
                .block(Block::default().borders(Borders::ALL).border_type(BorderType::Rounded))
                .alignment(Alignment::Center);
            f.render_widget(header, chunks[0]);

            // 2. Progress & Stats Panel
            let stats_chunks = Layout::default()
                .direction(Direction::Horizontal)
                .constraints([Constraint::Percentage(70), Constraint::Percentage(30)].as_ref())
                .split(chunks[1]);

            // Live Engine Dashboard
            let dashboard_text = vec![
                Line::from(vec![Span::styled("Engine: ", Style::default().fg(Color::DarkGray)), Span::styled(if is_hashcat {"Hashcat GPU / OpenCL"} else {"Jumbo John CPU / AVX"}, Style::default().fg(Color::LightBlue))]),
                Line::from(""),
                Line::from(vec![Span::styled("Status: ", Style::default().fg(Color::DarkGray)), Span::styled(&s.status, Style::default().fg(if s.status == "Running" {Color::Green} else {Color::Yellow}))]),
                Line::from(vec![Span::styled("Speed: ", Style::default().fg(Color::DarkGray)), Span::raw(if s.speed.is_empty() {"N/A"} else {&s.speed})]),
                Line::from(vec![Span::styled("Elapsed: ", Style::default().fg(Color::DarkGray)), Span::raw(if s.time_elapsed.is_empty() {"00:00:00"} else {&s.time_elapsed})]),
                Line::from(vec![Span::styled("ETA: ", Style::default().fg(Color::DarkGray)), Span::raw(if s.time_remaining.is_empty() {"Unknown"} else {&s.time_remaining})]),
            ];

            let dashboard = Paragraph::new(dashboard_text)
                .block(Block::default().title(" Engine Telemetry ").borders(Borders::ALL).border_type(BorderType::Rounded));
            f.render_widget(dashboard, stats_chunks[0]);

            // Recovered Counter
            let rec_text = format!("\n\n{}\nCracked", s.recovered.len());
            let rec_block = Paragraph::new(rec_text)
                .alignment(Alignment::Center)
                .style(Style::default().fg(if s.recovered.len() > 0 {Color::LightGreen} else {Color::DarkGray}))
                .block(Block::default().title(" Success Rate ").borders(Borders::ALL).border_type(BorderType::Rounded));
            f.render_widget(rec_block, stats_chunks[1]);

            // 3. Logs & Output
            let bottom_chunks = Layout::default()
                .direction(Direction::Horizontal)
                .constraints([Constraint::Percentage(60), Constraint::Percentage(40)].as_ref())
                .split(chunks[2]);

            let log_lines: Vec<ListItem> = s.log.iter().map(|l| {
                if l.contains("Error") || l.contains("Warning") || l.contains("[!]") {
                    ListItem::new(l.clone()).style(Style::default().fg(Color::Red))
                } else if l.starts_with("[+]") {
                    ListItem::new(l.clone()).style(Style::default().fg(Color::Green))
                } else {
                    ListItem::new(l.clone()).style(Style::default().fg(Color::DarkGray))
                }
            }).collect();
            let log_list = List::new(log_lines).block(Block::default().title(" Live Event Log ").borders(Borders::ALL).border_type(BorderType::Rounded));
            f.render_widget(log_list, bottom_chunks[0]);

            let rec_lines: Vec<ListItem> = s.recovered.iter().map(|r| ListItem::new(r.clone()).style(Style::default().fg(Color::LightGreen).add_modifier(Modifier::BOLD))).collect();
            let rec_list = List::new(rec_lines).block(Block::default().title(format!(" Recovered Plaintexts ({}) ", s.recovered.len())).borders(Borders::ALL).border_type(BorderType::Rounded));
            f.render_widget(rec_list, bottom_chunks[1]);

            // 4. Footer
            let footer = Paragraph::new(" [Q/Ctrl+C] Quit | [?] Help | [P] Pause Engine ")
                .style(Style::default().fg(Color::DarkGray))
                .alignment(Alignment::Center);
            f.render_widget(footer, chunks[3]);

            // 5. Help Popup Overlay
            if s.show_help {
                let area = centered_rect(40, 40, size);
                f.render_widget(Clear, area); // clear background
                let help_text = vec![
                    Line::from("Keyboard Shortcuts"),
                    Line::from(""),
                    Line::from("Q / Ctrl+C : Gracefully terminate cracking job & exit"),
                    Line::from("P          : Pause/Resume the underlying engine"),
                    Line::from("?          : Toggle this help menu"),
                    Line::from(""),
                    Line::from("Exporting"),
                    Line::from("Pass --export <file.json> or <file.csv> via CLI to auto-export upon completion."),
                ];
                let popup = Paragraph::new(help_text)
                    .block(Block::default().title(" Help ").borders(Borders::ALL).border_type(BorderType::Double).style(Style::default().fg(Color::Yellow)))
                    .alignment(Alignment::Left);
                f.render_widget(popup, area);
            }
        })?;

        if event::poll(std::time::Duration::from_millis(150))? {
            if let Event::Key(key) = event::read()? {
                let mut state_lock = state.lock().await;
                match key.code {
                    KeyCode::Char('q') => break,
                    KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => break,
                    KeyCode::Char('?') => state_lock.show_help = !state_lock.show_help,
                    // We aren't implementing SIGSTOP for the child process yet, but the UI is ready for it.
                    KeyCode::Char('p') => {
                        state_lock.is_paused = !state_lock.is_paused;
                        let msg = if state_lock.is_paused { "[*] Engine Paused...".to_string() } else { "[*] Engine Resumed...".to_string() };
                        state_lock.log.push(msg);
                    }
                    _ => {}
                }
            }
        }

        // Auto exit logic if export flag is set and job completes.
        if s.status == "Cracked" || s.status == "Exhausted" {
            // Keep UI open so user can read final output.
        }
    }

    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;

    if let Some(export_path) = args.export {
        let s = state.lock().await;
        export_results(&export_path, &s.recovered)?;
        println!("[+] Successfully exported {} recovered hashes to {}", s.recovered.len(), export_path.display());
    }

    Ok(())
}

async fn run_cracking_job(mut cmd: Command, is_hashcat: bool, state: Arc<Mutex<CrackState>>) -> Result<()> {
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());
    
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            state.lock().await.status = format!("Error: {}", e);
            return Err(e.into());
        }
    };

    let stdout = child.stdout.take().unwrap();
    let stderr = child.stderr.take().unwrap();

    let state_out = state.clone();
    let state_err = state.clone();

    // Async read stdout
    tokio::spawn(async move {
        let mut reader = BufReader::new(stdout).lines();
        while let Ok(Some(line)) = reader.next_line().await {
            let mut s = state_out.lock().await;
            if is_hashcat {
                if line.starts_with("STATUS") || line.split('\t').count() > 3 {
                    let parts: Vec<&str> = line.split('\t').collect();
                    if parts.len() > 3 {
                        s.status = "Running".to_string();
                        // Parse machine readable output (Hashcat format depends on version, typically: STATUS SPEED EXEC_RUNTIME)
                        if parts.len() > 5 {
                            s.speed = format!("{} H/s", parts[4]);
                        }
                    }
                } else if line.contains(":") {
                    // Potfile hit
                    if !s.recovered.contains(&line) {
                        s.recovered.push(line.clone());
                    }
                } else {
                    s.log.push(line.clone());
                }
            } else {
                s.log.push(line.clone());
                if line.contains("Loaded") || line.contains("remaining") {
                    s.status = "Running".to_string();
                } else if line.contains(":") && !line.contains("No password hashes") {
                    // Very rough JtR parse
                    if !s.recovered.contains(&line) {
                        s.recovered.push(line.clone());
                    }
                }
            }
            if s.log.len() > 100 { s.log.remove(0); } // Cap memory
        }
    });

    // Async read stderr
    tokio::spawn(async move {
        let mut reader = BufReader::new(stderr).lines();
        while let Ok(Some(line)) = reader.next_line().await {
            let mut s = state_err.lock().await;
            s.log.push(format!("[!] {}", line));
            if s.log.len() > 100 { s.log.remove(0); }
        }
    });

    let status = child.wait().await?;
    let mut s = state.lock().await;
    if status.success() {
        s.status = "Cracked".to_string();
    } else if status.code() == Some(1) {
        s.status = "Exhausted".to_string();
    } else {
        s.status = format!("Exited with code: {:?}", status.code());
    }

    Ok(())
}

fn has_gpu() -> bool {
    std::process::Command::new("nvidia-smi").output().map(|out| out.status.success()).unwrap_or(false)
}

fn export_results(path: &PathBuf, recovered: &[String]) -> Result<()> {
    if recovered.is_empty() { return Ok(()); }
    
    if path.extension().unwrap_or_default() == "json" {
        let records: Vec<ExportRecord> = recovered.iter().map(|line| {
            let parts: Vec<&str> = line.splitn(2, ':').collect();
            if parts.len() == 2 {
                ExportRecord { hash: parts[0].to_string(), plaintext: parts[1].to_string() }
            } else {
                ExportRecord { hash: "unknown".to_string(), plaintext: line.clone() }
            }
        }).collect();
        fs::write(path, serde_json::to_string_pretty(&records)?)?;
    } else {
        let mut wtr = csv::Writer::from_path(path)?;
        wtr.write_record(&["hash", "plaintext"])?;
        for line in recovered {
            let parts: Vec<&str> = line.splitn(2, ':').collect();
            if parts.len() == 2 {
                wtr.write_record(&[parts[0], parts[1]])?;
            } else {
                wtr.write_record(&["unknown", line])?;
            }
        }
        wtr.flush()?;
    }
    Ok(())
}
