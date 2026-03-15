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
    widgets::{Block, Borders, Paragraph, Gauge, List, ListItem},
    layout::{Layout, Constraint, Direction},
    Terminal, style::{Style, Color, Modifier},
    text::{Span, Line},
};
use crossterm::{
    event::{self, Event, KeyCode, KeyModifiers},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use serde::Serialize;
use std::io;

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

    /// Disable the TUI (Text User Interface)
    #[arg(long)]
    no_tui: bool,

    /// Export recovered hashes to JSON/CSV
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
        HashSignature { name: "Bcrypt", regex: Regex::new(r"^\$2[abyx]\$\d{2}\$[./A-Za-z0-9]{53}$").unwrap(), hashcat_mode: Some("3200"), jtr_format: Some("bcrypt") },
        HashSignature { name: "NTLM", regex: Regex::new(r"^[a-fA-F0-9]{32}$").unwrap(), hashcat_mode: Some("1000"), jtr_format: Some("nt") },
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
}

#[derive(Serialize)]
struct ExportRecord {
    hash: String,
    plaintext: String,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    
    let content = fs::read_to_string(&args.hashes).context("Failed to read hash file")?;
    let first_hash = content.lines().next().context("Hash file is empty")?.trim();

    let signature = SIGNATURES.iter().find(|s| s.regex.is_match(first_hash));
    
    let state = Arc::new(Mutex::new(CrackState {
        status: "Initializing...".to_string(),
        log: vec![format!("[*] Analyzing {}", args.hashes.display())],
        ..Default::default()
    }));

    if let Some(sig) = signature {
        state.lock().await.log.push(format!("[+] Identified Hash Type: {}", sig.name));
    }

    let use_gpu = if args.force_gpu { true } else if args.force_cpu { false } else { has_gpu() };

    
    
    // Engine routing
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

    if !args.no_tui {
        enable_raw_mode()?;
        let mut stdout = io::stdout();
        execute!(stdout, EnterAlternateScreen)?;
        let backend = CrosstermBackend::new(stdout);
        let mut terminal = Terminal::new(backend)?;

        // Run cracking in background
        let state_bg = state.clone();
        tokio::spawn(async move {
            run_cracking_job(cmd, is_hashcat, state_bg).await.unwrap_or_else(|e| {
                println!("Job failed: {}", e);
            });
        });

        // Run UI loop
        loop {
            let s = state.lock().await.clone();
            terminal.draw(|f| {
                let chunks = Layout::default()
                    .direction(Direction::Vertical)
                    .constraints([
                        Constraint::Length(3), // Header
                        Constraint::Percentage(50), // Log & Stats
                        Constraint::Percentage(50), // Recovered
                    ].as_ref())
                    .split(f.size());

                let header = Paragraph::new(format!(" crack-ng v1.0.0 | Target: {} | Engine: {} ", args.hashes.display(), if is_hashcat {"Hashcat GPU"} else {"Jumbo John CPU"}))
                    .style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD))
                    .block(Block::default().borders(Borders::ALL));
                f.render_widget(header, chunks[0]);

                let mid_chunks = Layout::default().direction(Direction::Horizontal).constraints([Constraint::Percentage(70), Constraint::Percentage(30)].as_ref()).split(chunks[1]);

                let log_lines: Vec<ListItem> = s.log.iter().map(|l| ListItem::new(l.clone())).collect();
                let log_list = List::new(log_lines).block(Block::default().title(" Engine Log ").borders(Borders::ALL));
                f.render_widget(log_list, mid_chunks[0]);

                let stats = Paragraph::new(vec![
                    Line::from(format!("Status: {}", s.status)),
                    Line::from(format!("Speed: {}", s.speed)),
                    Line::from(format!("Elapsed: {}", s.time_elapsed)),
                    Line::from(format!("ETA: {}", s.time_remaining)),
                ]).block(Block::default().title(" Stats ").borders(Borders::ALL));
                f.render_widget(stats, mid_chunks[1]);

                let rec_lines: Vec<ListItem> = s.recovered.iter().map(|r| ListItem::new(r.clone()).style(Style::default().fg(Color::Green))).collect();
                let rec_list = List::new(rec_lines).block(Block::default().title(format!(" Recovered ({}) ", s.recovered.len())).borders(Borders::ALL));
                f.render_widget(rec_list, chunks[2]);
            })?;

            if event::poll(std::time::Duration::from_millis(200))? {
                if let Event::Key(key) = event::read()? {
                    if key.code == KeyCode::Char('q') || (key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL)) {
                        break;
                    }
                }
            }

            if s.status == "Exhausted" || s.status == "Cracked" || s.status.contains("Error") {
                // Let user see final output
            }
        }

        disable_raw_mode()?;
        execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
        terminal.show_cursor()?;
    } else {
        // CLI Fallback
        println!("[*] Running in standard CLI mode...");
        run_cracking_job(cmd, is_hashcat, state.clone()).await?;
        let s = state.lock().await;
        println!("\n[*] Recovered {} hashes", s.recovered.len());
        for r in &s.recovered {
            println!("{}", r);
        }
    }

    if let Some(export_path) = args.export {
        export_results(&export_path, &state.lock().await.recovered)?;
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
                // Parse Hashcat machine readable: STATUS_ID	SPEED	EXEC_RUNTIME	...
                // E.g.: STATUS	3	SPEED	244400	...
                // For now, dump to log, but we can extract specific tokens.
                if line.starts_with("STATUS") || line.split('\t').count() > 3 {
                    let parts: Vec<&str> = line.split('\t').collect();
                    if parts.len() > 3 {
                        s.status = "Running".to_string();
                        // Very rough parse of machine readable status line
                    }
                } else if line.contains(":") {
                    // Potfile hit usually prints `hash:pass` in quiet mode or show mode
                    s.recovered.push(line.clone());
                } else {
                    s.log.push(line.clone());
                }
            } else {
                s.log.push(line.clone());
                if line.contains("Loaded") || line.contains("remaining") {
                    s.status = "Running".to_string();
                }
            }
            if s.log.len() > 50 { s.log.remove(0); }
        }
    });

    // Async read stderr
    tokio::spawn(async move {
        let mut reader = BufReader::new(stderr).lines();
        while let Ok(Some(line)) = reader.next_line().await {
            let mut s = state_err.lock().await;
            s.log.push(format!("[!] {}", line));
            if s.log.len() > 50 { s.log.remove(0); }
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
