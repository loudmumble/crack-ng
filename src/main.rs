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
    widgets::{Block, Borders, Paragraph, List, ListItem, Gauge, Clear, BorderType, Table, Row, Cell},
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
use std::io::Write;
use tempfile::NamedTempFile;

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

    /// Universal Fallback Mode. E.g., "-m 1000" for NTLM. Applied to any "Unknown" hashes.
    #[arg(short = 'm', long)]
    mode: Option<String>,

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

#[derive(Clone)]
struct Job {
    id: usize,
    algo_name: String,
    hashcat_mode: Option<String>,
    jtr_format: Option<String>,
    hash_file_path: PathBuf,
    total_hashes: usize,
    status: String,
    speed: String,
    eta: String,
    cracked: usize,
}

#[derive(Clone, Default)]
struct CrackState {
    jobs: Vec<Job>,
    active_job_idx: Option<usize>,
    log: Vec<String>,
    recovered: Vec<ExportRecord>,
    is_paused: bool,
    show_help: bool,
    active_tab: usize, // 0 = Dashboard, 1 = Queue, 2 = Results
    overall_status: String,
}

#[derive(Serialize, Clone)]
struct ExportRecord {
    hash: String,
    plaintext: String,
    algo: String,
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

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    let content = fs::read_to_string(&args.hashes).context("Failed to read hash file")?;
    
    let mut categorized_hashes: HashMap<String, Vec<String>> = HashMap::new();
    let mut unknown_hashes: Vec<String> = Vec::new();

    // 1. Massive Auto-Router & Multi-Hash Separator
    for line in content.lines() {
        let h = line.trim();
        if h.is_empty() { continue; }
        if let Some(sig) = SIGNATURES.iter().find(|s| s.regex.is_match(h)) {
            categorized_hashes.entry(sig.name.to_string()).or_default().push(h.to_string());
        } else {
            unknown_hashes.push(h.to_string());
        }
    }

    let mut jobs: Vec<Job> = Vec::new();
    let mut job_counter = 0;

    for (algo, hashes) in categorized_hashes {
        let sig = SIGNATURES.iter().find(|s| s.name == algo).unwrap();
        let mut tmp = NamedTempFile::new()?;
        for h in &hashes { writeln!(tmp, "{}", h)?; }
        let path = tmp.into_temp_path().keep()?; // Persist until we clean up manually or OS does

        jobs.push(Job {
            id: job_counter,
            algo_name: algo.clone(),
            hashcat_mode: sig.hashcat_mode.map(|s| s.to_string()),
            jtr_format: sig.jtr_format.map(|s| s.to_string()),
            hash_file_path: path,
            total_hashes: hashes.len(),
            status: "Pending".to_string(),
            speed: "-".to_string(),
            eta: "-".to_string(),
            cracked: 0,
        });
        job_counter += 1;
    }

    // 2. Fallback routing for unknowns
    if !unknown_hashes.is_empty() {
        let mut tmp = NamedTempFile::new()?;
        for h in &unknown_hashes { writeln!(tmp, "{}", h)?; }
        let path = tmp.into_temp_path().keep()?;

        let mut hc_mode = None;
        let mut jt_fmt = None;

        if let Some(m) = &args.mode {
            // User provided universal fallback
            hc_mode = Some(m.clone());
            jt_fmt = Some(m.clone());
        }

        jobs.push(Job {
            id: job_counter,
            algo_name: if args.mode.is_some() { format!("Fallback Mode: {}", args.mode.as_ref().unwrap()) } else { "Unknown (Skipped)".to_string() },
            hashcat_mode: hc_mode,
            jtr_format: jt_fmt,
            hash_file_path: path,
            total_hashes: unknown_hashes.len(),
            status: if args.mode.is_some() { "Pending".to_string() } else { "Skipped - Missing Mode".to_string() },
            speed: "-".to_string(),
            eta: "-".to_string(),
            cracked: 0,
        });
    }

    let total_hashes_all_jobs: usize = jobs.iter().map(|j| j.total_hashes).sum();

    let state = Arc::new(Mutex::new(CrackState {
        jobs,
        active_job_idx: None,
        log: vec![format!("[*] Loaded {} total hashes across {} algorithms", total_hashes_all_jobs, job_counter)],
        overall_status: "Orchestrating Queue".to_string(),
        ..Default::default()
    }));

    if args.no_tui {
        println!("[*] crack-ng - Running in standard CLI batch mode...");
        run_orchestrator(&args, state.clone()).await;
        let s = state.lock().await;
        println!("\n[*] Recovered {} hashes", s.recovered.len());
        for r in &s.recovered { println!("{}: {}", r.hash, r.plaintext); }
        if let Some(export_path) = &args.export { export_results(export_path, &s.recovered)?; }
        return Ok(());
    }

    // 3. WOW-Factor TUI Setup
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

            // Header & Tabs
            let titles = vec![" [1] Live Dashboard ", " [2] Job Queue ", " [3] Recovered Plaintexts "];
            let tabs = ratatui::widgets::Tabs::new(titles.iter().cloned().map(Line::from).collect::<Vec<_>>())
                .select(s.active_tab)
                .block(Block::default().borders(Borders::ALL).border_type(BorderType::Rounded).title(" crack-ng v2.0 - Multi-Algo Orchestrator ").title_alignment(Alignment::Center))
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

                    let mut active_job_txt = vec![Line::from(vec![Span::styled("Overall Status: ", Style::default().fg(Color::DarkGray)), Span::styled(&s.overall_status, Style::default().fg(Color::Cyan))])];
                    active_job_txt.push(Line::from(""));
                    if let Some(idx) = s.active_job_idx {
                        let j = &s.jobs[idx];
                        active_job_txt.push(Line::from(vec![Span::styled("Active Algo: ", Style::default().fg(Color::DarkGray)), Span::styled(&j.algo_name, Style::default().fg(Color::Magenta))]));
                        active_job_txt.push(Line::from(vec![Span::styled("Job Status:  ", Style::default().fg(Color::DarkGray)), Span::styled(&j.status, Style::default().fg(Color::Yellow))]));
                        active_job_txt.push(Line::from(vec![Span::styled("Speed:       ", Style::default().fg(Color::DarkGray)), Span::raw(&j.speed)]));
                        active_job_txt.push(Line::from(vec![Span::styled("Target Pool: ", Style::default().fg(Color::DarkGray)), Span::raw(format!("{}", j.total_hashes))]));
                    } else {
                        active_job_txt.push(Line::from("No active job."));
                    }
                    active_job_txt.push(Line::from(""));
                    active_job_txt.push(Line::from(vec![Span::styled("Total Recovered: ", Style::default().fg(Color::Green)), Span::raw(format!("{}", s.recovered.len()))]));

                    let stats = Paragraph::new(active_job_txt).block(Block::default().title(" Telemetry ").borders(Borders::ALL).border_type(BorderType::Rounded));
                    f.render_widget(stats, dash_chunks[1]);
                },
                1 => { // Job Queue Table
                    let rows: Vec<Row> = s.jobs.iter().map(|j| {
                        Row::new(vec![
                            j.algo_name.clone(),
                            j.total_hashes.to_string(),
                            j.status.clone(),
                            j.speed.clone(),
                        ]).style(if j.status == "Cracking" { Style::default().fg(Color::Yellow) } else if j.status == "Complete" || j.status == "Exhausted" { Style::default().fg(Color::DarkGray) } else { Style::default() })
                    }).collect();
                    let widths = [Constraint::Percentage(40), Constraint::Percentage(20), Constraint::Percentage(20), Constraint::Percentage(20)];
                    let table = Table::new(rows, widths)
                        .header(Row::new(vec!["Algorithm", "Hashes", "Status", "Speed"]).style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)))
                        .block(Block::default().title(" Batch Queue ").borders(Borders::ALL).border_type(BorderType::Rounded));
                    f.render_widget(table, chunks[1]);
                },
                2 => { // Results Table
                    let rows: Vec<Row> = s.recovered.iter().map(|r| {
                        Row::new(vec![r.algo.clone(), r.hash.clone(), r.plaintext.clone()]).style(Style::default().fg(Color::Green))
                    }).collect();
                    let widths = [Constraint::Percentage(20), Constraint::Percentage(40), Constraint::Percentage(40)];
                    let table = Table::new(rows, widths)
                        .header(Row::new(vec!["Algorithm", "Hash", "Plaintext"]).style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)))
                        .block(Block::default().title(format!(" Recovered Database ({}) ", s.recovered.len())).borders(Borders::ALL).border_type(BorderType::Rounded));
                    f.render_widget(table, chunks[1]);
                },
                _ => {}
            }

            let footer = Paragraph::new(" [1-3] Switch Tabs | [Q/Ctrl+C] Quit | [?] Help ")
                .style(Style::default().fg(Color::DarkGray)).alignment(Alignment::Center);
            f.render_widget(footer, chunks[2]);

            if s.show_help {
                let area = centered_rect(40, 30, size);
                f.render_widget(Clear, area);
                let help = Paragraph::new(vec![Line::from("Q: Quit"), Line::from("1, 2, 3: Switch views"), Line::from("?: Toggle Help")])
                    .block(Block::default().title(" Help ").borders(Borders::ALL).border_type(BorderType::Double).style(Style::default().fg(Color::Yellow)));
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
                    _ => {}
                }
            }
        }
        
        if s.overall_status == "Finished" && s.active_tab != 2 {
            state.lock().await.active_tab = 2; // Auto flip to results when done
        }
    }

    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;

    if let Some(export_path) = args.export {
        let s = state.lock().await;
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
            if s.jobs[i].status.contains("Skipped") { continue; }
            s.active_job_idx = Some(i);
            s.jobs[i].status = "Cracking".to_string();
            let msg = format!("[*] Starting batch job {}/{} ({})", i+1, num_jobs, s.jobs[i].algo_name);
            s.log.push(msg);
        }

        let job = state.lock().await.jobs[i].clone();

        let (mut cmd, is_hashcat) = if use_gpu && job.hashcat_mode.is_some() {
            let mut c = Command::new("hashcat");
            c.arg("-m").arg(job.hashcat_mode.as_ref().unwrap());
            if let Some(a) = &args.attack_mode { c.arg("-a").arg(a); } else if args.wordlist.is_some() { c.arg("-a").arg("0"); }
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
                        s.recovered.push(ExportRecord { hash: parts[0].to_string(), plaintext: parts[1].to_string(), algo: algo_name_out.clone() });
                        s.jobs[i].cracked += 1;
                    } else {
                        s.log.push(line.clone());
                    }
                } else {
                    if line.contains("Loaded") || line.contains("remaining") {
                        // JtR is running
                    } else if line.contains(":") && !line.contains("No password hashes") && !line.contains("Warning") {
                        let parts: Vec<&str> = line.splitn(2, ':').collect();
                        s.recovered.push(ExportRecord { hash: parts[0].to_string(), plaintext: parts[1].to_string(), algo: algo_name_out.clone() });
                        s.jobs[i].cracked += 1;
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
        s.jobs[i].status = if status.success() { "Complete".to_string() } else { "Exhausted/Error".to_string() };
        s.log.push(format!("[*] Batch job {} finished.", i+1));
    }

    state.lock().await.overall_status = "Finished".to_string();
    state.lock().await.active_job_idx = None;
}

fn export_results(path: &PathBuf, recovered: &[ExportRecord]) -> Result<()> {
    if recovered.is_empty() { return Ok(()); }
    if path.extension().unwrap_or_default() == "json" {
        fs::write(path, serde_json::to_string_pretty(recovered)?)?;
    } else {
        let mut wtr = csv::Writer::from_path(path)?;
        wtr.write_record(&["algorithm", "hash", "plaintext"])?;
        for r in recovered { wtr.write_record(&[&r.algo, &r.hash, &r.plaintext])?; }
        wtr.flush()?;
    }
    Ok(())
}
