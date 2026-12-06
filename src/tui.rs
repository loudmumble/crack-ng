use crate::state::{CrackState, ExportRecord};
use crate::session::get_session_dir;
use crate::export::export_results;
use ratatui::{
    widgets::{Block, Borders, Paragraph, List, ListItem, Clear, BorderType, Table, Row, Tabs, Wrap},
    layout::{Layout, Constraint, Direction, Rect, Alignment},
    style::{Style, Color, Modifier},
    text::{Span, Line},
    Frame,
};
use crossterm::{
    event::{self, Event, KeyCode, KeyModifiers},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use anyhow::Result;
use std::{fs, path::PathBuf};
use chrono::Local;

fn format_hash_with_accounts(r: &ExportRecord) -> String {
    if r.accounts.is_empty() {
        r.hash.clone()
    } else if r.accounts.len() == 1 {
        format!("{} ({})", r.hash, r.accounts[0])
    } else {
        format!("{} ({} accts: {})", r.hash, r.accounts.len(), r.accounts[0])
    }
}

fn record_matches_query(r: &ExportRecord, query_lower: &str) -> bool {
    r.hash.to_lowercase().contains(query_lower)
        || r.plaintext.to_lowercase().contains(query_lower)
        || r.algo.to_lowercase().contains(query_lower)
        || r.accounts.iter().any(|a| a.to_lowercase().contains(query_lower))
}

fn format_duration_short(secs: i64) -> String {
    if secs < 60 {
        format!("{}s ", secs)
    } else if secs < 3600 {
        format!("{}m{}s ", secs / 60, secs % 60)
    } else {
        format!("{}h{}m ", secs / 3600, (secs % 3600) / 60)
    }
}

pub fn centered_rect(percent_x: u16, percent_y: u16, r: Rect) -> Rect {
    let popup_layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage((100 - percent_y) / 2), Constraint::Percentage(percent_y), Constraint::Percentage((100 - percent_y) / 2)].as_ref())
        .split(r);
    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage((100 - percent_x) / 2), Constraint::Percentage(percent_x), Constraint::Percentage((100 - percent_x) / 2)].as_ref())
        .split(popup_layout[1])[1]
}

pub fn draw_main_ui(f: &mut Frame, s: &CrackState, session_name: &Option<String>) {
    let size = f.size();
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Min(10), Constraint::Length(1)].as_ref())
        .split(size);

    let session_txt = if let Some(sn) = session_name { format!(" [Session: {}] ", sn) } else { " [Ephemeral Session] ".to_string() };
    let titles = [" [1] Dashboard ", " [2] Jobs ", " [3] Recovered ", " [4] Report ", " [5] Strategy "];
    let tabs = Tabs::new(titles.iter().cloned().map(Line::from).collect::<Vec<_>>())
        .select(s.active_tab)
        .block(Block::default().borders(Borders::ALL).border_type(BorderType::Rounded).title(format!(" crack-ng v{}{} ", env!("CARGO_PKG_VERSION"), session_txt)).title_alignment(Alignment::Center))
        .highlight_style(Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD))
        .divider(Span::raw("|"));
    f.render_widget(tabs, chunks[0]);

    match s.active_tab {
        0 => {
            let dash_chunks = Layout::default().direction(Direction::Horizontal).constraints([Constraint::Percentage(70), Constraint::Percentage(30)].as_ref()).split(chunks[1]);

            let log_skip = s.tab_scroll[0].min(s.log.len().saturating_sub(1));
            let log_lines: Vec<ListItem> = s.log.iter().rev().skip(log_skip).map(|l| {
                if l.contains("Error") || l.contains("Warning") || l.contains("[!]") { ListItem::new(l.clone()).style(Style::default().fg(Color::Red)) }
                else if l.starts_with("[+]") { ListItem::new(l.clone()).style(Style::default().fg(Color::Green)) }
                else { ListItem::new(l.clone()).style(Style::default().fg(Color::DarkGray)) }
            }).collect();
            let log_list = List::new(log_lines).block(Block::default().title(" Event Stream ").borders(Borders::ALL).border_type(BorderType::Rounded));
            f.render_widget(log_list, dash_chunks[0]);

            let status_color = if s.overall_status == "Finished" { Color::Green } else if s.is_paused { Color::Yellow } else { Color::Cyan };
            let mut active_job_txt = vec![Line::from(vec![Span::styled("Overall Status: ", Style::default().fg(Color::DarkGray)), Span::styled(&s.overall_status, Style::default().fg(status_color))])];

            let uptime = if let Some(start) = s.start_time {
                let end = s.end_time.unwrap_or_else(|| Local::now().timestamp());
                let diff = end - start;
                format!("{:02}:{:02}:{:02}", diff / 3600, (diff % 3600) / 60, diff % 60)
            } else { "00:00:00".to_string() };
            active_job_txt.push(Line::from(vec![Span::styled("Uptime:         ", Style::default().fg(Color::DarkGray)), Span::raw(uptime)]));
            active_job_txt.push(Line::from(""));

            if let Some(idx) = s.active_job_idx {
                if let Some(j) = s.jobs.get(idx) {
                    active_job_txt.push(Line::from(vec![Span::styled("Active Algo: ", Style::default().fg(Color::DarkGray)), Span::styled(&j.algo_name, Style::default().fg(Color::Magenta))]));
                    active_job_txt.push(Line::from(vec![Span::styled("Engine:      ", Style::default().fg(Color::DarkGray)), Span::styled(&j.engine_used, Style::default().fg(Color::LightBlue))]));
                    active_job_txt.push(Line::from(vec![Span::styled("Job Status:  ", Style::default().fg(Color::DarkGray)), Span::styled(&j.status, Style::default().fg(Color::Yellow))]));
                    active_job_txt.push(Line::from(vec![Span::styled("Speed:       ", Style::default().fg(Color::DarkGray)), Span::raw(&j.speed)]));
                    if j.eta != "-" {
                        active_job_txt.push(Line::from(vec![Span::styled("ETA:         ", Style::default().fg(Color::DarkGray)), Span::raw(&j.eta)]));
                    }

                    let pct = if j.total_hashes > 0 { (j.cracked as f64 / j.total_hashes as f64) * 100.0 } else { 0.0 };
                    active_job_txt.push(Line::from(vec![Span::styled("Job Cracked: ", Style::default().fg(Color::DarkGray)), Span::raw(format!("{}/{} ({:.1}%)", j.cracked, j.total_hashes, pct))]));
                    active_job_txt.push(Line::from(vec![Span::styled("Temp File:   ", Style::default().fg(Color::DarkGray)), Span::raw(&j.hash_file_path)]));
                } else {
                    active_job_txt.push(Line::from("No active job running."));
                }
            } else {
                active_job_txt.push(Line::from("No active job running."));
            }
            if let Some(stage) = &s.cascade_stage {
                active_job_txt.push(Line::from(""));
                active_job_txt.push(Line::from(vec![Span::styled("Cascade:     ", Style::default().fg(Color::DarkGray)), Span::styled(stage, Style::default().fg(Color::Magenta))]));
            }
            active_job_txt.push(Line::from(""));
            active_job_txt.push(Line::from(vec![Span::styled("Global Recovered: ", Style::default().fg(Color::Green).add_modifier(Modifier::BOLD)), Span::styled(format!("{}", s.recovered.len()), Style::default().fg(Color::Green))]));

            let stats = Paragraph::new(active_job_txt).block(Block::default().title(" Telemetry ").borders(Borders::ALL).border_type(BorderType::Rounded));
            f.render_widget(stats, dash_chunks[1]);
        },
        1 => {
            let job_skip = s.tab_scroll[1].min(s.jobs.len().saturating_sub(1));
            let rows: Vec<Row> = s.jobs.iter().skip(job_skip).map(|j| {
                let pct = if j.total_hashes > 0 { (j.cracked as f64 / j.total_hashes as f64) * 100.0 } else { 0.0 };
                let style = if j.status == "Cracking" || j.status.starts_with("Cascade:") {
                    Style::default().fg(Color::Yellow)
                } else if j.status == "Complete" {
                    Style::default().fg(Color::Green)
                } else if j.status == "Exhausted" || j.status.contains("Skipped") {
                    Style::default().fg(Color::DarkGray)
                } else {
                    Style::default()
                };
                Row::new(vec![
                    j.algo_name.clone(),
                    j.engine_used.clone(),
                    j.total_hashes.to_string(),
                    format!("{:.1}%", pct),
                    j.status.clone(),
                    j.speed.clone(),
                    j.eta.clone(),
                ]).style(style)
            }).collect();
            let widths = [Constraint::Percentage(22), Constraint::Percentage(13), Constraint::Percentage(10), Constraint::Percentage(10), Constraint::Percentage(15), Constraint::Percentage(17), Constraint::Percentage(13)];
            let table = Table::new(rows, widths)
                .header(Row::new(vec!["Algorithm", "Engine", "Hashes", "Cracked", "Status", "Speed", "ETA"]).style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)))
                .block(Block::default().title(format!(" Batch Queue ({} Jobs) ", s.jobs.len())).borders(Borders::ALL).border_type(BorderType::Rounded));
            f.render_widget(table, chunks[1]);
        },
        2 => {
            let content_area = if s.search_active || !s.search_query.is_empty() {
                let split = Layout::default()
                    .direction(Direction::Vertical)
                    .constraints([Constraint::Length(3), Constraint::Min(5)].as_ref())
                    .split(chunks[1]);
                let cursor_char = if s.search_active { "_" } else { "" };
                let search_bar = Paragraph::new(format!(" /{}{}", s.search_query, cursor_char))
                    .block(Block::default().title(" Search (Esc to clear) ").borders(Borders::ALL).border_type(BorderType::Rounded))
                    .style(Style::default().fg(if s.search_active { Color::Yellow } else { Color::DarkGray }));
                f.render_widget(search_bar, split[0]);
                split[1]
            } else {
                chunks[1]
            };

            // Newest first: iterate in reverse
            let filtered: Vec<&ExportRecord> = s.recovered.iter().rev().filter(|r| {
                if s.search_query.is_empty() {
                    return true;
                }
                let q = s.search_query.to_lowercase();
                record_matches_query(r, &q)
            }).collect();

            let max_visible = (content_area.height as usize).saturating_sub(4).max(1);
            let rec_skip = s.tab_scroll[2].min(filtered.len().saturating_sub(1));
            let rows: Vec<Row> = filtered.iter().skip(rec_skip).take(max_visible).map(|r| {
                Row::new(vec![r.timestamp.clone(), r.algo.clone(), format_hash_with_accounts(r), r.plaintext.clone()]).style(Style::default().fg(Color::Green))
            }).collect();
            let title = if s.search_query.is_empty() {
                format!(" Recovered Database ({}) -- newest first ", s.recovered.len())
            } else {
                format!(" Recovered Database ({}/{} matched) ", filtered.len(), s.recovered.len())
            };
            let widths = [Constraint::Percentage(15), Constraint::Percentage(15), Constraint::Percentage(35), Constraint::Percentage(35)];
            let table = Table::new(rows, widths)
                .header(Row::new(vec!["Timestamp", "Algorithm", "Hash", "Plaintext"]).style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)))
                .block(Block::default().title(title).borders(Borders::ALL).border_type(BorderType::Rounded));
            f.render_widget(table, content_area);
        },
        3 => {
            let text = if let Some((_, cached)) = &s.cached_report_text {
                let mut t = cached.clone();
                if s.overall_status != "Finished" {
                    let status_label = if let Some(stage) = &s.cascade_stage {
                        format!("[Cascade running: {}]", stage)
                    } else {
                        format!("[Status: {}]", s.overall_status)
                    };
                    t.insert_str(0, &format!("{}\n\n", status_label));
                }
                t
            } else {
                "Waiting for data...".to_string()
            };
            let report_scroll = s.tab_scroll[3].min(u16::MAX as usize) as u16;
            let paragraph = Paragraph::new(text)
                .block(Block::default().title(" Post-Crack Analysis (Up/Down to scroll) ").borders(Borders::ALL).border_type(BorderType::Rounded))
                .style(Style::default().fg(Color::White))
                .scroll((report_scroll, 0));
            f.render_widget(paragraph, chunks[1]);
        },
        4 => {
            if s.cascade_plan.is_empty() {
                let msg = Paragraph::new(vec![
                    Line::from(""),
                    Line::from(Span::styled("  No cascade strategy active.", Style::default().fg(Color::DarkGray))),
                    Line::from(""),
                    Line::from("  Use --cascade to enable the smart multi-stage attack pipeline:"),
                    Line::from(Span::styled("    crack-ng hashes.txt --cascade", Style::default().fg(Color::Cyan))),
                    Line::from(""),
                    Line::from("  The cascade automatically sequences: potfile recovery, wordlist attacks"),
                    Line::from("  with rules, mask patterns derived from cracked passwords, and finally"),
                    Line::from("  incremental brute force -- skipping stages when all hashes are cracked."),
                ])
                    .block(Block::default().title(" Cascade Strategy ").borders(Borders::ALL).border_type(BorderType::Rounded));
                f.render_widget(msg, chunks[1]);
            } else {
                let current_stage_num = s.cascade_stage.as_ref()
                    .and_then(|cs| cs.split('/').next())
                    .and_then(|s| s.trim_start_matches("Stage ").parse::<usize>().ok());

                // Get attack progress and compute stage-level ETA
                let (attacks_done, attacks_total, last_completion_ts) = s.stage_attack_progress;
                let current_attack_eta = s.active_job_idx
                    .and_then(|idx| s.jobs.get(idx))
                    .map(|j| j.eta_seconds)
                    .unwrap_or(0);

                let strat_skip = s.tab_scroll[4].min(s.cascade_plan.len().saturating_sub(1));
                let rows: Vec<Row> = s.cascade_plan.iter().enumerate().skip(strat_skip).map(|(i, entry)| {
                    let is_current = current_stage_num.is_some_and(|n| n == i + 1);
                    let is_done = current_stage_num.is_some_and(|n| i + 1 < n)
                        || (s.overall_status == "Finished" && i < s.cascade_plan.len());
                    let indicator = if is_current && s.overall_status != "Finished" {
                        "> "
                    } else {
                        "  "
                    };

                    // Build timing suffix
                    let timing = if let Some((start, end)) = s.stage_times.get(i) {
                        if *start > 0 {
                            if let Some(end_ts) = end {
                                // Completed stage: show elapsed
                                let elapsed = end_ts - start;
                                format!("  ({})", format_duration_short(elapsed))
                            } else if is_current && s.overall_status != "Finished" {
                                let elapsed = Local::now().timestamp() - start;
                                let progress_str = if attacks_total > 0 {
                                    format!(" [{}/{}]", attacks_done + 1, attacks_total)
                                } else {
                                    String::new()
                                };
                                // Stage ETA: current attack ETA (from hashcat) + avg * future attacks
                                let stage_eta = if current_attack_eta > 0 {
                                    // Have real ETA from hashcat for current attack
                                    let future_eta = if attacks_done > 0 && last_completion_ts > *start {
                                        let avg = (last_completion_ts - start) as f64 / attacks_done as f64;
                                        let future = attacks_total.saturating_sub(attacks_done + 1);
                                        (avg * future as f64) as i64
                                    } else { 0 };
                                    let total_remaining = current_attack_eta + future_eta;
                                    format!(", ~{}left", format_duration_short(total_remaining))
                                } else if attacks_total > 0 {
                                    ", calculating...".to_string()
                                } else {
                                    String::new()
                                };
                                format!("  ({}elapsed{}{})", format_duration_short(elapsed), progress_str, stage_eta)
                            } else {
                                String::new()
                            }
                        } else {
                            String::new()
                        }
                    } else {
                        String::new()
                    };

                    let style = if s.overall_status == "Finished" {
                        Style::default().fg(Color::Green)
                    } else if is_current {
                        Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)
                    } else if is_done {
                        Style::default().fg(Color::DarkGray)
                    } else {
                        Style::default().fg(Color::White)
                    };
                    Row::new(vec![format!("{}{}{}", indicator, entry, timing)]).style(style)
                }).collect();
                let widths = [Constraint::Percentage(100)];
                let title = format!(" Cascade Strategy ({} stages) ", s.cascade_plan.len());
                let table = Table::new(rows, widths)
                    .header(Row::new(vec!["  Attack Plan"]).style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)))
                    .block(Block::default().title(title).borders(Borders::ALL).border_type(BorderType::Rounded));
                f.render_widget(table, chunks[1]);
            }
        },
        _ => {}
    }

    let footer = Paragraph::new(" [1-5/Tab] Tabs | [Up/Dn/PgUp/PgDn] Scroll | [P] Pause | [S] Skip | [/] Search | [E] Export | [?] Help | [Q] Quit ")
        .style(Style::default().fg(Color::DarkGray)).alignment(Alignment::Center);
    f.render_widget(footer, chunks[2]);

    if s.show_help {
        let area = centered_rect(72, 75, size);
        f.render_widget(Clear, area);
        let help = Paragraph::new(vec![
            Line::from(Span::styled("Keyboard Shortcuts", Style::default().add_modifier(Modifier::BOLD))),
            Line::from(""),
            Line::from("Q / Ctrl+C       : Gracefully terminate & exit"),
            Line::from("1-5 / Tab / S-Tab: Switch interface tabs"),
            Line::from("Up/Dn/PgUp/PgDn  : Scroll active tab (Home resets to top)"),
            Line::from("/                : Search recovered hashes & accounts (Tab 3)"),
            Line::from("P                : Pause / Resume cracking (between attacks)"),
            Line::from("S                : Skip current cascade stage immediately"),
            Line::from("E                : Export recovered hashes (--export path or CSV)"),
            Line::from("? / Esc          : Toggle / close this help menu"),
            Line::from(""),
            Line::from(Span::styled("CLI Features", Style::default().add_modifier(Modifier::BOLD))),
            Line::from("--identify / --show : Identify hash types or dump potfile+session hits"),
            Line::from("--cascade           : Smart attack cascade (wordlist -> rules -> masks -> brute)"),
            Line::from("--rules / --mask    : Engine-agnostic rule file or mask attack"),
            Line::from("--stage-timeout <N> : Cap runtime (secs) per attack / cascade stage"),
            Line::from("--session / --resume: Save & resume with native engine checkpoints"),
            Line::from("--mode <id>         : Override ambiguous hex & unknown hash modes"),
            Line::from("--format <type>     : auto, ntds, shadow, kerberoast, asrep, responder"),
            Line::from("--export / --report : Private (0600) CSV/JSON export & HTML audit report"),
        ])
        .wrap(Wrap { trim: false })
        .block(Block::default().title(" Help & Operations (Esc/? to close) ").borders(Borders::ALL).border_type(BorderType::Double).style(Style::default().fg(Color::Yellow)));
        f.render_widget(help, area);
    }
}

pub struct SessionInfo {
    pub name: String,
    pub jobs: usize,
    pub recovered: usize,
    pub algos: String,
    pub records: Vec<ExportRecord>,
}

pub struct DbViewerView<'a> {
    pub active_tab: usize,
    pub session_idx: usize,
    pub selected_session_idx: Option<usize>,
    pub recovered_scroll: usize,
    pub show_help: bool,
    pub search_query: &'a str,
    pub search_active: bool,
    pub status_msg: Option<&'a str>,
    pub has_hashcat: bool,
    pub hashcat_path: &'a str,
    pub has_john: bool,
    pub john_path: &'a str,
    pub gpu_info: &'a str,
    pub sessions: &'a [SessionInfo],
    pub active_records: &'a [ExportRecord],
    pub total_recovered: usize,
}

pub fn draw_db_viewer_ui(f: &mut Frame, v: &DbViewerView<'_>) {
    let size = f.size();
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Min(10), Constraint::Length(1)].as_ref())
        .split(size);

    let tab_titles = [
        " [1] Home ".to_string(),
        format!(" [2] Sessions ({}) ", v.sessions.len()),
        format!(" [3] Recovered ({}) ", v.total_recovered),
    ];
    let tabs = Tabs::new(tab_titles.iter().cloned().map(Line::from).collect::<Vec<_>>())
        .select(v.active_tab)
        .block(Block::default().borders(Borders::ALL).border_type(BorderType::Rounded)
            .title(format!(" crack-ng v{} -- Hash Cracking Orchestrator", env!("CARGO_PKG_VERSION")))
            .title_alignment(Alignment::Center))
        .highlight_style(Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD))
        .divider(Span::raw("|"));
    f.render_widget(tabs, chunks[0]);

    match v.active_tab {
        0 => {
            let home_chunks = Layout::default()
                .direction(Direction::Horizontal)
                .constraints([Constraint::Percentage(50), Constraint::Percentage(50)].as_ref())
                .split(chunks[1]);

            let mut status_lines = vec![
                Line::from(Span::styled("  System Status", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD))),
                Line::from(""),
            ];

            let hc_style = if v.has_hashcat { Style::default().fg(Color::Green) } else { Style::default().fg(Color::Red) };
            status_lines.push(Line::from(vec![
                Span::styled("  Hashcat:  ", Style::default().fg(Color::DarkGray)),
                Span::styled(if v.has_hashcat { "Available" } else { "NOT FOUND" }, hc_style),
                Span::styled(format!("  {}", v.hashcat_path), Style::default().fg(Color::DarkGray)),
            ]));

            let jtr_style = if v.has_john { Style::default().fg(Color::Green) } else { Style::default().fg(Color::DarkGray) };
            status_lines.push(Line::from(vec![
                Span::styled("  John:     ", Style::default().fg(Color::DarkGray)),
                Span::styled(if v.has_john { "Available" } else { "Not found" }, jtr_style),
                Span::styled(format!("  {}", v.john_path), Style::default().fg(Color::DarkGray)),
            ]));

            status_lines.push(Line::from(vec![
                Span::styled("  GPU:      ", Style::default().fg(Color::DarkGray)),
                Span::styled(v.gpu_info, Style::default().fg(if v.gpu_info.contains("No GPU") { Color::DarkGray } else { Color::Cyan })),
            ]));

            status_lines.push(Line::from(""));
            status_lines.push(Line::from(vec![
                Span::styled("  Sessions: ", Style::default().fg(Color::DarkGray)),
                Span::raw(format!("{}", v.sessions.len())),
            ]));
            status_lines.push(Line::from(vec![
                Span::styled("  Cracked:  ", Style::default().fg(Color::DarkGray)),
                Span::styled(format!("{}", v.total_recovered), Style::default().fg(if v.total_recovered > 0 { Color::Green } else { Color::DarkGray })),
            ]));

            let status_panel = Paragraph::new(status_lines)
                .block(Block::default().borders(Borders::ALL).border_type(BorderType::Rounded));
            f.render_widget(status_panel, home_chunks[0]);

            let quickstart = vec![
                Line::from(Span::styled("  Quick Start", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD))),
                Line::from(""),
                Line::from(vec![Span::styled("  Crack a file:", Style::default().fg(Color::DarkGray))]),
                Line::from(Span::styled("    crack-ng hashes.txt rockyou.txt", Style::default().fg(Color::Cyan))),
                Line::from(""),
                Line::from(vec![Span::styled("  Identify / Show:", Style::default().fg(Color::DarkGray))]),
                Line::from(Span::styled("    crack-ng --identify hashes.txt", Style::default().fg(Color::Cyan))),
                Line::from(Span::styled("    crack-ng --show hashes.txt", Style::default().fg(Color::Cyan))),
                Line::from(""),
                Line::from(vec![Span::styled("  Smart cascade:", Style::default().fg(Color::DarkGray))]),
                Line::from(Span::styled("    crack-ng hashes.txt --cascade --stage-timeout 300", Style::default().fg(Color::Cyan))),
                Line::from(""),
                Line::from(vec![Span::styled("  Resume session:", Style::default().fg(Color::DarkGray))]),
                Line::from(Span::styled("    crack-ng --resume <name>", Style::default().fg(Color::Cyan))),
            ];
            let qs_panel = Paragraph::new(quickstart)
                .block(Block::default().borders(Borders::ALL).border_type(BorderType::Rounded));
            f.render_widget(qs_panel, home_chunks[1]);
        }
        1 => {
            if v.sessions.is_empty() {
                let empty = Paragraph::new(vec![
                    Line::from(""),
                    Line::from(Span::styled("  No saved sessions.", Style::default().fg(Color::DarkGray))),
                    Line::from(""),
                    Line::from("  Run a crack with --session <name> to save one."),
                ]).block(Block::default().title(" Sessions ").borders(Borders::ALL).border_type(BorderType::Rounded));
                f.render_widget(empty, chunks[1]);
            } else {
                let rows: Vec<Row> = v.sessions.iter().enumerate().map(|(i, s)| {
                    let style = if i == v.session_idx {
                        Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)
                    } else {
                        Style::default().fg(Color::White)
                    };
                    let indicator = if i == v.session_idx { "> " } else { "  " };
                    Row::new(vec![
                        format!("{}{}", indicator, s.name),
                        format!("{}", s.jobs),
                        format!("{}", s.recovered),
                        s.algos.clone(),
                    ]).style(style)
                }).collect();
                let widths = [Constraint::Percentage(30), Constraint::Percentage(10), Constraint::Percentage(15), Constraint::Percentage(45)];
                let table = Table::new(rows, widths)
                    .header(Row::new(vec!["  Session", "Jobs", "Recovered", "Algorithms"])
                        .style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)))
                    .block(Block::default()
                        .title(format!(" Sessions ({}) -- Up/Down to navigate, Enter to view ", v.sessions.len()))
                        .borders(Borders::ALL).border_type(BorderType::Rounded));
                f.render_widget(table, chunks[1]);
            }
        }
        2 => {
            let content_area = if v.search_active || !v.search_query.is_empty() {
                let split = Layout::default()
                    .direction(Direction::Vertical)
                    .constraints([Constraint::Length(3), Constraint::Min(5)].as_ref())
                    .split(chunks[1]);
                let cursor_char = if v.search_active { "_" } else { "" };
                let search_bar = Paragraph::new(format!(" /{}{}", v.search_query, cursor_char))
                    .block(Block::default().title(" Search (Esc to clear) ").borders(Borders::ALL).border_type(BorderType::Rounded))
                    .style(Style::default().fg(if v.search_active { Color::Yellow } else { Color::DarkGray }));
                f.render_widget(search_bar, split[0]);
                split[1]
            } else {
                chunks[1]
            };

            let filtered: Vec<&ExportRecord> = v.active_records.iter().rev().filter(|r| {
                if v.search_query.is_empty() {
                    return true;
                }
                let q = v.search_query.to_lowercase();
                record_matches_query(r, &q)
            }).collect();

            let page_height = (content_area.height as usize).saturating_sub(4);
            let visible_start = v.recovered_scroll.min(filtered.len().saturating_sub(1));
            let visible_end = (visible_start + page_height).min(filtered.len());
            let rows: Vec<Row> = filtered[visible_start..visible_end].iter().map(|r| {
                Row::new(vec![r.timestamp.clone(), r.algo.clone(), format_hash_with_accounts(r), r.plaintext.clone()])
                    .style(Style::default().fg(Color::Green))
            }).collect();
            let scope_label = v.selected_session_idx
                .and_then(|idx| v.sessions.get(idx))
                .map(|s| format!("Session '{}'", s.name))
                .unwrap_or_else(|| "Recovered Credentials".to_string());
            let title = if v.search_query.is_empty() {
                if v.selected_session_idx.is_some() {
                    format!(" {} ({}) -- Esc to show all ", scope_label, v.active_records.len())
                } else {
                    format!(" {} ({} unique) -- newest first ", scope_label, v.total_recovered)
                }
            } else {
                format!(" {} ({}/{} matched) ", scope_label, filtered.len(), v.active_records.len())
            };
            let widths = [Constraint::Percentage(15), Constraint::Percentage(15), Constraint::Percentage(35), Constraint::Percentage(35)];
            let table = Table::new(rows, widths)
                .header(Row::new(vec!["Timestamp", "Algorithm", "Hash", "Plaintext"])
                    .style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)))
                .block(Block::default()
                    .title(title)
                    .borders(Borders::ALL).border_type(BorderType::Rounded));
            f.render_widget(table, content_area);
        }
        _ => {}
    }

    let footer_text = if let Some(msg) = v.status_msg {
        msg.to_string()
    } else {
        " [1-3/Tab/S-Tab] Tabs | [/] Search | [Up/Down] Navigate | [Enter] View Session | [E] Export | [?] Help | [Q] Quit ".to_string()
    };
    let footer_style = if v.status_msg.is_some() {
        Style::default().fg(Color::Green)
    } else {
        Style::default().fg(Color::DarkGray)
    };
    let footer = Paragraph::new(footer_text).style(footer_style).alignment(Alignment::Center);
    f.render_widget(footer, chunks[2]);

    if v.show_help {
        let area = centered_rect(72, 75, size);
        f.render_widget(Clear, area);
        let help = Paragraph::new(vec![
            Line::from(Span::styled("Keyboard Shortcuts", Style::default().add_modifier(Modifier::BOLD))),
            Line::from(""),
            Line::from("1-3        : Switch tabs (Home / Sessions / Recovered)"),
            Line::from("Tab/S-Tab  : Cycle tabs forward/backward"),
            Line::from("Enter      : Open selected session's credentials (Sessions tab)"),
            Line::from("/          : Search recovered hashes & accounts (Recovered tab)"),
            Line::from("Up / Down  : Navigate session list or scroll recovered"),
            Line::from("PgUp/PgDn  : Scroll recovered by page"),
            Line::from("E          : Export recovered (--export path or crack-ng-export.csv)"),
            Line::from("Q / Esc    : Clear filter/session view, or Exit"),
            Line::from("?          : Toggle this help"),
            Line::from(""),
            Line::from(Span::styled("To start cracking, run:", Style::default().fg(Color::Yellow))),
            Line::from("  crack-ng <hash_file> <wordlist>"),
            Line::from("  crack-ng <hash_file> --cascade --stage-timeout 300"),
            Line::from("  crack-ng --show <hash_file>"),
            Line::from("  crack-ng --resume <session_name>"),
        ])
        .wrap(Wrap { trim: false })
        .block(Block::default().title(" Help (any key to close) ").borders(Borders::ALL).border_type(BorderType::Double)
            .style(Style::default().fg(Color::Yellow)));
        f.render_widget(help, area);
    }
}

fn detect_tool(name: &str) -> (bool, String) {
    // John the Ripper does not support `--version` (exits 1); use `--list=build-info`.
    let probe_arg = if name == "john" {
        "--list=build-info"
    } else {
        "--version"
    };
    match std::process::Command::new(name)
        .arg(probe_arg)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
    {
        Ok(s) if s.success() => {
            let path = std::process::Command::new("which")
                .arg(name)
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                .unwrap_or_else(|| name.to_string());
            (true, path)
        }
        _ => (false, "not found".to_string()),
    }
}

fn detect_gpu() -> String {
    let hw = crate::engine::detect_hardware();
    if hw.has_gpu {
        if hw.gpu_memory_mb > 0 {
            format!("{} ({} MB)", hw.gpu_name, hw.gpu_memory_mb)
        } else {
            hw.gpu_name
        }
    } else {
        "No GPU detected (CPU mode)".to_string()
    }
}

fn load_sessions() -> Vec<SessionInfo> {
    let session_dir = get_session_dir();
    let mut sessions = Vec::new();
    if let Ok(entries) = fs::read_dir(&session_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            let json_path = if p.is_dir() {
                let candidate = p.join("session.json");
                if candidate.exists() { candidate } else { continue }
            } else if p.extension().unwrap_or_default() == "json" {
                p.clone()
            } else {
                continue
            };
            if let Ok(json) = fs::read_to_string(&json_path) {
                if let Ok(state) = serde_json::from_str::<CrackState>(&json) {
                    let name = if p.is_dir() {
                        p.file_name().unwrap_or_default().to_string_lossy().to_string()
                    } else {
                        p.file_stem().unwrap_or_default().to_string_lossy().to_string()
                    };
                    let algos: Vec<String> = state.jobs.iter().map(|j| j.algo_name.clone()).collect();
                    sessions.push(SessionInfo {
                        name,
                        jobs: state.jobs.len(),
                        recovered: state.recovered.len(),
                        algos: if algos.is_empty() { "-".into() } else { algos.join(", ") },
                        records: state.recovered,
                    });
                }
            }
        }
    }
    sessions
}

pub fn load_all_recovered() -> Vec<ExportRecord> {
    let mut all: Vec<ExportRecord> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let session_dir = get_session_dir();
    if let Ok(entries) = fs::read_dir(&session_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            let json_path = if p.is_dir() {
                let candidate = p.join("session.json");
                if candidate.exists() { candidate } else { continue }
            } else if p.extension().unwrap_or_default() == "json" {
                p.clone()
            } else {
                continue
            };
            if let Ok(json) = fs::read_to_string(&json_path) {
                if let Ok(state) = serde_json::from_str::<CrackState>(&json) {
                    for r in state.recovered {
                        if seen.insert(r.hash.clone()) {
                            all.push(r);
                        }
                    }
                }
            }
        }
    }
    all
}

pub async fn run_db_viewer(no_tui: bool, export_path: &Option<PathBuf>) -> Result<()> {
    let all_recovered = load_all_recovered();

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

    let (has_hashcat, hashcat_path) = detect_tool("hashcat");
    let (has_john, john_path) = detect_tool("john");
    let gpu_info = detect_gpu();
    let sessions = load_sessions();

    let total_recovered = all_recovered.len();

    // Install panic hook to restore terminal on crash
    let original_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = disable_raw_mode();
        let _ = execute!(std::io::stdout(), LeaveAlternateScreen);
        original_hook(info);
    }));

    enable_raw_mode()?;

    struct TermGuard(bool);
    impl Drop for TermGuard {
        fn drop(&mut self) {
            if !self.0 {
                let _ = disable_raw_mode();
                let _ = execute!(std::io::stdout(), LeaveAlternateScreen);
            }
        }
    }
    let mut _term_guard = TermGuard(false);

    let mut stdout = std::io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = ratatui::backend::CrosstermBackend::new(stdout);
    let mut terminal = ratatui::Terminal::new(backend)?;

    let mut active_tab: usize = 0; // 0=Home, 1=Sessions, 2=Recovered
    let mut session_idx: usize = 0;
    let mut selected_session_idx: Option<usize> = None;
    let mut recovered_scroll: usize = 0;
    let mut show_help = false;
    let mut search_query = String::new();
    let mut status_msg: Option<String> = None;
    let mut search_active = false;

    loop {
        let active_records: &[ExportRecord] = selected_session_idx
            .and_then(|idx| sessions.get(idx))
            .map(|s| s.records.as_slice())
            .unwrap_or(&all_recovered);
        let filtered_count = active_records
            .iter()
            .filter(|r| {
                if search_query.is_empty() {
                    return true;
                }
                let q = search_query.to_lowercase();
                record_matches_query(r, &q)
            })
            .count();

        let view = DbViewerView {
            active_tab,
            session_idx,
            selected_session_idx,
            recovered_scroll,
            show_help,
            search_query: &search_query,
            search_active,
            status_msg: status_msg.as_deref(),
            has_hashcat,
            hashcat_path: &hashcat_path,
            has_john,
            john_path: &john_path,
            gpu_info: &gpu_info,
            sessions: &sessions,
            active_records,
            total_recovered,
        };
        terminal.draw(|f| draw_db_viewer_ui(f, &view))?;

        if event::poll(std::time::Duration::from_millis(150))? {
            if let Event::Key(key) = event::read()? {
                // Clear status message on any keypress
                status_msg = None;

                if show_help {
                    show_help = false;
                    continue;
                }

                // Search input mode
                if search_active {
                    match key.code {
                        KeyCode::Esc => {
                            search_active = false;
                            search_query.clear();
                            recovered_scroll = 0;
                        }
                        KeyCode::Enter => {
                            search_active = false;
                        }
                        KeyCode::Backspace => {
                            search_query.pop();
                            recovered_scroll = 0;
                        }
                        KeyCode::Char(c) => {
                            search_query.push(c);
                            recovered_scroll = 0;
                        }
                        _ => {}
                    }
                    continue;
                }

                match key.code {
                    KeyCode::Char('q') => break,
                    KeyCode::Esc => {
                        if !search_query.is_empty() {
                            search_query.clear();
                            recovered_scroll = 0;
                        } else if selected_session_idx.is_some() {
                            selected_session_idx = None;
                            recovered_scroll = 0;
                        } else {
                            break;
                        }
                    }
                    KeyCode::Enter if active_tab == 1 && !sessions.is_empty() => {
                        selected_session_idx = Some(session_idx);
                        search_query.clear();
                        recovered_scroll = 0;
                        active_tab = 2;
                    }
                    KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => break,
                    KeyCode::Char('?') => show_help = !show_help,
                    KeyCode::Tab => {
                        active_tab = if active_tab >= 2 { 0 } else { active_tab + 1 };
                    }
                    KeyCode::BackTab => {
                        active_tab = if active_tab == 0 { 2 } else { active_tab - 1 };
                    }
                    KeyCode::Char('/') if active_tab == 2 => {
                        search_active = true;
                        search_query.clear();
                        recovered_scroll = 0;
                    }
                    KeyCode::Char('1') => active_tab = 0,
                    KeyCode::Char('2') => active_tab = 1,
                    KeyCode::Char('3') => active_tab = 2,
                    KeyCode::Char('e') | KeyCode::Char('E') => {
                        let path = export_path
                            .clone()
                            .unwrap_or_else(|| PathBuf::from("crack-ng-export.csv"));
                        match export_results(&path, active_records) {
                            Ok(_) => status_msg = Some(format!(" [+] Exported {} hashes to {} ", active_records.len(), path.display())),
                            Err(e) => status_msg = Some(format!(" [!] Export failed: {} ", e)),
                        }
                    }
                    KeyCode::Up => {
                        if active_tab == 1 && session_idx > 0 { session_idx -= 1; }
                        if active_tab == 2 && recovered_scroll > 0 { recovered_scroll -= 1; }
                    }
                    KeyCode::Down => {
                        if active_tab == 1 && !sessions.is_empty() && session_idx < sessions.len() - 1 { session_idx += 1; }
                        if active_tab == 2 && recovered_scroll + 1 < filtered_count { recovered_scroll += 1; }
                    }
                    KeyCode::PageUp if active_tab == 2 => {
                        recovered_scroll = recovered_scroll.saturating_sub(20);
                    }
                    KeyCode::PageDown if active_tab == 2 => {
                        recovered_scroll = (recovered_scroll + 20).min(filtered_count.saturating_sub(1));
                    }
                    _ => {}
                }
            }
        }
    }

    _term_guard.0 = true;
    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;

    if let Some(path) = export_path {
        export_results(path, &all_recovered)?;
        println!("[+] Exported {} hashes to {}", all_recovered.len(), path.display());
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::Job;
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;

    #[test]
    fn test_draw_main_ui_all_tabs_and_help_overlay() {
        let mut st = CrackState {
            overall_status: "Cascade Running".into(),
            start_time: Some(1_700_000_000),
            cascade_stage: Some("Stage 1/3: Potfile lookup".into()),
            cascade_plan: vec![
                "Stage 1: Potfile recovery".into(),
                "Stage 2: Wordlist".into(),
            ],
            cached_report_text: Some((1, "Total Hashes: 1\nCracked: 1".into())),
            ..Default::default()
        };
        st.jobs.push(Job {
            id: 0,
            algo_name: "MD5".into(),
            hashcat_mode: Some("0".into()),
            jtr_format: Some("raw-md5".into()),
            hash_file_path: "/tmp/test.hashes".into(),
            total_hashes: 1,
            status: "Cracking".into(),
            speed: "1.0 MH/s".into(),
            eta: "00:00:10".into(),
            eta_seconds: 10,
            cracked: 1,
            engine_used: "Jumbo John".into(),
        });
        st.active_job_idx = Some(0);
        st.insert_recovered(ExportRecord {
            hash: "5f4dcc3b5aa765d61d8327deb882cf99".into(),
            plaintext: "password".into(),
            algo: "MD5".into(),
            timestamp: "2026-01-01 00:00:00".into(),
            accounts: vec!["CORP\\alice".into()],
        });

        for &(w, h) in &[(80u16, 24u16), (120u16, 40u16)] {
            let backend = TestBackend::new(w, h);
            let mut terminal = Terminal::new(backend).unwrap();

            for tab in 0..=4 {
                st.active_tab = tab;
                st.tab_scroll[tab] = 1;
                st.show_help = tab == 0;
                st.search_query = if tab == 2 { "alice".into() } else { String::new() };
                terminal
                    .draw(|f| draw_main_ui(f, &st, &Some("demo".into())))
                    .expect("Main UI draw should never panic");
            }
        }
    }

    #[test]
    fn test_draw_db_viewer_all_tabs_session_drilldown_and_help() {
        let rec = ExportRecord {
            hash: "8846f7eaee8fb117ad06bdd830b7586c".into(),
            plaintext: "password".into(),
            algo: "NTLM".into(),
            timestamp: "2026-01-01 00:00:00".into(),
            accounts: vec!["CORP\\alice".into()],
        };
        let sessions = vec![SessionInfo {
            name: "audit1".into(),
            jobs: 1,
            recovered: 1,
            algos: "NTLM".into(),
            records: vec![rec.clone()],
        }];
        let all = vec![rec];

        for &(w, h) in &[(80u16, 24u16), (120u16, 40u16)] {
            let backend = TestBackend::new(w, h);
            let mut terminal = Terminal::new(backend).unwrap();

            for tab in 0..=2 {
                let view = DbViewerView {
                    active_tab: tab,
                    session_idx: 0,
                    selected_session_idx: if tab == 2 { Some(0) } else { None },
                    recovered_scroll: 0,
                    show_help: tab == 0,
                    search_query: if tab == 2 { "alice" } else { "" },
                    search_active: false,
                    status_msg: None,
                    has_hashcat: true,
                    hashcat_path: "/usr/bin/hashcat",
                    has_john: true,
                    john_path: "/usr/sbin/john",
                    gpu_info: "No GPU detected (CPU mode)",
                    sessions: &sessions,
                    active_records: &all,
                    total_recovered: 1,
                };
                terminal
                    .draw(|f| draw_db_viewer_ui(f, &view))
                    .expect("DB Viewer draw should never panic");
            }
        }
    }
}
