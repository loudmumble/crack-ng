const fs = require('fs');

let content = fs.readFileSync('src/main.rs', 'utf8');

// 1. Fix the tab warping bug
// Remove the auto-flip from the TUI event loop
content = content.replace(
    /if s\.overall_status == "Finished" && s\.active_tab != 2 \{\s*state\.lock\(\)\.await\.active_tab = 2; \/\/ Auto flip to results when done\s*\}/g,
    '// Tab warping bug removed. User controls tabs manually.'
);

// 2. Make hashes argument optional to allow --show / lazygit DB mode
content = content.replace(
    /hashes: PathBuf,/,
    'hashes: Option<PathBuf>,'
);

// 3. Fix the execution logic to handle no wordlist properly (Hashcat requires -a 3 if no wordlist and no mask)
// Find the hashcat command building in run_orchestrator
content = content.replace(
    /if let Some\(a\) = &args\.attack_mode \{ c\.arg\("-a"\)\.arg\(a\); \} else if args\.wordlist\.is_some\(\) \{ c\.arg\("-a"\)\.arg\("0"\); \}/g,
    `if let Some(a) = &args.attack_mode { 
                c.arg("-a").arg(a); 
            } else if args.wordlist.is_some() { 
                c.arg("-a").arg("0"); 
            } else {
                // Smart fallback: If no wordlist and no attack mode, use Brute-force (3) for Hashcat
                c.arg("-a").arg("3");
                // Hashcat requires a mask for -a 3, if not provided it uses default, but let's be explicit for NTLM/MD5 quick cracks
                c.arg("?a?a?a?a?a?a"); // 6 char all-space bruteforce as a quick fallback
            }`
);

// 4. Update main() to handle missing hashes (DB Viewer Mode)
const dbViewerMode = `
    if args.hashes.is_none() {
        println!("[*] crack-ng - Starting in Database Viewer Mode...");
        run_db_viewer().await?;
        return Ok(());
    }
    
    let hash_file_path = args.hashes.as_ref().unwrap();
    let content = fs::read_to_string(hash_file_path).context("Failed to read hash file")?;
`;

content = content.replace(
    /let content = fs::read_to_string\(&args\.hashes\)\.context\("Failed to read hash file"\)\?;/g,
    dbViewerMode
);

// Fix args.hashes.display() references
content = content.replace(/args\.hashes\.display\(\)/g, 'hash_file_path.display()');

// Add the DB Viewer TUI function
const dbViewerFunc = `
async fn run_db_viewer() -> Result<()> {
    enable_raw_mode()?;
    let mut stdout = std::io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    // Aggregate all sessions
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
`;

content = content + "\n" + dbViewerFunc;

fs.writeFileSync('src/main.rs', content);
