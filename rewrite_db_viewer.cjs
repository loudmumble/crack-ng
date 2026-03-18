const fs = require('fs');
let code = fs.readFileSync('src/main.rs', 'utf8');

const startIndex = code.indexOf('async fn run_db_viewer');
const endIndex = code.lastIndexOf('Ok(())') + 8; // end of run_db_viewer

if (startIndex > -1 && endIndex > -1) {
    const replacement = `async fn run_db_viewer(no_tui: bool, export_path: &Option<PathBuf>) -> Result<()> {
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
`;
    let oldFunc = code.substring(startIndex, endIndex);
    code = code.replace(oldFunc, replacement);
    fs.writeFileSync('src/main.rs', code);
    console.log("DB Viewer rewritten to handle headless correctly");
}
