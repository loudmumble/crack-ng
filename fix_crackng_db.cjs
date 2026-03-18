const fs = require('fs');

let content = fs.readFileSync('src/main.rs', 'utf8');

// I need to find where `enable_raw_mode` is called inside `run_db_viewer`.
const oldStart = `    enable_raw_mode()?;
    let mut stdout = std::io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    // Aggregate all sessions`;

const newStart = `    // Aggregate all sessions`;

content = content.replace(oldStart, newStart);

const targetInsert = `    if no_tui {`;
const tuiSetup = `    enable_raw_mode()?;
    let mut stdout = std::io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

`;

// Insert the TUI setup *after* the no_tui early return
content = content.replace(targetInsert, targetInsert); // Keep the no_tui logic
// Now find `let mut show_help = false;` and inject the TUI setup right after it
content = content.replace('let mut show_help = false;', 'let mut show_help = false;\n' + tuiSetup);

fs.writeFileSync('src/main.rs', content);
