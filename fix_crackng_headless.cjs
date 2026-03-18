const fs = require('fs');

let content = fs.readFileSync('src/main.rs', 'utf8');

// 1. In main, pass args.no_tui to run_db_viewer
content = content.replace(
    'run_db_viewer().await?;',
    'run_db_viewer(args.no_tui, &args.export).await?;'
);

// 2. Add signature to run_db_viewer
const oldDbViewer = 'async fn run_db_viewer() -> Result<()> {';
const newDbViewer = `async fn run_db_viewer(no_tui: bool, export_path: &Option<PathBuf>) -> Result<()> {`;
content = content.replace(oldDbViewer, newDbViewer);

// 3. Inject early return if no_tui is true
const noTuiInjection = `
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
`;

content = content.replace(
    'let mut show_help = false;',
    'let mut show_help = false;' + noTuiInjection
);

fs.writeFileSync('src/main.rs', content);
