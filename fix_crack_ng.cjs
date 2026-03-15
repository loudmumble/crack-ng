const fs = require('fs');

let content = fs.readFileSync('src/main.rs', 'utf8');

// Fix 1: Type annotations for collect
content = content.replace(
  'let tabs = ratatui::widgets::Tabs::new(titles.iter().cloned().map(Line::from).collect())',
  'let tabs = ratatui::widgets::Tabs::new(titles.iter().cloned().map(Line::from).collect::<Vec<_>>())'
);

// Fix 2: Borrow checker on s.log.push vs s.jobs[i].algo_name
content = content.replace(
  's.log.push(format!("[*] Starting batch job {}/{} ({})", i+1, num_jobs, s.jobs[i].algo_name));',
  'let msg = format!("[*] Starting batch job {}/{} ({})", i+1, num_jobs, s.jobs[i].algo_name);\n            s.log.push(msg);'
);

fs.writeFileSync('src/main.rs', content);
