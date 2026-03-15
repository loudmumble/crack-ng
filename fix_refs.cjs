const fs = require('fs');

let content = fs.readFileSync('src/main.rs', 'utf8');

// Fix 1: The struct shouldn't borrow Regex from temporary &Regex::new. It should own the Regex.
content = content.replace("regex: &'static Regex,", "regex: Regex,");

// Fix 2: Remove the ampersand in the initialization
content = content.replace(/&Regex::new/g, "Regex::new");

// Fix 3: Remove PartialEq from derive since Regex doesn't support it
content = content.replace("#[derive(Debug, Clone, PartialEq)]", "#[derive(Debug, Clone)]");

// Fix 4: Fix the Option unwrapping error for run_jtr
content = content.replace("run_jtr(&args, sig.jtr_format.unwrap())?;", "run_jtr(&args, Some(sig.jtr_format.unwrap()))?;");

fs.writeFileSync('src/main.rs', content);
