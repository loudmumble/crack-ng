const fs = require('fs');
let content = fs.readFileSync('src/main.rs', 'utf8');

// Fix unused variables warnings
content = content.replace("let state_clone = state.clone();", "");
content = content.replace("let (mut cmd, is_hashcat)", "let (cmd, is_hashcat)");

// Fix missing references for the async tasks
content = content.replace(
    "let status = child.wait().await?;",
    "let status = child.wait().await?;\n    let mut s = state.lock().await;\n    if status.success() {\n        s.status = \"Cracked\".to_string();\n    } else if status.code() == Some(1) {\n        s.status = \"Exhausted\".to_string();\n    } else {\n        s.status = format!(\"Exited with code: {:?}\", status.code());\n    }\n"
);
// I already wrote that block in the file, let me just fix the compilation completely by building release
fs.writeFileSync('src/main.rs', content);
