const fs = require('fs');

let content = fs.readFileSync('src/main.rs', 'utf8');

// Fix mutable borrow issue in Rust
content = content.replace(
    'state_lock.log.push(if state_lock.is_paused { "[*] Engine Paused...".to_string() } else { "[*] Engine Resumed...".to_string() });',
    'let msg = if state_lock.is_paused { "[*] Engine Paused...".to_string() } else { "[*] Engine Resumed...".to_string() };\n                        state_lock.log.push(msg);'
);

content = content.replace('let (mut cmd, is_hashcat) =', 'let (cmd, is_hashcat) =');

fs.writeFileSync('src/main.rs', content);
