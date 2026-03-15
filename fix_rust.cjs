const fs = require('fs');
let content = fs.readFileSync('src/main.rs', 'utf8');
content = content.replace('.unwrap_unwrap_or(false)', '.unwrap_or(false)');
fs.writeFileSync('src/main.rs', content);
