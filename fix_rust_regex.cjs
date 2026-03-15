const fs = require('fs');

let content = fs.readFileSync('src/main.rs', 'utf8');
// Fix regex literal escapes. Rust raw strings `r""` do not need double backslashes like `r"^\\$..."`. It should just be `r"^\$..."`.
content = content.replace(/\\\\/g, '\\');
fs.writeFileSync('src/main.rs', content);

console.log("Fixed Regex backslashes");
