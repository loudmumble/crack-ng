use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct PotfileEntry {
    pub hash: String,
    pub plaintext: String,
}

/// Strip JtR format prefix from a potfile hash entry.
/// JtR prefixes hashes in the potfile with `$format$` identifiers:
///   `$dynamic_0$5f4dcc3b...` -> `5f4dcc3b...`
///   `$SHA256$abc123...` -> `abc123...`
/// For structured hashes ($6$, $2a$, $krb5tgs$, etc.) the prefix IS part of
/// the hash, so we only strip prefixes that JtR adds for "raw" hash formats.
pub fn strip_jtr_prefix(hash: &str) -> &str {
    if !hash.starts_with('$') {
        return hash;
    }
    const RAW_PREFIXES: &[&str] = &[
        "$dynamic_", // $dynamic_0$ (raw-md5), $dynamic_26$ (raw-sha1), etc.
        "$SHA256$",
        "$SHA512$",
        "$SHA384$",
        "$SHA$", // raw-sha1 alternate
        "$MD5$",
        "$MD4$",
        "$NT$",
        "$LM$",
        "$HEX$",
        "$LION$",
        "$MYSQLSHA1$",
        "$oracle11$",
        "$mssql05$",
        "$mssql$",
    ];
    for prefix in RAW_PREFIXES {
        if let Some(stripped) = hash.strip_prefix(prefix) {
            if *prefix == "$dynamic_" {
                if let Some(end) = hash[1..].find('$') {
                    return &hash[end + 2..];
                }
            } else {
                return stripped;
            }
        }
    }
    hash
}

/// Split a `hash:plaintext` potfile / `--show` line while preserving colons inside `plaintext`.
/// Understands colon-containing hash formats (Oracle 11g, LM:NT pairs, NetNTLM, Kerberos).
pub fn split_hash_and_plaintext(line: &str) -> Option<(&str, &str)> {
    // Oracle 11g: S:<60hex>:<plaintext>
    if line.starts_with("S:") && line.len() > 63 && line.as_bytes()[62] == b':' {
        let hex_part = &line[2..62];
        if hex_part.chars().all(|c| c.is_ascii_hexdigit()) {
            return Some((&line[..62], &line[63..]));
        }
    }

    // LM:NT pair: <32hex>:<32hex>:<plaintext>
    if line.len() > 66 && line.as_bytes()[32] == b':' && line.as_bytes()[65] == b':' {
        if line[..32].chars().all(|c| c.is_ascii_hexdigit())
            && line[33..65].chars().all(|c| c.is_ascii_hexdigit())
        {
            return Some((&line[..65], &line[66..]));
        }
    }

    // NetNTLMv1 / NetNTLMv2: user::domain:c:r:blob:<plaintext> (5 colons inside hash, 6th separates plaintext)
    if line.contains("::") {
        let mut colon_count = 0usize;
        for (idx, b) in line.bytes().enumerate() {
            if b == b':' {
                colon_count += 1;
                if colon_count == 6 {
                    return Some((&line[..idx], &line[idx + 1..]));
                }
            }
        }
    }

    // Kerberos $krb5asrep$23$user@DOMAIN:hexdata:<plaintext> (1 colon inside hash after last '$')
    if line.starts_with("$krb5") {
        if let Some(last_dollar) = line.rfind('$') {
            let after_dollar = &line[last_dollar + 1..];
            let mut colons = after_dollar.match_indices(':');
            if let (Some(_first), Some((second_rel, _))) = (colons.next(), colons.next()) {
                let split_at = last_dollar + 1 + second_rel;
                return Some((&line[..split_at], &line[split_at + 1..]));
            }
        }
    }

    // Default: standard hashes (MD5, SHA*, bcrypt, crypt, $dynamic_0$..., etc.) contain no ':'
    // so splitting on the FIRST ':' preserves any ':' characters inside the plaintext password.
    let sep_pos = line.find(':')?;
    let hash_part = &line[..sep_pos];
    let plain_part = &line[sep_pos + 1..];
    if hash_part.is_empty() {
        return None;
    }
    Some((hash_part, plain_part))
}

pub fn read_potfiles() -> Vec<PotfileEntry> {
    let mut entries: HashMap<String, String> = HashMap::new();

    // Read ~/.hashcat/hashcat.potfile (format: hash:plaintext per line)
    if let Some(home) = home::home_dir() {
        let hashcat_pot = home.join(".hashcat").join("hashcat.potfile");
        read_potfile_colon_format(&hashcat_pot, &mut entries);

        // Read ~/.john/john.pot (format: $format$hash:plaintext or hash:plaintext)
        let john_pot = home.join(".john").join("john.pot");
        read_potfile_colon_format(&john_pot, &mut entries);
    }

    // Check system-level potfile (avoid world-writable paths like /tmp)
    let system_paths = [PathBuf::from("/usr/share/hashcat/hashcat.potfile")];
    for path in &system_paths {
        read_potfile_colon_format(path, &mut entries);
    }

    entries
        .into_iter()
        .map(|(hash, plaintext)| PotfileEntry { hash, plaintext })
        .collect()
}

pub fn read_potfile_colon_format(path: &Path, entries: &mut HashMap<String, String>) {
    let file = match fs::File::open(path) {
        Ok(f) => f,
        Err(_) => return,
    };
    for line in BufReader::new(file).lines() {
        let line = match line {
            Ok(l) => l,
            Err(_) => continue,
        };
        let line = line.trim_end_matches(['\r', '\n']);
        if line.is_empty() {
            continue;
        }

        if let Some((hash_part, plain_part)) = split_hash_and_plaintext(line) {
            let normalized = strip_jtr_prefix(hash_part);
            entries
                .entry(normalized.to_string())
                .or_insert_with(|| plain_part.to_string());
        }
    }
}

pub fn filter_known_hashes(
    hashes: &[String],
    potfile: &[PotfileEntry],
) -> (Vec<String>, Vec<PotfileEntry>) {
    // Support both exact match (case-sensitive for base64/crypt) and lowercase match (for hex)
    let mut exact_map: HashMap<&str, &str> = HashMap::new();
    let mut lower_map: HashMap<String, &str> = HashMap::new();
    for e in potfile {
        let stripped = strip_jtr_prefix(e.hash.as_str());
        exact_map.insert(stripped, e.plaintext.as_str());
        if stripped.chars().all(|c| c.is_ascii_hexdigit()) {
            lower_map.insert(stripped.to_lowercase(), e.plaintext.as_str());
        }
    }

    let mut unknown = Vec::new();
    let mut already_cracked = Vec::new();

    for hash in hashes {
        let found = exact_map.get(hash.as_str()).copied().or_else(|| {
            if hash.chars().all(|c| c.is_ascii_hexdigit()) {
                lower_map.get(&hash.to_lowercase()).copied()
            } else {
                None
            }
        });
        if let Some(plaintext) = found {
            already_cracked.push(PotfileEntry {
                hash: hash.clone(),
                plaintext: plaintext.to_string(),
            });
        } else {
            unknown.push(hash.clone());
        }
    }

    (unknown, already_cracked)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_split_preserves_colons_in_plaintext() {
        let line = "5f4dcc3b5aa765d61d8327deb882cf99:my:pass:word:123";
        let (h, p) = split_hash_and_plaintext(line).unwrap();
        assert_eq!(h, "5f4dcc3b5aa765d61d8327deb882cf99");
        assert_eq!(p, "my:pass:word:123");

        let jtr_line = "$dynamic_0$5f4dcc3b5aa765d61d8327deb882cf99:a:b:c";
        let (h2, p2) = split_hash_and_plaintext(jtr_line).unwrap();
        assert_eq!(strip_jtr_prefix(h2), "5f4dcc3b5aa765d61d8327deb882cf99");
        assert_eq!(p2, "a:b:c");

        let netntlm = format!(
            "user::CORP:{}:{}:{}:p:a:s:s",
            "a".repeat(16),
            "b".repeat(32),
            "c".repeat(64)
        );
        let (h3, p3) = split_hash_and_plaintext(&netntlm).unwrap();
        assert!(h3.starts_with("user::CORP:"));
        assert_eq!(p3, "p:a:s:s");
    }

    #[test]
    fn test_filter_known_hashes_strips_jtr_prefix_and_case_insensitive_hex() {
        let pot = vec![PotfileEntry {
            hash: "$dynamic_0$5f4dcc3b5aa765d61d8327deb882cf99".into(),
            plaintext: "pass:word".into(),
        }];
        let hashes = vec![
            "5F4DCC3B5AA765D61D8327DEB882CF99".to_string(),
            "098f6bcd4621d373cade4e832627b4f6".to_string(),
        ];
        let (unknown, cracked) = filter_known_hashes(&hashes, &pot);
        assert_eq!(unknown, vec!["098f6bcd4621d373cade4e832627b4f6"]);
        assert_eq!(cracked.len(), 1);
        assert_eq!(cracked[0].plaintext, "pass:word");
    }
}
