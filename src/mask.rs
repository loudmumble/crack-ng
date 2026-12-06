use std::collections::HashMap;

/// Analyze a set of cracked passwords and return the most common hashcat mask
/// patterns, suitable for feeding into a MaskAttack cascade stage.
pub fn analyze_cracked_passwords(passwords: &[String]) -> Vec<String> {
    // Filter to ASCII-only passwords; hashcat masks are ASCII-only
    let ascii_passwords: Vec<&String> = passwords.iter().filter(|p| p.is_ascii()).collect();

    let mut mask_counts: HashMap<String, usize> = HashMap::new();

    for pw in &ascii_passwords {
        let mask = password_to_mask(pw);
        *mask_counts.entry(mask).or_insert(0) += 1;
    }

    // Generate smart structural masks from observed patterns
    let structural_masks = generate_structural_masks(&ascii_passwords);
    for m in &structural_masks {
        mask_counts.entry(m.clone()).or_insert(1);
    }

    // Sort by frequency descending, take top 20
    let mut ranked: Vec<(String, usize)> = mask_counts.into_iter().collect();
    ranked.sort_by_key(|a| std::cmp::Reverse(a.1));
    ranked.truncate(20);

    ranked.into_iter().map(|(mask, _)| mask).collect()
}

/// Convert a plaintext password into a hashcat mask string.
/// Each character maps to its character class:
///   ?u = uppercase, ?l = lowercase, ?d = digit, ?s = special
fn password_to_mask(password: &str) -> String {
    let mut mask = String::with_capacity(password.len() * 2);
    for ch in password.chars() {
        if ch.is_ascii_uppercase() {
            mask.push_str("?u");
        } else if ch.is_ascii_lowercase() {
            mask.push_str("?l");
        } else if ch.is_ascii_digit() {
            mask.push_str("?d");
        } else {
            mask.push_str("?s");
        }
    }
    mask
}

/// Generate "smart" masks based on common password construction patterns
/// observed in the cracked set.
#[allow(clippy::manual_repeat_n)]
fn generate_structural_masks(passwords: &[&String]) -> Vec<String> {
    let mut extra_masks = Vec::new();

    for pw in passwords {
        let structure = classify_structure(pw);

        match structure.as_str() {
            // Season+Year+Special: "Summer2024!" -> all season/year combos
            "word_year_special" | "word_year" => {
                // Ucfirst word (4-8 chars) + 4 digits + optional special
                for word_len in 4..=8 {
                    let word_mask: String = std::iter::once("?u")
                        .chain(std::iter::repeat("?l").take(word_len - 1))
                        .collect::<Vec<_>>()
                        .join("");
                    extra_masks.push(format!("{}?d?d?d?d", word_mask));
                    extra_masks.push(format!("{}?d?d?d?d?s", word_mask));
                }
            }
            // Word+Digits: "Company123" -> Ucfirst + 2-4 digits
            "word_digits" => {
                let alpha_len = pw.chars().take_while(|c| c.is_ascii_alphabetic()).count();
                if alpha_len >= 3 {
                    let word_mask: String = std::iter::once("?u")
                        .chain(std::iter::repeat("?l").take(alpha_len - 1))
                        .collect::<Vec<_>>()
                        .join("");
                    for d in 1..=4 {
                        let digits: String =
                            std::iter::repeat("?d").take(d).collect::<Vec<_>>().join("");
                        extra_masks.push(format!("{}{}", word_mask, digits));
                    }
                }
            }
            _ => {}
        }
    }

    // Deduplicate
    extra_masks.sort();
    extra_masks.dedup();
    extra_masks.truncate(30);
    extra_masks
}

/// Classify the high-level structure of a password.
fn classify_structure(password: &str) -> String {
    let chars: Vec<char> = password.chars().collect();
    if chars.is_empty() {
        return "empty".to_string();
    }

    let has_alpha_prefix = chars
        .first()
        .map(|c| c.is_ascii_alphabetic())
        .unwrap_or(false);

    if has_alpha_prefix {
        let alpha_end = chars
            .iter()
            .position(|c| !c.is_ascii_alphabetic())
            .unwrap_or(chars.len());
        let rest = &chars[alpha_end..];

        if rest.is_empty() {
            return "word_only".to_string();
        }

        let digit_count = rest.iter().take_while(|c| c.is_ascii_digit()).count();
        let after_digits = &rest[digit_count..];

        if digit_count == 4 && after_digits.is_empty() {
            return "word_year".to_string();
        }
        if digit_count == 4 && after_digits.len() == 1 && !after_digits[0].is_ascii_alphanumeric() {
            return "word_year_special".to_string();
        }
        if digit_count > 0 && after_digits.is_empty() {
            return "word_digits".to_string();
        }
        if digit_count > 0 {
            return "word_digits_mixed".to_string();
        }
        return "word_mixed".to_string();
    }

    if chars.iter().all(|c| c.is_ascii_digit()) {
        return "all_digits".to_string();
    }

    "mixed".to_string()
}

/// Extract targeted base words from cracked plaintexts and parsed account identifiers
/// (usernames / domains) to seed an adaptive wordlist+rules cascade stage.
pub fn generate_targeted_seed_words(plaintexts: &[String], accounts: &[String]) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    let mut seeds = Vec::new();

    let mut push_variants = |raw: &str| {
        let lower = raw.to_ascii_lowercase();
        if lower.len() < 3 || !lower.is_ascii() {
            return;
        }
        if seen.insert(lower.clone()) {
            seeds.push(lower.clone());
        }
        let mut chars = lower.chars();
        if let Some(first) = chars.next() {
            let titled = format!("{}{}", first.to_ascii_uppercase(), chars.as_str());
            if seen.insert(titled.clone()) {
                seeds.push(titled);
            }
        }
    };

    for pw in plaintexts {
        let alpha_prefix: String = pw.chars().take_while(|c| c.is_ascii_alphabetic()).collect();
        if alpha_prefix.len() >= 3 {
            push_variants(&alpha_prefix);
        }
        // Also extract any alphabetic word runs separated by digits/specials
        for tok in pw.split(|c: char| !c.is_ascii_alphabetic()) {
            if tok.len() >= 3 {
                push_variants(tok);
            }
        }
    }

    for acct in accounts {
        for tok in acct.split(['\\', '@', '.', '_', '-', '/']) {
            let clean: String = tok.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
            if clean.len() >= 3 {
                push_variants(&clean);
            }
        }
    }

    seeds.truncate(5000);
    seeds
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_targeted_seed_words() {
        let plaintexts = vec!["Summer2024!".to_string(), "123456".to_string()];
        let accounts = vec!["ACME\\jdoe".to_string()];
        let seeds = generate_targeted_seed_words(&plaintexts, &accounts);
        assert!(seeds.contains(&"summer".to_string()));
        assert!(seeds.contains(&"Summer".to_string()));
        assert!(seeds.contains(&"acme".to_string()));
        assert!(seeds.contains(&"Acme".to_string()));
        assert!(seeds.contains(&"jdoe".to_string()));
        assert!(seeds.contains(&"Jdoe".to_string()));
    }
}
