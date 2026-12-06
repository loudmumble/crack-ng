use crate::wordlist::WordlistInfo;
use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct CascadeConfig {
    pub stages: Vec<CascadeStage>,
}

#[derive(Debug, Clone)]
pub enum CascadeStage {
    PotfileCheck,
    WordlistAttack {
        wordlist: PathBuf,
        rules: Option<PathBuf>,
    },
    MaskAttack {
        masks: Vec<String>,
    },
    IncrementalBrute {
        min_len: u8,
        max_len: u8,
        charset: String,
    },
}

pub fn build_default_cascade(
    user_wordlist: Option<&PathBuf>,
    wordlists: &[WordlistInfo],
    rules: &[PathBuf],
) -> CascadeConfig {
    build_cascade_with_options(user_wordlist, wordlists, rules, None, None)
}

pub fn build_cascade_with_options(
    user_wordlist: Option<&PathBuf>,
    wordlists: &[WordlistInfo],
    rules: &[PathBuf],
    user_rule: Option<&PathBuf>,
    user_mask: Option<&str>,
) -> CascadeConfig {
    let mut stages = vec![CascadeStage::PotfileCheck];

    // Stage 1: User-provided wordlist (with --rules if provided)
    if let Some(wl) = user_wordlist {
        stages.push(CascadeStage::WordlistAttack {
            wordlist: wl.clone(),
            rules: user_rule.cloned(),
        });
    }

    // Pick best available fast rule and deep rule across all discovered rule files
    let pick_rule = |preferred: &[&str]| -> Option<PathBuf> {
        for wanted in preferred {
            if let Some(r) = rules
                .iter()
                .find(|r| r.file_name().map(|f| f == *wanted).unwrap_or(false))
            {
                return Some(r.clone());
            }
        }
        None
    };

    let fast_rule = pick_rule(&["best64.rule", "toggles1.rule", "d3ad0ne.rule"]);
    let deep_rule = pick_rule(&[
        "dive.rule",
        "OneRuleToRuleThemAll.rule",
        "rockyou-30000.rule",
    ])
    .filter(|r| fast_rule.as_ref() != Some(r));

    // Stage 2: Best auto-discovered wordlist + fast rules
    if let Some(wl) = wordlists.first() {
        // Skip if the user wordlist is the same file (avoid duplicate stage)
        let dominated = user_wordlist.is_some_and(|uw| {
            uw.canonicalize().ok() == wl.path.canonicalize().ok()
        });
        if !dominated || fast_rule.is_some() {
            stages.push(CascadeStage::WordlistAttack {
                wordlist: wl.path.clone(),
                rules: fast_rule.clone(),
            });
        }
    }

    // Stage 3: Best auto-discovered wordlist + deep rules
    if let Some(wl) = wordlists.first() {
        if let Some(dr) = deep_rule {
            stages.push(CascadeStage::WordlistAttack {
                wordlist: wl.path.clone(),
                rules: Some(dr),
            });
        }
    }

    // Common password masks (prepend user --mask if provided)
    let mut default_masks: Vec<String> = vec![
        "?u?l?l?l?l?l?d?d".into(),
        "?u?l?l?l?l?l?l?d?d".into(),
        "?u?l?l?l?l?l?d?d?s".into(),
        "?u?l?l?l?l?l?l?d?d?d?d".into(),
        "?d?d?d?d?d?d".into(),
        "?d?d?d?d?d?d?d?d".into(),
    ];
    if let Some(m) = user_mask {
        if !m.is_empty() && !default_masks.iter().any(|existing| existing == m) {
            default_masks.insert(0, m.to_string());
        }
    }
    stages.push(CascadeStage::MaskAttack {
        masks: default_masks,
    });

    // Incremental brute force (last resort)
    stages.push(CascadeStage::IncrementalBrute {
        min_len: 1,
        max_len: 8,
        charset: "?a".into(),
    });

    CascadeConfig { stages }
}

/// Insert dynamically-generated masks from cracked password analysis into an
/// existing cascade config. Only modifies stages AFTER `after_stage_idx` to avoid
/// injecting into already-executed stages.
pub fn inject_dynamic_masks(config: &mut CascadeConfig, masks: Vec<String>, after_stage_idx: usize) {
    if masks.is_empty() {
        return;
    }

    // Try to find an existing MaskAttack stage AFTER the current position
    for stage in config.stages.iter_mut().skip(after_stage_idx + 1) {
        if let CascadeStage::MaskAttack { masks: existing } = stage {
            for m in &masks {
                if !existing.contains(m) {
                    existing.push(m.clone());
                }
            }
            return;
        }
    }

    // No future mask stage found -- insert after current stage (before brute force if possible)
    let insert_pos = config
        .stages
        .iter()
        .skip(after_stage_idx + 1)
        .position(|s| matches!(s, CascadeStage::IncrementalBrute { .. }))
        .map(|p| p + after_stage_idx + 1)
        .unwrap_or(config.stages.len());

    config
        .stages
        .insert(insert_pos, CascadeStage::MaskAttack { masks });
}

/// Insert a targeted adaptive wordlist+rules stage immediately after `after_stage_idx`
/// (ahead of slower mask and incremental brute-force stages).
pub fn inject_targeted_wordlist(
    config: &mut CascadeConfig,
    wordlist: PathBuf,
    rules: Option<PathBuf>,
    after_stage_idx: usize,
) {
    let insert_pos = (after_stage_idx + 1).min(config.stages.len());
    config
        .stages
        .insert(insert_pos, CascadeStage::WordlistAttack { wordlist, rules });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cascade_falls_back_to_other_rules_and_injects_targeted_wordlist() {
        let wls = vec![WordlistInfo {
            path: PathBuf::from("/tmp/wl.txt"),
            name: "wl.txt".into(),
            size_bytes: 50_000,
            line_count: None,
            compressed: false,
        }];
        let rules = vec![
            PathBuf::from("/usr/share/hashcat/rules/toggles1.rule"),
            PathBuf::from("/usr/share/hashcat/rules/OneRuleToRuleThemAll.rule"),
        ];
        let mut cfg = build_default_cascade(None, &wls, &rules);
        // Expect Potfile, wl+toggles1, wl+OneRule, Masks, Brute = 5 stages
        assert_eq!(cfg.stages.len(), 5);

        inject_targeted_wordlist(
            &mut cfg,
            PathBuf::from("/tmp/adaptive.txt"),
            Some(PathBuf::from("/usr/share/hashcat/rules/toggles1.rule")),
            1,
        );
        assert_eq!(cfg.stages.len(), 6);
        assert!(matches!(
            &cfg.stages[2],
            CascadeStage::WordlistAttack { wordlist, .. } if wordlist == &PathBuf::from("/tmp/adaptive.txt")
        ));
    }
}
