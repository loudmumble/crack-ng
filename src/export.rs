use crate::fs_util::write_private_file_atomic;
use crate::state::ExportRecord;
use anyhow::Result;
use std::path::Path;

/// Neutralize spreadsheet formula injection (CSV/DDE injection) by prefixing
/// cells that start with `=`, `+`, `-`, `@`, `\t`, or `\r` with a single quote.
pub fn sanitize_csv_field(s: &str) -> String {
    if s.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        format!("'{}", s)
    } else {
        s.to_string()
    }
}

pub fn export_results(path: &Path, recovered: &[ExportRecord]) -> Result<()> {
    if path.extension().unwrap_or_default() == "json" {
        let json = serde_json::to_string_pretty(recovered)?;
        write_private_file_atomic(path, json.as_bytes())?;
    } else {
        let mut wtr = csv::Writer::from_writer(Vec::new());
        wtr.write_record(["timestamp", "algorithm", "hash", "plaintext", "accounts"])?;
        for r in recovered {
            let accts = r.accounts.join("; ");
            wtr.write_record([
                sanitize_csv_field(&r.timestamp),
                sanitize_csv_field(&r.algo),
                sanitize_csv_field(&r.hash),
                sanitize_csv_field(&r.plaintext),
                sanitize_csv_field(&accts),
            ])?;
        }
        let bytes = wtr.into_inner()?;
        write_private_file_atomic(path, &bytes)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn test_csv_formula_sanitization_and_permissions() {
        let dir = TempDir::new().unwrap();
        let csv_path = dir.path().join("out.csv");
        let records = vec![
            ExportRecord {
                hash: "5f4dcc3b5aa765d61d8327deb882cf99".into(),
                plaintext: "=CMD|' /C calc'!A0".into(),
                algo: "MD5".into(),
                timestamp: "2026-01-01 00:00:00".into(),
                accounts: vec!["CORP\\alice".into(), "CORP\\bob".into()],
            },
            ExportRecord {
                hash: "abc".into(),
                plaintext: "normalpass".into(),
                algo: "MD5".into(),
                timestamp: "2026-01-01 00:00:00".into(),
                accounts: vec![],
            },
        ];

        export_results(&csv_path, &records).unwrap();
        let content = fs::read_to_string(&csv_path).unwrap();
        assert!(content.contains("'=CMD|' /C calc'!A0"));
        assert!(content.contains("CORP\\alice; CORP\\bob"));
        assert!(content.contains("normalpass"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&csv_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn test_json_export_preserves_exact_plaintext_and_permissions() {
        let dir = TempDir::new().unwrap();
        let json_path = dir.path().join("out.json");
        let records = vec![ExportRecord {
            hash: "5f4dcc3b5aa765d61d8327deb882cf99".into(),
            plaintext: "=ExactPass!".into(),
            algo: "MD5".into(),
            timestamp: "2026-01-01 00:00:00".into(),
            accounts: vec!["CORP\\admin".into()],
        }];

        export_results(&json_path, &records).unwrap();
        let content = fs::read_to_string(&json_path).unwrap();
        let parsed: Vec<ExportRecord> = serde_json::from_str(&content).unwrap();
        assert_eq!(parsed[0].plaintext, "=ExactPass!");
        assert_eq!(parsed[0].accounts, vec!["CORP\\admin"]);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&json_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }
}
