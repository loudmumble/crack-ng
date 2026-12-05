/// Darkwarden client — enrolls crack-ng with the identity authority.
use crate::fs_util::{ensure_private_dir, expand_tilde, write_private_file_atomic};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;
use std::time::Duration;

fn is_allowed_url(url: &str) -> bool {
    if url.starts_with("https://") {
        return true;
    }
    if let Some(rest) = url.strip_prefix("http://") {
        let host = rest.split('/').next().unwrap_or("");
        let host_no_port = if host.starts_with('[') {
            host.split(']').next().unwrap_or("").trim_start_matches('[')
        } else {
            host.split(':').next().unwrap_or("")
        };
        return matches!(host_no_port, "localhost" | "127.0.0.1" | "::1");
    }
    false
}

fn build_http_client(trust_ca: Option<&[u8]>) -> Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder().timeout(Duration::from_secs(10));
    if let Some(pem) = trust_ca {
        if !pem.is_empty() {
            let cert = reqwest::Certificate::from_pem(pem)?;
            builder = builder.add_root_certificate(cert);
        }
    }
    Ok(builder.build()?)
}

#[derive(Serialize, Deserialize, Clone)]
pub struct SVID {
    pub name: String,
    pub public_key: String,
    pub private_key: String,
    pub issued_at: i64,
    pub expires_at: i64,
    pub ca_pem: String,
}

impl SVID {
    fn is_expired(&self) -> bool {
        use std::time::{SystemTime, UNIX_EPOCH};
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        now >= self.expires_at.try_into().unwrap_or(u64::MAX)
    }
}

pub struct DarkwardenClient {
    base_url: String,
    data_dir: PathBuf,
    join_token: Option<String>,
    trust_ca: Option<Vec<u8>>,
}

impl DarkwardenClient {
    pub fn new(
        base_url: &str,
        data_dir: &str,
        join_token: Option<String>,
        trust_ca: Option<Vec<u8>>,
    ) -> Self {
        let token = join_token.or_else(|| std::env::var("DARKWARDEN_TOKEN").ok());
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            data_dir: expand_tilde(data_dir),
            join_token: token,
            trust_ca,
        }
    }

    pub async fn enroll(&self) -> Result<Option<SVID>> {
        if self.base_url.is_empty() {
            return Ok(None);
        }
        if !is_allowed_url(&self.base_url) {
            anyhow::bail!("darkwarden: refusing non-HTTPS URL for non-localhost endpoint");
        }

        // Try loading existing SVID
        if let Ok(Some(svid)) = self.load_svid() {
            if !svid.is_expired() {
                return Ok(Some(svid));
            }
        }

        // Need to enroll
        let token = self.join_token.as_ref().ok_or_else(|| {
            anyhow::anyhow!("darkwarden: no join token (--dw-token or DARKWARDEN_TOKEN) and no existing SVID")
        })?;

        let body = serde_json::json!({
            "name": "crack-ng",
            "token": token,
        });

        let client = build_http_client(self.trust_ca.as_deref())?;

        let resp = client.post(&format!("{}/enroll", self.base_url))
            .header("Content-Type", "application/json")
            .json(&body)
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(anyhow::anyhow!("darkwarden enrollment failed: HTTP {}", resp.status()));
        }

        let svid: SVID = resp.json().await?;
        self.save_svid(&svid)?;
        Ok(Some(svid))
    }

    pub async fn renew(&self, svid: &SVID) -> Result<Option<SVID>> {
        if !is_allowed_url(&self.base_url) {
            anyhow::bail!("darkwarden: refusing non-HTTPS URL for non-localhost endpoint");
        }
        let client = build_http_client(self.trust_ca.as_deref())?;

        let body = serde_json::json!({
            "name": svid.name,
            "public_key": svid.public_key,
        });

        let resp = client.post(&format!("{}/renew", self.base_url))
            .header("Content-Type", "application/json")
            .json(&body)
            .send()
            .await?;

        if !resp.status().is_success() {
            return Ok(None);
        }

        let new_svid: SVID = resp.json().await?;
        self.save_svid(&new_svid)?;
        Ok(Some(new_svid))
    }

    fn load_svid(&self) -> Result<Option<SVID>> {
        let svid_path = self.data_dir.join("svid.json");
        if !svid_path.exists() {
            return Ok(None);
        }
        let data = fs::read_to_string(&svid_path)?;
        let svid: SVID = serde_json::from_str(&data)?;
        Ok(Some(svid))
    }

    fn save_svid(&self, svid: &SVID) -> Result<()> {
        ensure_private_dir(&self.data_dir)?;
        let svid_path = self.data_dir.join("svid.json");
        let json = serde_json::to_string_pretty(svid)?;
        write_private_file_atomic(&svid_path, json.as_bytes())?;
        Ok(())
    }

    /// Start auto-renewal loop (returns silently if HTTP client cannot be built)
    pub fn start_auto_renewal(&self) {
        let base_url = self.base_url.clone();
        let data_dir = self.data_dir.clone();
        let trust_ca = self.trust_ca.clone();
        tokio::spawn(async move {
            if !is_allowed_url(&base_url) {
                return;
            }
            let client = match build_http_client(trust_ca.as_deref()) {
                Ok(c) => c,
                Err(_) => return,
            };
            loop {
                tokio::time::sleep(Duration::from_secs(30)).await;
                let svid_path = data_dir.join("svid.json");
                if !svid_path.exists() {
                    continue;
                }
                let data = match fs::read_to_string(&svid_path) {
                    Ok(d) => d,
                    Err(_) => continue,
                };
                let svid: SVID = match serde_json::from_str(&data) {
                    Ok(s) => s,
                    Err(_) => continue,
                };
                use std::time::{SystemTime, UNIX_EPOCH};
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();
                if svid.expires_at > (now + 300).try_into().unwrap_or(i64::MAX) {
                    continue; // Not due yet
                }
                let body = serde_json::json!({
                    "name": svid.name,
                    "public_key": svid.public_key,
                });
                let resp = client.post(&format!("{}/renew", base_url))
                    .header("Content-Type", "application/json")
                    .json(&body)
                    .send()
                    .await;
                match resp {
                    Ok(r) if r.status().is_success() => {
                        let new_svid: SVID = match r.json().await {
                            Ok(s) => s,
                            Err(_) => continue,
                        };
                        let json = match serde_json::to_string_pretty(&new_svid) {
                            Ok(j) => j,
                            Err(_) => continue,
                        };
                        let _ = write_private_file_atomic(&svid_path, json.as_bytes());
                    }
                    _ => {}
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_allowed_url() {
        assert!(is_allowed_url("https://darkwarden.internal:8443"));
        assert!(is_allowed_url("http://localhost:8080"));
        assert!(is_allowed_url("http://127.0.0.1:8080"));
        assert!(is_allowed_url("http://[::1]:8080"));
        assert!(!is_allowed_url("http://evil.example.com"));
        assert!(!is_allowed_url("http://10.0.0.5:8080"));
    }
}
