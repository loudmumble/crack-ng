/// Darkwarden client — enrolls crack-ng with the identity authority.
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::time::Duration;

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
        Self {
            base_url: base_url.to_string(),
            data_dir: PathBuf::from(data_dir),
            join_token,
            trust_ca,
        }
    }

    pub async fn enroll(&self) -> Result<Option<SVID>> {
        if self.base_url.is_empty() {
            return Ok(None);
        }

        // Try loading existing SVID
        if let Ok(Some(svid)) = self.load_svid() {
            if !svid.is_expired() {
                return Ok(Some(svid));
            }
        }

        // Need to enroll
        let token = self.join_token.as_ref().ok_or_else(|| {
            anyhow::anyhow!("darkwarden: no join token and no existing SVID")
        })?;

        let ca_pem = self.trust_ca.as_ref()
            .map(|c| String::from_utf8_lossy(c).to_string())
            .unwrap_or_default();

        let body = serde_json::json!({
            "name": "crack-ng",
            "token": token,
            "ca_pem": ca_pem,
        });

        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()?;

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
        println!("[*] darkwarden: enrolled as {}", svid.name);
        Ok(Some(svid))
    }

    pub async fn renew(&self, svid: &SVID) -> Result<Option<SVID>> {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()?;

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
        fs::create_dir_all(&self.data_dir)?;
        let svid_path = self.data_dir.join("svid.json");
        let json = serde_json::to_string_pretty(svid)?;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&svid_path)?;
        file.write_all(json.as_bytes())?;
        Ok(())
    }

    /// Start auto-renewal loop (returns a JoinHandle)
    pub fn start_auto_renewal(&self) {
        let base_url = self.base_url.clone();
        let data_dir = self.data_dir.clone();
        tokio::spawn(async move {
            let client = reqwest::Client::builder()
                .timeout(Duration::from_secs(10))
                .build()
                .unwrap();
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
                            Err(e) => {
                                eprintln!("darkwarden: failed to serialize renewed SVID: {}", e);
                                continue;
                            }
                        };
                        let mut opts = std::fs::OpenOptions::new();
                        opts.write(true).create(true).truncate(true);
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::OpenOptionsExt;
                            opts.mode(0o600);
                        }
                        let _ = opts.open(&svid_path)
                            .and_then(|mut f| f.write_all(json.as_bytes()));
                    }
                    _ => {}
                }
            }
        });
    }
}