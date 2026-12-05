/// Marshald client — registers crack-ng with the Marshald agent marketplace.
use crate::fs_util::{ensure_private_dir, expand_tilde, write_private_file_atomic};
use anyhow::{Context, Result};
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;

#[derive(Serialize, Deserialize)]
struct KeyPair {
    public_key: String,
    private_key: String,
}

#[derive(Serialize)]
struct AgentRegistration {
    name: String,
    description: String,
    capabilities: Vec<Capability>,
    skills: Vec<String>,
    endpoint: String,
    protocols: Vec<String>,
    owner: String,
    input_modes: Vec<String>,
    output_modes: Vec<String>,
    public_key: String,
    signature: String,
}

#[derive(Serialize)]
struct Capability {
    name: String,
    description: String,
}

#[derive(Deserialize)]
struct AgentList {
    agents: Vec<AgentEntry>,
}

#[derive(Deserialize)]
struct AgentEntry {
    name: String,
}

pub struct MarshaldClient {
    base_url: String,
    data_dir: PathBuf,
}

impl MarshaldClient {
    pub fn new(base_url: &str, data_dir: &str) -> Self {
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            data_dir: expand_tilde(data_dir),
        }
    }

    pub async fn register(&self) -> Result<bool> {
        if self.is_registered().await? {
            return Ok(false);
        }

        let kp = self.load_or_create_keypair()?;
        let endpoint = std::env::var("CRACK_NG_PUBLIC_URL")
            .unwrap_or_else(|_| "stdio://crack-ng --mcp-server".to_string());
        let owner = "system";
        let name = "crack-ng";
        let msg = format!("{}|{}|{}", name, endpoint, owner);

        let priv_bytes = hex::decode(&kp.private_key)
            .context("invalid private key hex")?;
        let signing_key = SigningKey::from_bytes(&priv_bytes.try_into().map_err(|_| anyhow::anyhow!("key must be 32 bytes"))?);
        let sig = signing_key.sign(msg.as_bytes());
        let sig_hex = hex::encode(sig.to_bytes());

        let registration = AgentRegistration {
            name: name.to_string(),
            description: "Password cracking engine with hashcat/John integration and cascade attacks".to_string(),
            capabilities: vec![
                Capability { name: "dictionary".to_string(), description: "Dictionary-based cracking".to_string() },
                Capability { name: "bruteforce".to_string(), description: "Brute force attacks".to_string() },
                Capability { name: "rule-based".to_string(), description: "Rule-based mutation attacks".to_string() },
                Capability { name: "mask".to_string(), description: "Mask attacks with pattern discovery".to_string() },
                Capability { name: "cascade".to_string(), description: "Multi-stage cascade orchestration".to_string() },
            ],
            skills: vec!["password-cracking".to_string(), "hashcat".to_string(), "john".to_string(), "cascade".to_string()],
            endpoint,
            protocols: vec!["mcp-stdio".to_string()],
            owner: owner.to_string(),
            input_modes: vec!["application/json".to_string(), "text/plain".to_string()],
            output_modes: vec!["application/json".to_string()],
            public_key: kp.public_key,
            signature: sig_hex,
        };

        let body = serde_json::to_string(&registration)?;
        let url = format!("{}/agents", self.base_url);

        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .build()?;

        let resp = client.post(&url)
            .header("Content-Type", "application/json")
            .body(body)
            .send()
            .await?;

        if resp.status() == 201 {
            Ok(true)
        } else {
            anyhow::bail!("marshald registration: unexpected status {}", resp.status())
        }
    }

    async fn is_registered(&self) -> Result<bool> {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .build()?;

        let resp = client.get(&format!("{}/agents", self.base_url)).send().await?;
        if !resp.status().is_success() {
            return Ok(false);
        }

        let data = resp.text().await?;
        let agent_list: AgentList = serde_json::from_str(&data)?;
        Ok(agent_list.agents.iter().any(|a| a.name == "crack-ng"))
    }

    fn load_or_create_keypair(&self) -> Result<KeyPair> {
        ensure_private_dir(&self.data_dir)?;
        let key_path = self.data_dir.join("marshald_key.json");

        if key_path.exists() {
            let data = fs::read_to_string(&key_path)?;
            let kp: KeyPair = serde_json::from_str(&data)?;
            if !kp.public_key.is_empty() && !kp.private_key.is_empty() {
                return Ok(kp);
            }
        }

        let mut csprng = OsRng;
        let signing_key = SigningKey::generate(&mut csprng);
        let verifying_key: VerifyingKey = signing_key.verifying_key();

        let pub_hex = hex::encode(verifying_key.to_bytes());
        let priv_hex = hex::encode(signing_key.to_bytes());

        let kp = KeyPair {
            public_key: pub_hex.clone(),
            private_key: priv_hex.clone(),
        };

        let kp_json = serde_json::to_string_pretty(&kp)?;
        write_private_file_atomic(&key_path, kp_json.as_bytes())?;

        Ok(kp)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_keypair_created_with_0600_permissions() {
        let dir = TempDir::new().unwrap();
        let client = MarshaldClient::new("https://marshald.internal", dir.path().to_str().unwrap());
        let kp1 = client.load_or_create_keypair().unwrap();
        let kp2 = client.load_or_create_keypair().unwrap();
        assert_eq!(kp1.public_key, kp2.public_key);
        assert_eq!(kp1.private_key, kp2.private_key);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let key_path = dir.path().join("marshald_key.json");
            let mode = fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }
}
