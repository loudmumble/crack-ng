/// Marshald client — registers crack-ng with the Marshald agent marketplace
/// over mTLS and provides task worker primitives (heartbeat, poll, accept,
/// complete, fail).
use anyhow::{anyhow, Context, Result};
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use rand::rngs::OsRng;
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE};
use serde::{Deserialize, Serialize};
use std::fs;
use std::future::Future;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::RwLock;
use std::time::Duration;

const AGENT_NAME: &str = "crack-ng";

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
    #[serde(default)]
    agent_id: String,
    #[serde(default)]
    id: String,
}

#[derive(Deserialize)]
struct RegisterResponse {
    #[serde(default)]
    agent_id: String,
    #[serde(default)]
    id: String,
    #[serde(default)]
    agent: Option<RegisteredAgent>,
}

#[derive(Deserialize)]
struct RegisteredAgent {
    #[serde(default)]
    agent_id: String,
    #[serde(default)]
    id: String,
}

/// A task dispatched by Marshald to this agent.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Task {
    pub task_id: String,
    #[serde(default)]
    pub client_agent_id: String,
    #[serde(default)]
    pub server_agent_id: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub priority: String,
    #[serde(default)]
    pub input_data: String,
    #[serde(default)]
    pub output_data: String,
}

#[derive(Deserialize)]
struct TaskListResponse {
    #[serde(default)]
    tasks: Vec<Task>,
}

/// Mutual-TLS client identity and trust root loaded from PEM files.
#[derive(Debug, Clone)]
pub struct ClientTLSConfig {
    identity_pem: Vec<u8>,
    ca_pem: Vec<u8>,
}

impl ClientTLSConfig {
    /// Load and validate client certificate, private key, and CA root PEM files.
    pub fn from_files(cert_path: &Path, key_path: &Path, ca_path: &Path) -> Result<Self> {
        let cert_pem = fs::read(cert_path)
            .with_context(|| format!("failed to read TLS cert {}", cert_path.display()))?;
        let key_pem = fs::read(key_path)
            .with_context(|| format!("failed to read TLS key {}", key_path.display()))?;
        let ca_pem = fs::read(ca_path)
            .with_context(|| format!("failed to read TLS CA {}", ca_path.display()))?;

        let mut identity_pem = Vec::with_capacity(cert_pem.len() + key_pem.len() + 1);
        identity_pem.extend_from_slice(&cert_pem);
        if !identity_pem.ends_with(b"\n") {
            identity_pem.push(b'\n');
        }
        identity_pem.extend_from_slice(&key_pem);

        // Validate immediately so broken PEM material fails fast.
        let _ = reqwest::Identity::from_pem(&identity_pem)
            .context("invalid mTLS client certificate or private key PEM")?;
        let _ = reqwest::Certificate::from_pem(&ca_pem)
            .context("invalid mTLS CA root certificate PEM")?;

        Ok(Self {
            identity_pem,
            ca_pem,
        })
    }

    /// Resolve TLS material from `CRACK_NG_TLS_CERT`/`KEY`/`CA` env vars or fall
    /// back to `<data_dir>/svid/{cert.pem,key.pem,ca.pem}` when present.
    pub fn from_env_or_dir(data_dir: &Path) -> Result<Option<Self>> {
        let env_or_svid = |var: &str, filename: &str| -> Option<PathBuf> {
            if let Ok(val) = std::env::var(var) {
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    return Some(PathBuf::from(trimmed));
                }
            }
            if !data_dir.as_os_str().is_empty() {
                return Some(data_dir.join("svid").join(filename));
            }
            None
        };

        let (Some(cert_path), Some(key_path), Some(ca_path)) = (
            env_or_svid("CRACK_NG_TLS_CERT", "cert.pem"),
            env_or_svid("CRACK_NG_TLS_KEY", "key.pem"),
            env_or_svid("CRACK_NG_TLS_CA", "ca.pem"),
        ) else {
            return Ok(None);
        };

        if !cert_path.exists() || !key_path.exists() || !ca_path.exists() {
            return Ok(None);
        }

        Self::from_files(&cert_path, &key_path, &ca_path).map(Some)
    }

    fn identity(&self) -> Result<reqwest::Identity> {
        reqwest::Identity::from_pem(&self.identity_pem)
            .context("failed to parse mTLS client identity")
    }

    fn root_ca(&self) -> Result<reqwest::Certificate> {
        reqwest::Certificate::from_pem(&self.ca_pem)
            .context("failed to parse mTLS root CA certificate")
    }
}

fn build_http_client(tls_config: Option<&ClientTLSConfig>) -> Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .use_rustls_tls()
        .timeout(Duration::from_secs(10));
    if let Some(tls) = tls_config {
        builder = builder
            .identity(tls.identity()?)
            .add_root_certificate(tls.root_ca()?)
            .min_tls_version(reqwest::tls::Version::TLS_1_3);
    }
    builder.build().context("failed to build marshald HTTP client")
}

pub struct MarshaldClient {
    base_url: String,
    data_dir: PathBuf,
    api_token: Option<String>,
    http_client: reqwest::Client,
    mtls_enabled: bool,
    agent_id: RwLock<Option<String>>,
}

impl MarshaldClient {
    pub fn new(base_url: &str, data_dir: &str) -> Self {
        let data_path = PathBuf::from(data_dir);
        let tls_config = match ClientTLSConfig::from_env_or_dir(&data_path) {
            Ok(cfg) => cfg,
            Err(e) => {
                eprintln!("[!] marshald: failed to load mTLS config: {}", e);
                None
            }
        };
        let api_token = std::env::var("MARSHALD_API_TOKEN")
            .ok()
            .filter(|t| !t.trim().is_empty());

        Self::with_tls_config(base_url, data_dir, tls_config, api_token).unwrap_or_else(|e| {
            eprintln!("[!] marshald: falling back to default rustls HTTP client: {}", e);
            let http_client = build_http_client(None).expect("rustls HTTP client build");
            Self {
                base_url: base_url.trim_end_matches('/').to_string(),
                data_dir: data_path,
                api_token: None,
                http_client,
                mtls_enabled: false,
                agent_id: RwLock::new(None),
            }
        })
    }

    /// Construct a MarshaldClient with an explicit optional mTLS configuration and bearer token.
    pub fn with_tls_config(
        base_url: &str,
        data_dir: &str,
        tls_config: Option<ClientTLSConfig>,
        api_token: Option<String>,
    ) -> Result<Self> {
        let mtls_enabled = tls_config.is_some();
        let http_client = build_http_client(tls_config.as_ref())?;
        Ok(Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            data_dir: PathBuf::from(data_dir),
            api_token: api_token.filter(|t| !t.trim().is_empty()),
            http_client,
            mtls_enabled,
            agent_id: RwLock::new(None),
        })
    }

    /// Returns true if client-cert mTLS identity and CA root are wired into the HTTP client.
    pub fn has_mtls(&self) -> bool {
        self.mtls_enabled
    }

    /// Returns the agent_id captured during registration or agent list discovery.
    pub fn agent_id(&self) -> Option<String> {
        self.agent_id.read().ok().and_then(|g| g.clone())
    }

    fn set_agent_id(&self, id: String) {
        if id.is_empty() {
            return;
        }
        if let Ok(mut guard) = self.agent_id.write() {
            *guard = Some(id);
        }
    }

    fn apply_auth(&self, req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        if let Some(ref token) = self.api_token {
            req.header(AUTHORIZATION, format!("Bearer {}", token))
        } else {
            req
        }
    }

    pub async fn register(&self) -> Result<()> {
        if self.is_registered().await? {
            println!("[*] marshald: crack-ng already registered");
            return Ok(());
        }

        let kp = self.load_or_create_keypair()?;
        let endpoint = std::env::var("CRACK_NG_PUBLIC_URL")
            .unwrap_or_else(|_| "http://localhost:8443".to_string());
        let owner = "system";
        let name = AGENT_NAME;
        let msg = format!("{}|{}|{}", name, endpoint, owner);

        let priv_bytes = hex::decode(&kp.private_key).context("invalid private key hex")?;
        let signing_key = SigningKey::from_bytes(
            &priv_bytes
                .try_into()
                .map_err(|_| anyhow!("key must be 32 bytes"))?,
        );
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
            skills: vec![
                "password-cracking".to_string(),
                "hashcat".to_string(),
                "john".to_string(),
                "cascade".to_string(),
            ],
            endpoint,
            protocols: vec!["rest".to_string()],
            owner: owner.to_string(),
            input_modes: vec!["application/json".to_string(), "text/plain".to_string()],
            output_modes: vec!["application/json".to_string()],
            public_key: kp.public_key,
            signature: sig_hex,
        };

        let body = serde_json::to_string(&registration)?;
        let url = format!("{}/agents", self.base_url);

        let resp = self
            .apply_auth(self.http_client.post(&url))
            .header(CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .await?;

        let status = resp.status();
        let resp_text = resp.text().await.unwrap_or_default();

        if status.as_u16() == 201 || status.is_success() {
            if let Ok(parsed) = serde_json::from_str::<RegisterResponse>(&resp_text) {
                let id = parsed
                    .agent
                    .as_ref()
                    .and_then(|a| {
                        if !a.agent_id.is_empty() {
                            Some(a.agent_id.clone())
                        } else if !a.id.is_empty() {
                            Some(a.id.clone())
                        } else {
                            None
                        }
                    })
                    .or_else(|| {
                        if !parsed.agent_id.is_empty() {
                            Some(parsed.agent_id)
                        } else if !parsed.id.is_empty() {
                            Some(parsed.id)
                        } else {
                            None
                        }
                    });
                if let Some(agent_id) = id {
                    self.set_agent_id(agent_id);
                }
            }
            println!("[*] marshald: crack-ng registered");
        } else {
            eprintln!("[!] marshald registration: unexpected status {}", status);
        }

        Ok(())
    }

    async fn is_registered(&self) -> Result<bool> {
        let resp = self
            .apply_auth(self.http_client.get(format!("{}/agents", self.base_url)))
            .send()
            .await?;
        if !resp.status().is_success() {
            return Ok(false);
        }

        let data = resp.text().await?;
        let agent_list: AgentList = serde_json::from_str(&data)?;
        for agent in agent_list.agents {
            if agent.name == AGENT_NAME {
                let id = if !agent.agent_id.is_empty() {
                    agent.agent_id
                } else {
                    agent.id
                };
                self.set_agent_id(id);
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Report agent liveness to Marshald (`POST /agents/{id}/heartbeat`).
    pub async fn heartbeat(&self) -> Result<()> {
        let agent_id = self
            .agent_id()
            .ok_or_else(|| anyhow!("marshald: agent not registered"))?;
        let url = format!("{}/agents/{}/heartbeat", self.base_url, agent_id);
        let resp = self
            .apply_auth(self.http_client.post(&url))
            .header(CONTENT_TYPE, "application/json")
            .body("{}")
            .send()
            .await?;
        if !resp.status().is_success() {
            return Err(anyhow!("marshald heartbeat failed: HTTP {}", resp.status()));
        }
        Ok(())
    }

    /// Fetch pending ("submitted") tasks assigned to this agent.
    pub async fn poll_pending_tasks(&self) -> Result<Vec<Task>> {
        let agent_id = self
            .agent_id()
            .ok_or_else(|| anyhow!("marshald: agent not registered"))?;
        let url = format!(
            "{}/tasks?agent_id={}&status=submitted&role=server",
            self.base_url, agent_id
        );
        let resp = self
            .apply_auth(self.http_client.get(&url))
            .send()
            .await?;
        if !resp.status().is_success() {
            return Err(anyhow!(
                "marshald poll_pending_tasks failed: HTTP {}",
                resp.status()
            ));
        }
        let body = resp.text().await?;
        let parsed: TaskListResponse =
            serde_json::from_str(&body).context("failed to parse marshald tasks response")?;
        Ok(parsed.tasks)
    }

    /// Transition a submitted task to "working" (`POST /tasks/{id}/accept`).
    pub async fn accept_task(&self, task_id: &str) -> Result<()> {
        self.transition_task(task_id, "accept", None).await
    }

    /// Mark a working task as "completed" (`POST /tasks/{id}/complete`).
    pub async fn complete_task(&self, task_id: &str, output: &str) -> Result<()> {
        self.transition_task(task_id, "complete", Some(output)).await
    }

    /// Mark a working task as "failed" (`POST /tasks/{id}/fail`).
    pub async fn fail_task(&self, task_id: &str, reason: &str) -> Result<()> {
        self.transition_task(task_id, "fail", Some(reason)).await
    }

    async fn transition_task(
        &self,
        task_id: &str,
        action: &str,
        output_data: Option<&str>,
    ) -> Result<()> {
        if task_id.is_empty() {
            return Err(anyhow!("marshald: empty task_id"));
        }
        let url = format!("{}/tasks/{}/{}", self.base_url, task_id, action);
        let payload = match output_data {
            Some(data) => serde_json::json!({ "output_data": data }),
            None => serde_json::json!({}),
        };
        let resp = self
            .apply_auth(self.http_client.post(&url))
            .header(CONTENT_TYPE, "application/json")
            .json(&payload)
            .send()
            .await?;
        if !resp.status().is_success() {
            return Err(anyhow!(
                "marshald task {} {} failed: HTTP {}",
                task_id,
                action,
                resp.status()
            ));
        }
        Ok(())
    }

    fn load_or_create_keypair(&self) -> Result<KeyPair> {
        fs::create_dir_all(&self.data_dir)?;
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
            public_key: pub_hex,
            private_key: priv_hex,
        };

        let kp_json = serde_json::to_string_pretty(&kp)?;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&key_path)?;
        f.write_all(kp_json.as_bytes())?;

        Ok(kp)
    }
}

/// TaskWorker drives the Marshald heartbeat + poll/accept/dispatch/complete-or-fail cycle.
pub struct TaskWorker {
    client: MarshaldClient,
}

impl TaskWorker {
    pub fn new(client: MarshaldClient) -> Self {
        Self { client }
    }

    pub fn client(&self) -> &MarshaldClient {
        &self.client
    }

    /// Executes a single worker pass: ensures registration, sends a heartbeat,
    /// polls submitted tasks, accepts each task, invokes `dispatch_handler`,
    /// and reports completion or failure.
    pub async fn poll_and_dispatch<F, Fut>(&self, mut dispatch_handler: F) -> Result<usize>
    where
        F: FnMut(Task) -> Fut,
        Fut: Future<Output = Result<String>>,
    {
        if self.client.agent_id().is_none() {
            self.client.register().await?;
        }
        let _ = self.client.heartbeat().await;
        let tasks = self.client.poll_pending_tasks().await?;
        let mut processed = 0usize;
        for task in tasks {
            let task_id = task.task_id.clone();
            self.client.accept_task(&task_id).await?;
            match dispatch_handler(task).await {
                Ok(output) => {
                    self.client.complete_task(&task_id, &output).await?;
                }
                Err(err) => {
                    self.client.fail_task(&task_id, &err.to_string()).await?;
                }
            }
            processed += 1;
        }
        Ok(processed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::process::Command;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[derive(Default)]
    struct MockState {
        registered: bool,
        post_agents: usize,
        heartbeats: usize,
        accepted: Vec<String>,
        completed: HashMap<String, String>,
        failed: HashMap<String, String>,
        pending_tasks: Vec<Task>,
    }

    async fn spawn_mock_marshald(
        expected_token: &'static str,
        assigned_id: &'static str,
        state: Arc<Mutex<MockState>>,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let state = Arc::clone(&state);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 16384];
                    let Ok(n) = socket.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let mut lines = req.lines();
                    let first_line = lines.next().unwrap_or("");
                    let mut parts = first_line.split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let path = parts.next().unwrap_or("");

                    let mut auth_ok = expected_token.is_empty();
                    for line in req.lines() {
                        if line.is_empty() {
                            break;
                        }
                        if let Some((k, v)) = line.split_once(':') {
                            if k.eq_ignore_ascii_case("authorization")
                                && v.trim() == format!("Bearer {}", expected_token)
                            {
                                auth_ok = true;
                            }
                        }
                    }

                    let body_str = req.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");

                    let (status_line, resp_body) = if !auth_ok {
                        ("HTTP/1.1 401 Unauthorized", r#"{"detail":"unauthorized"}"#.to_string())
                    } else if method == "GET" && path == "/agents" {
                        let st = state.lock().unwrap();
                        if st.registered {
                            (
                                "HTTP/1.1 200 OK",
                                format!(
                                    r#"{{"agents":[{{"agent_id":"{}","name":"crack-ng"}}]}}"#,
                                    assigned_id
                                ),
                            )
                        } else {
                            ("HTTP/1.1 200 OK", r#"{"agents":[]}"#.to_string())
                        }
                    } else if method == "POST" && path == "/agents" {
                        let mut st = state.lock().unwrap();
                        st.registered = true;
                        st.post_agents += 1;
                        (
                            "HTTP/1.1 201 Created",
                            format!(
                                r#"{{"agent":{{"agent_id":"{}","name":"crack-ng"}}}}"#,
                                assigned_id
                            ),
                        )
                    } else if method == "POST" && path == format!("/agents/{}/heartbeat", assigned_id) {
                        let mut st = state.lock().unwrap();
                        st.heartbeats += 1;
                        ("HTTP/1.1 200 OK", r#"{"message":"Heartbeat recorded"}"#.to_string())
                    } else if method == "GET" && path.starts_with("/tasks?") {
                        let st = state.lock().unwrap();
                        let json = serde_json::json!({ "tasks": st.pending_tasks }).to_string();
                        ("HTTP/1.1 200 OK", json)
                    } else if method == "POST" && path.starts_with("/tasks/") && path.ends_with("/accept") {
                        let tid = path
                            .trim_start_matches("/tasks/")
                            .trim_end_matches("/accept")
                            .to_string();
                        let mut st = state.lock().unwrap();
                        st.accepted.push(tid.clone());
                        st.pending_tasks.retain(|t| t.task_id != tid);
                        ("HTTP/1.1 200 OK", r#"{"message":"Task accepted"}"#.to_string())
                    } else if method == "POST" && path.starts_with("/tasks/") && path.ends_with("/complete") {
                        let tid = path
                            .trim_start_matches("/tasks/")
                            .trim_end_matches("/complete")
                            .to_string();
                        let v: serde_json::Value = serde_json::from_str(body_str).unwrap_or_default();
                        let out = v["output_data"].as_str().unwrap_or("").to_string();
                        let mut st = state.lock().unwrap();
                        st.completed.insert(tid, out);
                        ("HTTP/1.1 200 OK", r#"{"message":"Task completed"}"#.to_string())
                    } else if method == "POST" && path.starts_with("/tasks/") && path.ends_with("/fail") {
                        let tid = path
                            .trim_start_matches("/tasks/")
                            .trim_end_matches("/fail")
                            .to_string();
                        let v: serde_json::Value = serde_json::from_str(body_str).unwrap_or_default();
                        let reason = v["output_data"].as_str().unwrap_or("").to_string();
                        let mut st = state.lock().unwrap();
                        st.failed.insert(tid, reason);
                        ("HTTP/1.1 200 OK", r#"{"message":"Task failed"}"#.to_string())
                    } else {
                        ("HTTP/1.1 404 Not Found", r#"{"detail":"not found"}"#.to_string())
                    };

                    let response = format!(
                        "{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        status_line,
                        resp_body.len(),
                        resp_body
                    );
                    let _ = socket.write_all(response.as_bytes()).await;
                });
            }
        });
        (format!("http://{}", addr), handle)
    }

    #[tokio::test]
    async fn test_register_heartbeat_and_task_worker_lifecycle() {
        let state = Arc::new(Mutex::new(MockState {
            pending_tasks: vec![
                Task {
                    task_id: "task-1".to_string(),
                    client_agent_id: "orchestrator".to_string(),
                    server_agent_id: "agent-crack-1".to_string(),
                    title: "dictionary-attack".to_string(),
                    description: "crack md5".to_string(),
                    status: "submitted".to_string(),
                    priority: "normal".to_string(),
                    input_data: "hashes.txt".to_string(),
                    output_data: String::new(),
                },
                Task {
                    task_id: "task-2".to_string(),
                    client_agent_id: "orchestrator".to_string(),
                    server_agent_id: "agent-crack-1".to_string(),
                    title: "missing-wordlist".to_string(),
                    description: "should fail".to_string(),
                    status: "submitted".to_string(),
                    priority: "normal".to_string(),
                    input_data: String::new(),
                    output_data: String::new(),
                },
            ],
            ..Default::default()
        }));

        let (base_url, server_handle) =
            spawn_mock_marshald("crack-secret-token", "agent-crack-1", Arc::clone(&state)).await;

        let tmp1 = tempfile::tempdir().expect("tempdir");
        let client = MarshaldClient::with_tls_config(
            &base_url,
            tmp1.path().to_str().unwrap(),
            None,
            Some("crack-secret-token".to_string()),
        )
        .expect("client");

        client.register().await.expect("register");
        assert_eq!(client.agent_id().as_deref(), Some("agent-crack-1"));

        // Second client should pick up agent_id via GET /agents without re-POSTing.
        let tmp2 = tempfile::tempdir().expect("tempdir");
        let client2 = MarshaldClient::with_tls_config(
            &base_url,
            tmp2.path().to_str().unwrap(),
            None,
            Some("crack-secret-token".to_string()),
        )
        .expect("client2");
        client2.register().await.expect("register2");
        assert_eq!(client2.agent_id().as_deref(), Some("agent-crack-1"));
        assert_eq!(state.lock().unwrap().post_agents, 1);

        client.heartbeat().await.expect("heartbeat");
        let pending = client.poll_pending_tasks().await.expect("poll");
        assert_eq!(pending.len(), 2);
        assert_eq!(pending[0].task_id, "task-1");

        client.accept_task("task-1").await.expect("accept");
        client
            .complete_task("task-1", "cracked:password123")
            .await
            .expect("complete");

        // Run TaskWorker on remaining task-2 (simulated error -> fail_task).
        let worker = TaskWorker::new(client);
        let count = worker
            .poll_and_dispatch(|task| async move {
                assert_eq!(task.task_id, "task-2");
                Err(anyhow!("wordlist not found"))
            })
            .await
            .expect("poll_and_dispatch");
        assert_eq!(count, 1);

        {
            let st = state.lock().unwrap();
            assert!(st.heartbeats >= 2);
            assert_eq!(st.accepted, vec!["task-1".to_string(), "task-2".to_string()]);
            assert_eq!(
                st.completed.get("task-1").map(String::as_str),
                Some("cracked:password123")
            );
            assert_eq!(
                st.failed.get("task-2").map(String::as_str),
                Some("wordlist not found")
            );
        }

        server_handle.abort();
    }

    #[test]
    fn test_mtls_client_tls_config_loading_and_validation() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let svid_dir = tmp.path().join("svid");
        fs::create_dir_all(&svid_dir).expect("mkdir svid");

        let ca_key = svid_dir.join("ca.key");
        let ca_pem = svid_dir.join("ca.pem");
        let key_pem = svid_dir.join("key.pem");
        let csr_pem = svid_dir.join("client.csr");
        let cert_pem = svid_dir.join("cert.pem");

        // Generate a self-signed ECDSA CA and leaf certificate via openssl.
        let status = Command::new("openssl")
            .args([
                "req", "-x509", "-newkey", "ec",
                "-pkeyopt", "ec_paramgen_curve:prime256v1",
                "-nodes", "-keyout", ca_key.to_str().unwrap(),
                "-out", ca_pem.to_str().unwrap(),
                "-days", "1", "-subj", "/CN=fleet-test-ca",
            ])
            .output()
            .expect("openssl ca");
        assert!(status.status.success(), "openssl CA generation failed: {}", String::from_utf8_lossy(&status.stderr));

        let status = Command::new("openssl")
            .args([
                "req", "-newkey", "ec",
                "-pkeyopt", "ec_paramgen_curve:prime256v1",
                "-nodes", "-keyout", key_pem.to_str().unwrap(),
                "-out", csr_pem.to_str().unwrap(),
                "-subj", "/CN=crack-ng",
            ])
            .output()
            .expect("openssl csr");
        assert!(status.status.success(), "openssl CSR generation failed: {}", String::from_utf8_lossy(&status.stderr));

        let status = Command::new("openssl")
            .args([
                "x509", "-req", "-in", csr_pem.to_str().unwrap(),
                "-CA", ca_pem.to_str().unwrap(),
                "-CAkey", ca_key.to_str().unwrap(),
                "-CAcreateserial", "-out", cert_pem.to_str().unwrap(),
                "-days", "1",
            ])
            .output()
            .expect("openssl sign");
        assert!(status.status.success(), "openssl leaf sign failed: {}", String::from_utf8_lossy(&status.stderr));

        let tls_cfg = ClientTLSConfig::from_files(&cert_pem, &key_pem, &ca_pem)
            .expect("valid PEM files should load");
        let client = MarshaldClient::with_tls_config(
            "https://127.0.0.1:9443",
            tmp.path().to_str().unwrap(),
            Some(tls_cfg),
            None,
        )
        .expect("mTLS client should build");
        assert!(client.has_mtls());

        // Negative: corrupt PEM must be rejected.
        let bad_cert = svid_dir.join("bad.pem");
        fs::write(&bad_cert, b"not-a-valid-pem").expect("write bad pem");
        assert!(
            ClientTLSConfig::from_files(&bad_cert, &key_pem, &ca_pem).is_err(),
            "corrupt certificate PEM must fail validation"
        );
    }
}
