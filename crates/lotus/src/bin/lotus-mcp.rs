//! Local MCP broker for a Lotus agent.
//!
//! The broker owns the agent's ML-DSA-65 and ML-KEM-768 private keys. The
//! model calls MCP tools; it never sees key material. Enrollment is a pending
//! request that the Bearer approves in the Lotus GUI.

use std::fs;
use std::io::{BufRead, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use lotus_core::aead;
use lotus_core::agent::{
    AgentAuthProof, AgentKey, AgentRequest, ExecRequest, GrantMode, ProposalRequest, ProxyRequest,
    SignedAgentRequest, SignedExecRequest, SignedProposalRequest, SignedProxyRequest,
    SignedSnmpRequest, SnmpOperation, SnmpRequest,
};
use lotus_core::kem::AgentKemKey;
use serde_json::{Value, json};

struct Config {
    vault: String,
    key_dir: PathBuf,
    name: String,
    ca: Option<PathBuf>,
}

struct Broker {
    config: Config,
    client: reqwest::blocking::Client,
    state: Value,
}

impl Broker {
    fn new(config: Config) -> Result<Self, String> {
        fs::create_dir_all(&config.key_dir).map_err(|error| error.to_string())?;
        let client = build_http_client(&config.key_dir, config.ca.as_deref())?;
        let state = read_state(&config.key_dir).unwrap_or_else(|| json!({}));
        let mut broker = Self {
            config,
            client,
            state,
        };
        if let Err(error) = broker.renew_certificate_if_needed() {
            eprintln!("lotus-mcp: certificate renewal skipped: {error}");
        }
        Ok(broker)
    }

    fn tls_paths(&self) -> (PathBuf, PathBuf, PathBuf, PathBuf) {
        (
            self.config.key_dir.join("tls-key.pem"),
            self.config.key_dir.join("tls.csr.pem"),
            self.config.key_dir.join("tls-cert.pem"),
            self.config.key_dir.join("tls-ca.pem"),
        )
    }

    fn ensure_tls_csr(&self) -> Result<String, String> {
        let (key_path, csr_path, _, _) = self.tls_paths();
        if csr_path.exists() {
            return fs::read_to_string(&csr_path).map_err(|error| error.to_string());
        }
        let key = if key_path.exists() {
            let pem = fs::read_to_string(&key_path).map_err(|error| error.to_string())?;
            rcgen::KeyPair::from_pem(&pem).map_err(|error| error.to_string())?
        } else {
            let key = rcgen::KeyPair::generate().map_err(|error| error.to_string())?;
            write_private(&key_path, key.serialize_pem().as_bytes())?;
            key
        };
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new())
            .map_err(|error| error.to_string())?;
        params.distinguished_name = rcgen::DistinguishedName::new();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "lotus-agent");
        let csr = params
            .serialize_request(&key)
            .map_err(|error| error.to_string())?;
        let pem = csr.pem().map_err(|error| error.to_string())?;
        write_private(&csr_path, pem.as_bytes())?;
        Ok(pem)
    }

    fn save_tls_material(&mut self, certificate_pem: &str, ca_pem: &str) -> Result<(), String> {
        let (_, _, cert_path, ca_path) = self.tls_paths();
        write_private(&cert_path, certificate_pem.as_bytes())?;
        write_private(&ca_path, ca_pem.as_bytes())?;
        self.client = build_http_client(&self.config.key_dir, self.config.ca.as_deref())?;
        Ok(())
    }

    fn renew_certificate_if_needed(&mut self) -> Result<(), String> {
        if self.state.get("agent_id").and_then(Value::as_str).is_none() {
            return Ok(());
        }
        let (_, _, cert_path, _) = self.tls_paths();
        let metadata = match fs::metadata(&cert_path) {
            Ok(metadata) => metadata,
            Err(_) => return self.renew_certificate(),
        };
        let age = metadata
            .modified()
            .ok()
            .and_then(|modified| modified.elapsed().ok())
            .map(|elapsed| elapsed.as_secs())
            .unwrap_or(0);
        if age < 60 * 24 * 60 * 60 {
            return Ok(());
        }
        self.renew_certificate()
    }

    fn renew_certificate(&mut self) -> Result<(), String> {
        let agent_id = self
            .state
            .get("agent_id")
            .and_then(Value::as_str)
            .ok_or_else(|| "agent is not enrolled yet".to_owned())?
            .to_owned();
        let csr_pem = self.ensure_tls_csr()?;
        let signing = self.signing_key()?;
        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce).map_err(|_| "randomness".to_owned())?;
        let issued_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| "clock".to_owned())?
            .as_secs() as i64;
        let request = lotus_core::agent::CertificateRequest {
            agent_id,
            csr_pem,
            nonce: hex::encode(nonce),
            issued_at,
        };
        let signature = signing.sign(&request).map_err(|error| error.to_string())?;
        let response = self.request(
            "POST",
            "/agent/certificate",
            Some(json!({"request": request, "signature": signature})),
            true,
        )?;
        let certificate_pem = response
            .get("certificate_pem")
            .and_then(Value::as_str)
            .ok_or_else(|| "no certificate in response".to_owned())?;
        let ca_pem = response
            .get("ca_certificate_pem")
            .and_then(Value::as_str)
            .ok_or_else(|| "no CA in response".to_owned())?;
        self.save_tls_material(certificate_pem, ca_pem)
    }

    fn save_state(&self) -> Result<(), String> {
        write_private(
            &self.config.key_dir.join("state.json"),
            serde_json::to_vec_pretty(&self.state)
                .map_err(|error| error.to_string())?
                .as_slice(),
        )
    }

    fn signing_key(&self) -> Result<AgentKey, String> {
        let path = self.config.key_dir.join("signing.seed");
        let seed = fs::read_to_string(&path)
            .map_err(|_| "agent signing key is missing; run enroll".to_owned())?;
        let seed = hex::decode(seed.trim()).map_err(|_| "bad signing seed".to_owned())?;
        AgentKey::from_seed(&seed).map_err(|error| error.to_string())
    }

    fn kem_key(&self) -> Result<AgentKemKey, String> {
        let path = self.config.key_dir.join("kem.seed");
        let seed = fs::read_to_string(&path)
            .map_err(|_| "agent ML-KEM key is missing; run enroll".to_owned())?;
        let seed = hex::decode(seed.trim()).map_err(|_| "bad ML-KEM seed".to_owned())?;
        AgentKemKey::from_seed(&seed).map_err(|error| error.to_string())
    }

    fn ensure_keys(&self) -> Result<(AgentKey, AgentKemKey), String> {
        let signing_path = self.config.key_dir.join("signing.seed");
        let kem_path = self.config.key_dir.join("kem.seed");
        let signing = if signing_path.exists() {
            self.signing_key()?
        } else {
            let key = AgentKey::generate();
            write_private(&signing_path, key.seed_hex().as_bytes())?;
            key
        };
        let kem = if kem_path.exists() {
            self.kem_key()?
        } else {
            let key = AgentKemKey::generate();
            write_private(&kem_path, key.seed_hex().as_bytes())?;
            key
        };
        Ok((signing, kem))
    }

    fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<Value>,
        agent: bool,
    ) -> Result<Value, String> {
        let url = format!("{}{}", self.config.vault.trim_end_matches('/'), path);
        let mut request = match method {
            "GET" => self.client.get(&url),
            "POST" => self.client.post(&url),
            _ => return Err("unsupported method".to_owned()),
        };
        if agent {
            let agent_id = self
                .state
                .get("agent_id")
                .and_then(Value::as_str)
                .ok_or_else(|| "agent is not enrolled yet".to_owned())?;
            let signing = self.signing_key()?;
            let mut nonce = [0u8; 16];
            getrandom::fill(&mut nonce).map_err(|_| "randomness".to_owned())?;
            let issued_at = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| "clock".to_owned())?
                .as_secs() as i64;
            let proof = AgentAuthProof {
                agent_id: agent_id.to_owned(),
                method: method.to_owned(),
                path: path.to_owned(),
                issued_at,
                nonce: hex::encode(nonce),
            };
            let signature = signing.sign(&proof).map_err(|error| error.to_string())?;
            request = request
                .header("X-Lotus-Agent", agent_id)
                .header("X-Lotus-Agent-Issued-At", issued_at.to_string())
                .header("X-Lotus-Agent-Nonce", proof.nonce)
                .header("X-Lotus-Agent-Signature", signature);
        }
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().map_err(|error| error.to_string())?;
        let status = response.status();
        let text = response.text().map_err(|error| error.to_string())?;
        if !status.is_success() {
            return Err(format!("Lotus {}: {}", status.as_u16(), text.trim()));
        }
        serde_json::from_str(&text).map_err(|error| format!("bad Lotus response: {error}"))
    }

    fn enroll(&mut self, name: Option<&str>) -> Result<Value, String> {
        if let Some(agent_id) = self.state.get("agent_id").and_then(Value::as_str) {
            return Ok(json!({"status": "enrolled", "agent_id": agent_id}));
        }
        let name = name.unwrap_or(&self.config.name);
        let (signing, kem) = self.ensure_keys()?;
        let csr_pem = self.ensure_tls_csr()?;
        let mut nonce = [0u8; 32];
        getrandom::fill(&mut nonce).map_err(|_| "randomness".to_owned())?;
        let response = self.request(
            "POST",
            "/agent/enroll/request",
            Some(json!({
                "name": name,
                "public_key": signing.verifying_key_hex(),
                "kem_public_key": kem.public_key_hex(),
                "nonce": hex::encode(nonce),
                "csr_pem": csr_pem,
            })),
            false,
        )?;
        self.state["request_id"] = response["request_id"].clone();
        self.state["code"] = response["code"].clone();
        self.state["expires_at"] = response["expires_at"].clone();
        self.save_state()?;
        Ok(json!({
            "status": "pending",
            "request_id": response["request_id"],
            "code": response["code"],
            "expires_at": response["expires_at"],
            "message": "Approve this agent in the Lotus GUI after checking the code."
        }))
    }

    fn enrollment_status(&mut self) -> Result<Value, String> {
        if let Some(agent_id) = self.state.get("agent_id").and_then(Value::as_str) {
            return Ok(json!({"status": "approved", "agent_id": agent_id}));
        }
        let request_id = self
            .state
            .get("request_id")
            .and_then(Value::as_str)
            .ok_or_else(|| "no enrollment request; run enroll".to_owned())?
            .to_owned();
        let response = self.request("GET", &format!("/agent/enroll/{request_id}"), None, false)?;
        if response.get("status").and_then(Value::as_str) == Some("approved")
            && let Some(agent_id) = response.get("agent_id").and_then(Value::as_str)
        {
            if let (Some(certificate), Some(ca)) = (
                response.get("certificate_pem").and_then(Value::as_str),
                response.get("ca_certificate_pem").and_then(Value::as_str),
            ) {
                self.save_tls_material(certificate, ca)?;
            }
            self.state["agent_id"] = json!(agent_id);
            self.save_state()?;
        }
        Ok(response)
    }

    fn whoami(&self) -> Result<Value, String> {
        self.request("GET", "/agent/whoami", None, true)
    }

    fn list_credentials(&self) -> Result<Value, String> {
        self.request("GET", "/agent/items", None, true)
    }

    fn unlock(&self, group_id: Option<String>) -> Result<Value, String> {
        let agent_id = self
            .state
            .get("agent_id")
            .and_then(Value::as_str)
            .ok_or_else(|| "agent is not enrolled yet".to_owned())?
            .to_owned();
        let groups = self.request("GET", "/agent/unlock/groups", None, true)?;
        let wraps = groups
            .get("groups")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        if group_id.is_none()
            && let Some(wrap) = groups.get("agent").filter(|wrap| !wrap.is_null())
        {
            let ciphertext = hex::decode(wrap["kem_ciphertext"].as_str().ok_or("bad wrap")?)
                .map_err(|_| "bad KEM ciphertext".to_owned())?;
            let shared = self
                .kem_key()?
                .decapsulate(&ciphertext)
                .map_err(|error| error.to_string())?;
            let nonce: [u8; aead::NONCE_LEN] =
                hex::decode(wrap["nonce"].as_str().ok_or("bad nonce")?)
                    .map_err(|_| "bad nonce".to_owned())?
                    .try_into()
                    .map_err(|_| "bad nonce length".to_owned())?;
            let wrapped = hex::decode(wrap["ciphertext"].as_str().ok_or("bad ciphertext")?)
                .map_err(|_| "bad ciphertext".to_owned())?;
            let aad = format!("lotus-bearer:agent-unlock-wrap:v1:{agent_id}");
            let agent_key = aead::open(&shared, &nonce, aad.as_bytes(), &wrapped)
                .map_err(|_| "could not unwrap agent key".to_owned())?;
            return self.request(
                "POST",
                "/agent/unlock",
                Some(json!({"agent_key": hex::encode(agent_key)})),
                true,
            );
        }
        let chosen = match group_id {
            Some(group_id) => wraps.iter().find(|wrap| wrap["group_id"] == group_id),
            None => wraps.first(),
        }
        .ok_or_else(|| "agent has no unlock-group wrap".to_owned())?;
        let group_id = chosen["group_id"]
            .as_str()
            .ok_or("bad unlock wrap")?
            .to_owned();
        let kind = chosen
            .get("kind")
            .and_then(Value::as_str)
            .unwrap_or("group");
        let ciphertext = hex::decode(chosen["kem_ciphertext"].as_str().ok_or("bad wrap")?)
            .map_err(|_| "bad KEM ciphertext".to_owned())?;
        let shared = self
            .kem_key()?
            .decapsulate(&ciphertext)
            .map_err(|error| error.to_string())?;
        let nonce: [u8; aead::NONCE_LEN] =
            hex::decode(chosen["nonce"].as_str().ok_or("bad nonce")?)
                .map_err(|_| "bad nonce".to_owned())?
                .try_into()
                .map_err(|_| "bad nonce length".to_owned())?;
        let wrapped = hex::decode(chosen["ciphertext"].as_str().ok_or("bad ciphertext")?)
            .map_err(|_| "bad ciphertext".to_owned())?;
        let aad = match kind {
            "agent_group" => {
                format!("lotus-bearer:agent-group-agent-wrap:v1:{group_id}:{agent_id}")
            }
            _ => format!("lotus-bearer:group-agent-wrap:v1:{group_id}:{agent_id}"),
        };
        let group_key = aead::open(&shared, &nonce, aad.as_bytes(), &wrapped)
            .map_err(|_| "could not unwrap group key".to_owned())?;
        self.request(
            "POST",
            "/agent/unlock",
            Some(json!({"group_id": group_id, "group_key": hex::encode(group_key)})),
            true,
        )
    }

    fn request_grant(
        &self,
        item_id: &str,
        mode: GrantMode,
        purpose: &str,
        ttl_s: u64,
    ) -> Result<Value, String> {
        let agent_id = self
            .state
            .get("agent_id")
            .and_then(Value::as_str)
            .ok_or_else(|| "agent is not enrolled yet".to_owned())?
            .to_owned();
        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce).map_err(|_| "randomness".to_owned())?;
        let request = AgentRequest {
            agent_id,
            item_id: item_id.to_owned(),
            mode,
            purpose: purpose.to_owned(),
            ttl_s,
            nonce: hex::encode(nonce),
            issued_at: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| "clock".to_owned())?
                .as_secs() as i64,
        };
        let signature = self
            .signing_key()?
            .sign(&request)
            .map_err(|error| error.to_string())?;
        let signed = SignedAgentRequest { request, signature };
        self.request("POST", "/agent/request", Some(json!(signed)), true)
    }

    fn ssh_exec(&self, args: &Value) -> Result<Value, String> {
        let item_id = args
            .get("item_id")
            .and_then(Value::as_str)
            .ok_or_else(|| "item_id is required".to_owned())?;
        let asset_id = args
            .get("asset_id")
            .and_then(Value::as_str)
            .ok_or_else(|| "asset_id is required".to_owned())?;
        let target = args
            .get("target")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let sudo = args.get("sudo").and_then(Value::as_bool).unwrap_or(false);
        let port = match args.get("port").and_then(Value::as_u64).unwrap_or(0) {
            0..=65535 => args.get("port").and_then(Value::as_u64).unwrap_or(0) as u16,
            _ => return Err("port must be between 1 and 65535".to_owned()),
        };
        let command: Vec<String> = args
            .get("command")
            .and_then(Value::as_array)
            .ok_or_else(|| "command array is required".to_owned())?
            .iter()
            .map(|value| {
                value
                    .as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| "command entries must be strings".to_owned())
            })
            .collect::<Result<_, _>>()?;
        let timeout_s = args
            .get("timeout_s")
            .and_then(Value::as_u64)
            .unwrap_or(30)
            .clamp(1, 300);
        let grant = self.request_grant(item_id, GrantMode::Grant, "brokered SSH", 60)?;
        let grant_id = grant
            .get("grant_id")
            .and_then(Value::as_str)
            .ok_or_else(|| "Lotus did not issue a grant".to_owned())?
            .to_owned();
        let agent_id = self
            .state
            .get("agent_id")
            .and_then(Value::as_str)
            .ok_or_else(|| "agent is not enrolled yet".to_owned())?
            .to_owned();
        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce).map_err(|_| "randomness".to_owned())?;
        let request = ExecRequest {
            agent_id,
            item_id: item_id.to_owned(),
            grant_id,
            asset_id: asset_id.to_owned(),
            target,
            port,
            command,
            nonce: hex::encode(nonce),
            issued_at: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| "clock".to_owned())?
                .as_secs() as i64,
            timeout_s,
            sudo,
        };
        let signature = self
            .signing_key()?
            .sign(&request)
            .map_err(|error| error.to_string())?;
        let signed = SignedExecRequest { request, signature };
        self.request("POST", "/agent/exec", Some(json!(signed)), true)
    }

    fn snmp_request(&self, args: &Value) -> Result<Value, String> {
        let item_id = args
            .get("item_id")
            .and_then(Value::as_str)
            .ok_or_else(|| "item_id is required".to_owned())?;
        let asset_id = args
            .get("asset_id")
            .and_then(Value::as_str)
            .ok_or_else(|| "asset_id is required".to_owned())?;
        let target = args
            .get("target")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let port = match args.get("port").and_then(Value::as_u64).unwrap_or(0) {
            0..=65535 => args.get("port").and_then(Value::as_u64).unwrap_or(0) as u16,
            _ => return Err("port must be between 1 and 65535".to_owned()),
        };
        let operation = match args
            .get("operation")
            .and_then(Value::as_str)
            .unwrap_or("get")
        {
            "get" => SnmpOperation::Get,
            "walk" => SnmpOperation::Walk,
            other => return Err(format!("unknown SNMP operation {other}")),
        };
        let oids: Vec<String> = args
            .get("oids")
            .and_then(Value::as_array)
            .ok_or_else(|| "oids array is required".to_owned())?
            .iter()
            .map(|value| {
                value
                    .as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| "OID entries must be strings".to_owned())
            })
            .collect::<Result<_, _>>()?;
        if oids.is_empty() {
            return Err("at least one OID is required".to_owned());
        }
        let timeout_s = args
            .get("timeout_s")
            .and_then(Value::as_u64)
            .unwrap_or(10)
            .clamp(1, 60);
        let grant = self.request_grant(item_id, GrantMode::Grant, "SNMPv3", 60)?;
        let grant_id = grant
            .get("grant_id")
            .and_then(Value::as_str)
            .ok_or_else(|| "Lotus did not issue a grant".to_owned())?
            .to_owned();
        let agent_id = self
            .state
            .get("agent_id")
            .and_then(Value::as_str)
            .ok_or_else(|| "agent is not enrolled yet".to_owned())?
            .to_owned();
        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce).map_err(|_| "randomness".to_owned())?;
        let request = SnmpRequest {
            agent_id,
            item_id: item_id.to_owned(),
            grant_id,
            asset_id: asset_id.to_owned(),
            target,
            port,
            operation,
            oids,
            nonce: hex::encode(nonce),
            issued_at: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| "clock".to_owned())?
                .as_secs() as i64,
            timeout_s,
        };
        let signature = self
            .signing_key()?
            .sign(&request)
            .map_err(|error| error.to_string())?;
        let signed = SignedSnmpRequest { request, signature };
        self.request("POST", "/agent/snmp", Some(json!(signed)), true)
    }

    fn proxy_request(&self, args: &Value) -> Result<Value, String> {
        let item_id = args
            .get("item_id")
            .and_then(Value::as_str)
            .ok_or_else(|| "item_id is required".to_owned())?;
        let method = args
            .get("method")
            .and_then(Value::as_str)
            .ok_or_else(|| "method is required".to_owned())?
            .to_owned();
        let url = args
            .get("url")
            .and_then(Value::as_str)
            .ok_or_else(|| "url is required".to_owned())?
            .to_owned();
        let body = args.get("body").and_then(Value::as_str).map(str::to_owned);
        let grant = self.request_grant(item_id, GrantMode::Proxy, "HTTP proxy", 60)?;
        let grant_id = grant
            .get("grant_id")
            .and_then(Value::as_str)
            .ok_or_else(|| "Lotus did not issue a grant".to_owned())?
            .to_owned();
        let agent_id = self
            .state
            .get("agent_id")
            .and_then(Value::as_str)
            .ok_or_else(|| "agent is not enrolled yet".to_owned())?
            .to_owned();
        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce).map_err(|_| "randomness".to_owned())?;
        let request = ProxyRequest {
            agent_id,
            grant_id,
            method,
            url,
            body,
            nonce: hex::encode(nonce),
            issued_at: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| "clock".to_owned())?
                .as_secs() as i64,
        };
        let signature = self
            .signing_key()?
            .sign(&request)
            .map_err(|error| error.to_string())?;
        let signed = SignedProxyRequest { request, signature };
        self.request("POST", "/agent/proxy", Some(json!(signed)), true)
    }

    fn propose_change(&self, args: &Value) -> Result<Value, String> {
        let agent_id = self
            .state
            .get("agent_id")
            .and_then(Value::as_str)
            .ok_or_else(|| "agent is not enrolled yet".to_owned())?
            .to_owned();
        let kind = args
            .get("kind")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| "kind is required".to_owned())?
            .to_owned();
        let title = args
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let data = args
            .get("data")
            .cloned()
            .ok_or_else(|| "data is required".to_owned())?;
        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce).map_err(|_| "randomness".to_owned())?;
        let request = ProposalRequest {
            agent_id,
            kind,
            title,
            data,
            nonce: hex::encode(nonce),
            issued_at: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| "clock".to_owned())?
                .as_secs() as i64,
        };
        let signature = self
            .signing_key()?
            .sign(&request)
            .map_err(|error| error.to_string())?;
        let signed = SignedProposalRequest { request, signature };
        self.request("POST", "/agent/proposals", Some(json!(signed)), true)
    }

    fn list_proposals(&self) -> Result<Value, String> {
        self.request("GET", "/agent/proposals", None, true)
    }

    fn get_proposal(&self, id: &str) -> Result<Value, String> {
        self.request("GET", &format!("/agent/proposals/{id}"), None, true)
    }

    fn withdraw_proposal(&self, id: &str) -> Result<Value, String> {
        self.request(
            "POST",
            &format!("/agent/proposals/{id}/withdraw"),
            None,
            true,
        )
    }
}

fn build_http_client(
    key_dir: &Path,
    ca: Option<&Path>,
) -> Result<reqwest::blocking::Client, String> {
    let mut builder = reqwest::blocking::Client::builder();
    if let Some(ca) = ca {
        let pem = fs::read(ca).map_err(|error| format!("CA: {error}"))?;
        let cert = reqwest::Certificate::from_pem(&pem)
            .map_err(|error| format!("CA certificate: {error}"))?;
        builder = builder.add_root_certificate(cert);
    } else {
        let tls_ca = key_dir.join("tls-ca.pem");
        if tls_ca.exists() {
            let pem = fs::read(&tls_ca).map_err(|error| format!("CA: {error}"))?;
            if let Ok(cert) = reqwest::Certificate::from_pem(&pem) {
                builder = builder.add_root_certificate(cert);
            }
        }
    }
    let cert_path = key_dir.join("tls-cert.pem");
    let key_path = key_dir.join("tls-key.pem");
    if cert_path.exists() && key_path.exists() {
        let mut pem =
            fs::read(&cert_path).map_err(|error| format!("client certificate: {error}"))?;
        pem.extend(fs::read(&key_path).map_err(|error| format!("client key: {error}"))?);
        let identity = reqwest::Identity::from_pem(&pem)
            .map_err(|error| format!("client identity: {error}"))?;
        builder = builder.identity(identity);
    }
    builder.build().map_err(|error| error.to_string())
}

fn read_state(dir: &Path) -> Option<Value> {
    let text = fs::read_to_string(dir.join("state.json")).ok()?;
    serde_json::from_str(&text).ok()
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .map_err(|error| error.to_string())?;
    file.write_all(bytes).map_err(|error| error.to_string())?;
    file.write_all(b"\n").map_err(|error| error.to_string())
}

fn tool(name: &str, description: &str, schema: Value) -> Value {
    json!({
        "name": name,
        "description": description,
        "inputSchema": schema,
    })
}

fn tools() -> Value {
    json!([
        tool(
            "enroll",
            "Create this agent's keys and request approval in the Lotus GUI.",
            json!({"type":"object","properties":{"name":{"type":"string"}},"additionalProperties":false})
        ),
        tool(
            "enrollment_status",
            "Check whether the Bearer approved the pending enrollment.",
            json!({"type":"object","properties":{},"additionalProperties":false})
        ),
        tool(
            "whoami",
            "Return this agent's Lotus identity and status.",
            json!({"type":"object","properties":{},"additionalProperties":false})
        ),
        tool(
            "list_credentials",
            "List credentials this agent is allowed to use, including each item's type and supported use modes.",
            json!({"type":"object","properties":{},"additionalProperties":false})
        ),
        tool(
            "unlock",
            "Unlock the vault using this agent's ML-KEM-768 unlock-group wrap.",
            json!({"type":"object","properties":{"group_id":{"type":"string"}},"additionalProperties":false})
        ),
        tool(
            "ssh_exec",
            "Use an SSH credential against an authorized IP/subnet or domain asset without receiving it. For an IP/subnet, pass target inside its CIDR and any SSH port; for a domain, target is optional and must match the name or wildcard. Lotus runs the command and returns only its output. Set sudo to true to run the command through sudo -S using the credential's sudo password; the credential must have a sudo password configured.",
            json!({
                "type":"object",
                "properties":{
                    "item_id":{"type":"string"},
                    "asset_id":{"type":"string"},
                    "target":{"type":"string"},
                    "port":{"type":"integer","minimum":1,"maximum":65535},
                    "command":{"type":"array","items":{"type":"string"},"minItems":1},
                    "timeout_s":{"type":"integer","minimum":1,"maximum":300},
                    "sudo":{"type":"boolean"}
                },
                "required":["item_id","asset_id","command"],
                "additionalProperties":false
            })
        ),
        tool(
            "snmp_request",
            "Use an SNMPv3 credential against an authorized asset without receiving it. operation is get or walk; OIDs are numeric dotted strings. Auth: MD5, SHA-1, SHA-224, SHA-256, SHA-384 or SHA-512; privacy: DES, AES-128, AES-192 or AES-256. Lotus polls the device and returns typed varbinds; the secret is never returned.",
            json!({
                "type":"object",
                "properties":{
                    "item_id":{"type":"string"},
                    "asset_id":{"type":"string"},
                    "target":{"type":"string"},
                    "port":{"type":"integer","minimum":1,"maximum":65535},
                    "operation":{"type":"string","enum":["get","walk"]},
                    "oids":{"type":"array","items":{"type":"string"},"minItems":1,"maxItems":32},
                    "timeout_s":{"type":"integer","minimum":1,"maximum":60}
                },
                "required":["item_id","asset_id","oids"],
                "additionalProperties":false
            })
        ),
        tool(
            "proxy_request",
            "Use a proxied credential without receiving it. Lotus sends the HTTP request, authenticates with the credential, and returns the response. If an explicit route exists it is used; otherwise Lotus resolves an ephemeral route from the credential's effective asset alignment for this URL. Password credentials use form login; API tokens use a configurable header and optional prefix, defaulting to a raw Authorization header; the secret is never returned.",
            json!({
                "type":"object",
                "properties":{
                    "item_id":{"type":"string"},
                    "method":{"type":"string"},
                    "url":{"type":"string"},
                    "body":{"type":"string"}
                },
                "required":["item_id","method","url"],
                "additionalProperties":false
            })
        ),
        tool(
            "propose_change",
            "Stage a change for the Bearer to review and approve in the Lotus GUI. Kinds: credential.create, credential.update, asset.create, asset.update, asset_group.create, asset_group.update, environment.create, environment.update, host_key.trust. Credential proposals may include a write-only `secret` (aliases: password, token, api_key, private_key); it is encrypted at rest and never returned in the proposal diff or list. host_key.trust stages a public SSH host key and fingerprint; approval adds it to Brokered SSH known_hosts. Unknown host-key failures from ssh_exec create this proposal automatically.",
            json!({
                "type":"object",
                "properties":{
                    "kind":{"type":"string"},
                    "title":{"type":"string"},
                    "data":{"type":"object"}
                },
                "required":["kind","data"],
                "additionalProperties":false
            })
        ),
        tool(
            "list_proposals",
            "List this agent's staged proposals and their status.",
            json!({"type":"object","properties":{},"additionalProperties":false})
        ),
        tool(
            "get_proposal",
            "Read one of this agent's staged proposals, including the current/proposed diff.",
            json!({"type":"object","properties":{"id":{"type":"string"}},"required":["id"],"additionalProperties":false})
        ),
        tool(
            "withdraw_proposal",
            "Withdraw a pending proposal owned by this agent.",
            json!({"type":"object","properties":{"id":{"type":"string"}},"required":["id"],"additionalProperties":false})
        ),
    ])
}

fn tool_result(value: Result<Value, String>) -> Value {
    match value {
        Ok(value) => json!({
            "content": [{"type": "text", "text": serde_json::to_string_pretty(&value).unwrap_or_else(|_| "{}".into())}],
            "isError": false,
        }),
        Err(error) => json!({
            "content": [{"type": "text", "text": error}],
            "isError": true,
        }),
    }
}

fn response(id: Value, result: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

fn error(id: Value, code: i64, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

fn main() {
    let mut vault = std::env::var("LOTUS_VAULT_URL")
        .unwrap_or_else(|_| "https://vault.example.com:9443".to_owned());
    let mut key_dir = std::env::var_os("LOTUS_AGENT_KEY_DIR")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".lotus/agent")))
        .unwrap_or_else(|| PathBuf::from("agent"));
    let mut name = std::env::var("LOTUS_AGENT_NAME").unwrap_or_else(|_| "agent".to_owned());
    let mut ca = std::env::var_os("LOTUS_AGENT_CA").map(PathBuf::from);
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--vault" => vault = args.next().unwrap_or_default(),
            "--key-dir" => key_dir = PathBuf::from(args.next().unwrap_or_default()),
            "--name" => name = args.next().unwrap_or(name),
            "--ca" => ca = args.next().map(PathBuf::from),
            "--help" | "-h" => {
                println!("lotus-mcp --vault <url> [--key-dir <dir>] [--name <agent>] [--ca <pem>]");
                return;
            }
            other => {
                eprintln!("unknown argument {other}");
                std::process::exit(2);
            }
        }
    }
    let config = Config {
        vault,
        key_dir,
        name,
        ca,
    };
    let mut broker = match Broker::new(config) {
        Ok(broker) => broker,
        Err(error) => {
            eprintln!("lotus-mcp: {error}");
            std::process::exit(1);
        }
    };
    let stdin = std::io::stdin();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Ok(message) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let id = message.get("id").cloned().unwrap_or(Value::Null);
        let method = message.get("method").and_then(Value::as_str).unwrap_or("");
        let result = match method {
            "initialize" => response(
                id,
                json!({
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "lotus-mcp", "version": env!("CARGO_PKG_VERSION")}
                }),
            ),
            "tools/list" => response(id, json!({"tools": tools()})),
            "tools/call" => {
                let params = message.get("params").cloned().unwrap_or_else(|| json!({}));
                let name = params.get("name").and_then(Value::as_str).unwrap_or("");
                let arguments = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                let value = match name {
                    "enroll" => broker.enroll(arguments.get("name").and_then(Value::as_str)),
                    "enrollment_status" => broker.enrollment_status(),
                    "whoami" => broker.whoami(),
                    "list_credentials" => broker.list_credentials(),
                    "unlock" => broker.unlock(
                        arguments
                            .get("group_id")
                            .and_then(Value::as_str)
                            .map(str::to_owned),
                    ),
                    "ssh_exec" => broker.ssh_exec(&arguments),
                    "snmp_request" => broker.snmp_request(&arguments),
                    "proxy_request" => broker.proxy_request(&arguments),
                    "propose_change" => broker.propose_change(&arguments),
                    "list_proposals" => broker.list_proposals(),
                    "get_proposal" => arguments
                        .get("id")
                        .and_then(Value::as_str)
                        .ok_or_else(|| "id is required".to_owned())
                        .and_then(|id| broker.get_proposal(id)),
                    "withdraw_proposal" => arguments
                        .get("id")
                        .and_then(Value::as_str)
                        .ok_or_else(|| "id is required".to_owned())
                        .and_then(|id| broker.withdraw_proposal(id)),
                    other => Err(format!("unknown tool {other}")),
                };
                response(id, tool_result(value))
            }
            "notifications/initialized" | "notifications/cancelled" => continue,
            _ => error(id, -32601, "method not found"),
        };
        println!("{}", serde_json::to_string(&result).unwrap_or_default());
        let _ = std::io::stdout().flush();
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn broker_exposes_the_brokered_modes() {
        let names: Vec<String> = super::tools()
            .as_array()
            .expect("tools")
            .iter()
            .map(|tool| tool["name"].as_str().expect("name").to_owned())
            .collect();
        assert!(names.contains(&"proxy_request".to_owned()));
        assert!(names.contains(&"ssh_exec".to_owned()));
        assert!(names.contains(&"snmp_request".to_owned()));
        assert!(names.contains(&"list_credentials".to_owned()));
        assert!(names.contains(&"propose_change".to_owned()));
        assert!(names.contains(&"list_proposals".to_owned()));
        assert!(names.contains(&"withdraw_proposal".to_owned()));
        assert!(!names.contains(&"request_credential".to_owned()));
        assert!(!names.contains(&"redeem_credential".to_owned()));
        assert_eq!(names.len(), 12);
    }
}
