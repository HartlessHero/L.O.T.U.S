//! Agent identity, policies and grants. Signatures use ML-DSA-65.

use std::collections::BTreeMap;

use ml_dsa::{
    EncodedSignature, Generate, KeyExport, KeyInit, Keypair, MlDsa65, Signature, SignatureEncoding,
    Signer, SigningKey, Verifier, VerifyingKey,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::audit::canonical_json;
use crate::error::Error;

pub const MAX_TTL_SECONDS: u64 = 3_600;
pub const MAX_USES: u32 = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GrantMode {
    Deny,
    Grant,
    Proxy,
}

impl GrantMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Deny => "deny",
            Self::Grant => "grant",
            Self::Proxy => "proxy",
        }
    }

    pub fn parse(value: &str) -> Result<Self, Error> {
        match value {
            "deny" => Ok(Self::Deny),
            "grant" => Ok(Self::Grant),
            "proxy" => Ok(Self::Proxy),
            _ => Err(Error::UnsupportedSuite("unknown grant mode".into())),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AgentStatus {
    Active,
    Disabled,
    Revoked,
}

impl AgentStatus {
    pub fn parse(value: &str) -> Result<Self, Error> {
        match value {
            "active" => Ok(Self::Active),
            "disabled" => Ok(Self::Disabled),
            "revoked" => Ok(Self::Revoked),
            _ => Err(Error::UnsupportedSuite("unknown agent status".into())),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GrantStatus {
    Pending,
    Active,
    Spent,
    Expired,
    Revoked,
    Denied,
}

impl GrantStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Active => "active",
            Self::Spent => "spent",
            Self::Expired => "expired",
            Self::Revoked => "revoked",
            Self::Denied => "denied",
        }
    }

    pub fn parse(value: &str) -> Result<Self, Error> {
        match value {
            "pending" => Ok(Self::Pending),
            "active" => Ok(Self::Active),
            "spent" => Ok(Self::Spent),
            "expired" => Ok(Self::Expired),
            "revoked" => Ok(Self::Revoked),
            "denied" => Ok(Self::Denied),
            _ => Err(Error::UnsupportedSuite("unknown grant status".into())),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AgentAccessMode {
    #[default]
    Inherit,
    Brokered,
}

impl AgentAccessMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Inherit => "inherit",
            Self::Brokered => "brokered",
        }
    }

    pub fn parse(value: &str) -> Result<Self, Error> {
        match value {
            "inherit" => Ok(Self::Inherit),
            "brokered" => Ok(Self::Brokered),
            // Legacy rows or clients: reveal is no longer an available mode.
            "plaintext" => Ok(Self::Brokered),
            _ => Err(Error::UnsupportedSuite("unknown agent access mode".into())),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AgentUnlockMode {
    #[default]
    Inherit,
    Allowed,
    Denied,
}

impl AgentUnlockMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Inherit => "inherit",
            Self::Allowed => "allowed",
            Self::Denied => "denied",
        }
    }

    pub fn parse(value: &str) -> Result<Self, Error> {
        match value {
            "inherit" => Ok(Self::Inherit),
            "allowed" => Ok(Self::Allowed),
            "denied" => Ok(Self::Denied),
            _ => Err(Error::UnsupportedSuite("unknown agent unlock mode".into())),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Agent {
    pub id: String,
    pub name: String,
    pub public_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kem_public_key: Option<String>,
    #[serde(default)]
    pub access_mode: AgentAccessMode,
    #[serde(default)]
    pub unlock_mode: AgentUnlockMode,
    pub status: AgentStatus,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen_at: Option<String>,
    pub revoked_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    pub id: String,
    pub agent_id: String,
    pub item_id: String,
    pub mode: GrantMode,
    pub high_risk: bool,
    pub version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<ProxyPolicy>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyPolicy {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asset_id: Option<String>,
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    #[serde(default)]
    pub allowed_paths: Vec<String>,
    #[serde(default)]
    pub allowed_methods: Vec<String>,
    #[serde(default)]
    pub auth: ProxyAuth,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub form: Option<FormLogin>,
    pub header: String,
    /// Optional prefix prepended to a header token, for example `Bearer`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
}

/// How the broker authenticates a proxied HTTP request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ProxyAuth {
    /// Put the stored secret in `ProxyPolicy::header` verbatim.
    #[default]
    Header,
    /// Build `Authorization: Basic base64(username:password)`.
    Basic,
    /// Fetch the login form, submit the username and password, keep the
    /// resulting cookies for the one request, and discard them afterwards.
    Form,
}

impl ProxyAuth {
    pub fn parse(value: &str) -> Result<Self, Error> {
        match value {
            "header" => Ok(Self::Header),
            "basic" => Ok(Self::Basic),
            "form" => Ok(Self::Form),
            _ => Err(Error::UnsupportedSuite("unknown proxy auth mode".into())),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Header => "header",
            Self::Basic => "basic",
            Self::Form => "form",
        }
    }
}

/// Configuration for a form-based login. The broker performs the login once
/// per proxy request and never returns the session cookie to the agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormLogin {
    pub login_path: String,
    #[serde(default = "default_username_field")]
    pub username_field: String,
    #[serde(default = "default_password_field")]
    pub password_field: String,
    #[serde(default)]
    pub extra_fields: BTreeMap<String, String>,
}

fn default_username_field() -> String {
    "username".to_owned()
}

fn default_password_field() -> String {
    "password".to_owned()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Grant {
    pub id: String,
    pub agent_id: String,
    pub item_id: String,
    pub mode: GrantMode,
    pub ttl_s: u64,
    pub uses_left: u32,
    pub issued_at: String,
    pub expires_at: String,
    pub status: GrantStatus,
    pub request_id: String,
    pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentRequest {
    pub agent_id: String,
    pub item_id: String,
    pub mode: GrantMode,
    pub purpose: String,
    pub ttl_s: u64,
    pub nonce: String,
    pub issued_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedAgentRequest {
    pub request: AgentRequest,
    pub signature: String,
}

/// An authenticated request for a new transport certificate. The CSR carries
/// only the agent's TLS public key; the daemon sets the identity fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertificateRequest {
    pub agent_id: String,
    pub csr_pem: String,
    pub nonce: String,
    pub issued_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedCertificateRequest {
    pub request: CertificateRequest,
    pub signature: String,
}

/// A signed, metadata-only change staged by an agent. `data` is the typed
/// proposal body; it is encrypted at rest by the daemon and never contains a
/// secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProposalRequest {
    pub agent_id: String,
    pub kind: String,
    pub title: String,
    pub data: Value,
    pub nonce: String,
    pub issued_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedProposalRequest {
    pub request: ProposalRequest,
    pub signature: String,
}

/// Proof of possession for an agent route that has no signed request body.
/// The signature is bound to the HTTP method and exact path so a proof
/// captured for one route cannot be replayed against another.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentAuthProof {
    pub agent_id: String,
    pub method: String,
    pub path: String,
    pub issued_at: i64,
    pub nonce: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecRequest {
    pub agent_id: String,
    pub item_id: String,
    pub grant_id: String,
    pub asset_id: String,
    /// Optional destination for a network asset. A host asset ignores this
    /// field and uses its stored address.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub target: String,
    /// Optional SSH port for a network asset; zero means 22.
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub port: u16,
    pub command: Vec<String>,
    pub nonce: String,
    pub issued_at: i64,
    #[serde(default = "default_exec_timeout")]
    pub timeout_s: u64,
    /// Run the command through `sudo -S` with the credential's sudo password.
    #[serde(default, skip_serializing_if = "is_false")]
    pub sudo: bool,
}

fn is_false(value: &bool) -> bool {
    !*value
}

fn default_exec_timeout() -> u64 {
    30
}

fn is_zero_u16(value: &u16) -> bool {
    *value == 0
}

/// A signed SNMPv3 request. OIDs are data; the daemon checks the item type,
/// asset alignment and grant exactly as it does for Brokered SSH.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnmpRequest {
    pub agent_id: String,
    pub item_id: String,
    pub grant_id: String,
    pub asset_id: String,
    /// Optional destination for a network asset. A host asset uses its address.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub target: String,
    /// Optional UDP port; zero means 161.
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub port: u16,
    pub operation: SnmpOperation,
    pub oids: Vec<String>,
    pub nonce: String,
    pub issued_at: i64,
    #[serde(default = "default_exec_timeout")]
    pub timeout_s: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnmpOperation {
    Get,
    Walk,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedExecRequest {
    pub request: ExecRequest,
    pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedSnmpRequest {
    pub request: SnmpRequest,
    pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyRequest {
    pub agent_id: String,
    pub grant_id: String,
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub body: Option<String>,
    pub nonce: String,
    pub issued_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedProxyRequest {
    pub request: ProxyRequest,
    pub signature: String,
}

/// An agent-held signing key. The seed is generated at enrollment and handed to
/// the agent once; the daemon stores only the verifying key.
pub struct AgentKey {
    signing: SigningKey<MlDsa65>,
}

impl AgentKey {
    pub fn generate() -> Self {
        Self {
            signing: SigningKey::generate(),
        }
    }

    pub fn from_seed(seed: &[u8]) -> Result<Self, Error> {
        let signing = SigningKey::<MlDsa65>::new_from_slice(seed)
            .map_err(|_| Error::UnsupportedSuite("bad agent signing seed".into()))?;
        Ok(Self { signing })
    }

    pub fn seed_hex(&self) -> String {
        hex::encode(self.signing.as_seed().as_slice())
    }

    pub fn verifying_key_hex(&self) -> String {
        hex::encode(self.signing.verifying_key().to_bytes().as_slice())
    }

    pub fn sign<T: Serialize>(&self, value: &T) -> Result<String, Error> {
        let message = canonical_value(value)?;
        let signature = self
            .signing
            .try_sign(&message)
            .map_err(|_| Error::UnsupportedSuite("agent signing failed".into()))?;
        Ok(hex::encode(signature.to_bytes().as_slice()))
    }
}

pub fn valid_public_key_hex(public_key_hex: &str) -> bool {
    let Ok(bytes) = hex::decode(public_key_hex) else {
        return false;
    };
    VerifyingKey::<MlDsa65>::new_from_slice(&bytes).is_ok()
}

pub fn verify<T: Serialize>(public_key_hex: &str, value: &T, signature_hex: &str) -> bool {
    let Ok(public_key) = hex::decode(public_key_hex) else {
        return false;
    };
    let Ok(signature) = hex::decode(signature_hex) else {
        return false;
    };
    let Ok(verifying_key) = VerifyingKey::<MlDsa65>::new_from_slice(&public_key) else {
        return false;
    };
    let Ok(encoded) = EncodedSignature::<MlDsa65>::try_from(signature.as_slice()) else {
        return false;
    };
    let Some(signature) = Signature::<MlDsa65>::decode(&encoded) else {
        return false;
    };
    let Ok(message) = canonical_value(value) else {
        return false;
    };
    verifying_key.verify(&message, &signature).is_ok()
}

pub fn canonical_value<T: Serialize>(value: &T) -> Result<Vec<u8>, Error> {
    let value: Value =
        serde_json::to_value(value).map_err(|_| Error::UnsupportedSuite("bad payload".into()))?;
    Ok(canonical_json(&value))
}

pub fn sign_grant(key: &crate::audit::AuditKey, grant: &Grant) -> Result<String, Error> {
    let value =
        serde_json::to_value(grant).map_err(|_| Error::UnsupportedSuite("bad grant".into()))?;
    let message = canonical_json(&value);
    let signature = key
        .sign(&message)
        .map_err(|_| Error::UnsupportedSuite("grant signing failed".into()))?;
    Ok(hex::encode(signature))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agent_signature_round_trip() {
        let key = AgentKey::generate();
        let request = AgentRequest {
            agent_id: "a".repeat(32),
            item_id: "b".repeat(32),
            mode: GrantMode::Grant,
            purpose: "test".into(),
            ttl_s: 60,
            nonce: "nonce-1".into(),
            issued_at: 0,
        };
        let signature = key.sign(&request).unwrap();
        assert!(verify(&key.verifying_key_hex(), &request, &signature));
        let mut changed = request.clone();
        changed.ttl_s = 61;
        assert!(!verify(&key.verifying_key_hex(), &changed, &signature));
    }
}

#[cfg(test)]
mod proxy_policy_tests {
    use super::*;

    #[test]
    fn older_policies_default_to_header_authentication() {
        let value = serde_json::json!({
            "asset_id": null,
            "allowed_hosts": ["api.example.com"],
            "allowed_paths": ["/v1"],
            "allowed_methods": ["GET"],
            "header": "X-Api-Key"
        });
        let policy: ProxyPolicy = serde_json::from_value(value).expect("policy");
        assert_eq!(policy.auth, ProxyAuth::Header);
        assert!(policy.form.is_none());
    }

    #[test]
    fn proxy_auth_parses_and_defaults_to_header() {
        assert_eq!(ProxyAuth::parse("header").unwrap(), ProxyAuth::Header);
        assert_eq!(ProxyAuth::parse("basic").unwrap(), ProxyAuth::Basic);
        assert_eq!(ProxyAuth::parse("form").unwrap(), ProxyAuth::Form);
        assert!(ProxyAuth::parse("digest").is_err());
        assert_eq!(ProxyAuth::default(), ProxyAuth::Header);
    }
}
