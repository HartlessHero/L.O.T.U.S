//! Agent-staged changes ("proposals") and the server-side diff/apply path.
//!
//! A proposal is a change staged by an agent for explicit Bearer approval.
//! Credential proposals may carry a write-only secret; it is encrypted in the
//! proposal payload and is never returned in a diff, list, or agent response.

use std::collections::BTreeMap;

use base64::Engine;
use lotus_core::{
    Asset, AssetGroup, AssetKind, Group, GroupAccessMode, HostKey, ItemId, ItemPayload, ItemType,
    Proposal, Store, VaultKey,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::Digest;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProposalDocument {
    pub title: String,
    pub change: ProposalChange,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind")]
pub enum ProposalChange {
    #[serde(rename = "credential.create")]
    CredentialCreate { credential: CredentialDraft },
    #[serde(rename = "credential.update")]
    CredentialUpdate {
        item_id: String,
        changes: CredentialPatch,
    },
    #[serde(rename = "asset.create")]
    AssetCreate {
        name: String,
        asset_kind: AssetKind,
        address: String,
        #[serde(default)]
        port: u16,
        #[serde(default)]
        notes: Option<String>,
    },
    #[serde(rename = "asset.update")]
    AssetUpdate {
        asset_id: String,
        changes: AssetPatch,
    },
    #[serde(rename = "asset_group.create")]
    AssetGroupCreate {
        name: String,
        #[serde(default)]
        description: Option<String>,
        #[serde(default)]
        asset_ids: Vec<String>,
    },
    #[serde(rename = "asset_group.update")]
    AssetGroupUpdate {
        asset_group_id: String,
        changes: AssetGroupPatch,
    },
    #[serde(rename = "environment.create")]
    EnvironmentCreate {
        name: String,
        #[serde(default)]
        item_ids: Vec<String>,
        #[serde(default)]
        agent_ids: Vec<String>,
        #[serde(default)]
        asset_ids: Vec<String>,
        #[serde(default)]
        asset_group_ids: Vec<String>,
    },
    #[serde(rename = "environment.update")]
    EnvironmentUpdate {
        group_id: String,
        changes: EnvironmentPatch,
    },
    #[serde(rename = "host_key.trust")]
    HostKeyTrust {
        host: String,
        #[serde(default = "default_ssh_port")]
        port: u16,
        key_type: String,
        public_key: String,
        #[serde(default)]
        asset_id: Option<String>,
    },
}

fn default_ssh_port() -> u16 {
    22
}

fn valid_host_key_host(host: &str) -> bool {
    let host = host.trim();
    if host.parse::<std::net::IpAddr>().is_ok() {
        return !host.starts_with('-') && !host.contains('%') && host.len() <= 64;
    }
    !host.is_empty()
        && host.len() <= 253
        && !host.starts_with('-')
        && !host.ends_with('.')
        && host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
}

fn valid_host_key_type(key_type: &str) -> bool {
    matches!(
        key_type,
        "ssh-ed25519"
            | "ecdsa-sha2-nistp256"
            | "ecdsa-sha2-nistp384"
            | "ecdsa-sha2-nistp521"
            | "ssh-rsa"
    )
}

/// OpenSSH SHA-256 fingerprint over the decoded public-key blob. The public
/// key is public configuration; the fingerprint is what the Bearer compares
/// against the host console before approving.
pub fn host_key_fingerprint(public_key: &str) -> Result<String, String> {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(public_key.trim().as_bytes())
        .map_err(|_| "public_key is not valid base64".to_owned())?;
    if bytes.is_empty() || bytes.len() > 8192 {
        return Err("public_key is out of range".into());
    }
    let digest = sha2::Sha256::digest(&bytes);
    Ok(format!(
        "SHA256:{}",
        base64::engine::general_purpose::STANDARD_NO_PAD.encode(digest)
    ))
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialDraft {
    pub name: String,
    pub item_type: String,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub header: Option<String>,
    #[serde(default)]
    pub prefix: Option<String>,
    /// Type-specific fields for Cisco and SNMP credentials (for example
    /// `snmp_version`, `snmp_username`, `snmp_auth_protocol`). Secret-valued
    /// keys are encrypted with the proposal and masked in every diff.
    #[serde(default)]
    pub fields: BTreeMap<String, String>,
    #[serde(
        default,
        alias = "password",
        alias = "token",
        alias = "secret_value",
        alias = "private_key",
        alias = "api_key"
    )]
    pub secret: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialPatch {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub header: Option<String>,
    #[serde(default)]
    pub prefix: Option<String>,
    /// Keys to add or replace in the item's type-specific field map.
    #[serde(default)]
    pub fields: BTreeMap<String, String>,
    #[serde(
        default,
        alias = "password",
        alias = "token",
        alias = "secret_value",
        alias = "private_key",
        alias = "api_key"
    )]
    pub secret: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssetPatch {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssetGroupPatch {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub asset_ids: Option<Vec<String>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvironmentPatch {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub item_ids: Option<Vec<String>>,
    #[serde(default)]
    pub agent_ids: Option<Vec<String>>,
    #[serde(default)]
    pub asset_ids: Option<Vec<String>>,
    #[serde(default)]
    pub asset_group_ids: Option<Vec<String>>,
}

pub struct Applied {
    pub target_id: String,
    pub target_label: String,
    pub detail: Value,
}

pub fn parse_document(proposal: &Proposal) -> Result<ProposalDocument, String> {
    serde_json::from_slice(&proposal.payload).map_err(|error| format!("proposal document: {error}"))
}

pub fn encode_document(document: &ProposalDocument) -> Result<Vec<u8>, String> {
    serde_json::to_vec(document).map_err(|error| format!("proposal document: {error}"))
}

/// Remove a staged secret from the document before the proposal is retained
/// after its decision. The secret belongs in the target item, not in proposal
/// history.
pub fn redact_secret(document: &ProposalDocument) -> ProposalDocument {
    let mut document = document.clone();
    match &mut document.change {
        ProposalChange::CredentialCreate { credential } => {
            credential.secret = None;
            credential.fields.retain(|key, _| !is_sensitive_field(key));
        }
        ProposalChange::CredentialUpdate { changes, .. } => {
            changes.secret = None;
            changes.fields.retain(|key, _| !is_sensitive_field(key));
        }
        _ => {}
    }
    document
}

/// Fields whose values must never appear in a proposal diff or retained
/// proposal payload. SNMP community strings and SNMPv3 auth/privacy keys are
/// secrets in the same sense as a password.
fn is_sensitive_field(key: &str) -> bool {
    matches!(
        key,
        "snmp_community" | "snmp_auth_password" | "snmp_priv_password" | "enable_password"
    )
}

fn masked_fields(fields: &BTreeMap<String, String>) -> Value {
    let mut masked = Map::new();
    for (key, value) in fields {
        let shown = if is_sensitive_field(key) {
            if value.is_empty() {
                json!("not set")
            } else {
                json!("set")
            }
        } else {
            json!(value)
        };
        masked.insert(key.clone(), shown);
    }
    Value::Object(masked)
}

pub fn change_kind(change: &ProposalChange) -> &'static str {
    match change {
        ProposalChange::CredentialCreate { .. } => "credential.create",
        ProposalChange::CredentialUpdate { .. } => "credential.update",
        ProposalChange::AssetCreate { .. } => "asset.create",
        ProposalChange::AssetUpdate { .. } => "asset.update",
        ProposalChange::AssetGroupCreate { .. } => "asset_group.create",
        ProposalChange::AssetGroupUpdate { .. } => "asset_group.update",
        ProposalChange::EnvironmentCreate { .. } => "environment.create",
        ProposalChange::EnvironmentUpdate { .. } => "environment.update",
        ProposalChange::HostKeyTrust { .. } => "host_key.trust",
    }
}

pub fn change_category(change: &ProposalChange) -> &'static str {
    match change {
        ProposalChange::CredentialCreate { .. } | ProposalChange::CredentialUpdate { .. } => {
            "credential"
        }
        ProposalChange::AssetCreate { .. } | ProposalChange::AssetUpdate { .. } => "target",
        ProposalChange::AssetGroupCreate { .. } | ProposalChange::AssetGroupUpdate { .. } => {
            "target"
        }
        ProposalChange::EnvironmentCreate { .. } | ProposalChange::EnvironmentUpdate { .. } => {
            "environment"
        }
        ProposalChange::HostKeyTrust { .. } => "host_key",
    }
}

/// Combine the MCP tool's `kind` and `data` into the typed change. `data` must
/// not repeat `kind`; it is inserted from the tool argument so the two cannot
/// disagree.
pub fn parse_change(kind: &str, data: &Value) -> Result<ProposalChange, String> {
    let mut object = data
        .as_object()
        .cloned()
        .ok_or_else(|| "data must be a JSON object".to_owned())?;
    object.insert("kind".to_owned(), Value::String(kind.to_owned()));
    let change: ProposalChange =
        serde_json::from_value(Value::Object(object)).map_err(|error| error.to_string())?;
    if change_kind(&change) != kind {
        return Err("proposal kind does not match data".to_owned());
    }
    Ok(change)
}

fn check_secret(value: Option<&String>, field: &str) -> Result<(), String> {
    if let Some(value) = value
        && (value.is_empty() || value.len() > 65_536)
    {
        return Err(format!("{field} must be 1..65536 characters"));
    }
    Ok(())
}

fn non_empty(value: &str, field: &str, max: usize) -> Result<(), String> {
    let value = value.trim();
    if value.is_empty() || value.len() > max {
        return Err(format!("{field} must be 1..{max} characters"));
    }
    Ok(())
}

fn check_ids(values: &[String], field: &str) -> Result<(), String> {
    if values.len() > 512 {
        return Err(format!("{field} has too many entries"));
    }
    for value in values {
        non_empty(value, field, 128)?;
    }
    Ok(())
}

pub fn validate(change: &ProposalChange) -> Result<(), String> {
    match change {
        ProposalChange::CredentialCreate { credential } => {
            non_empty(&credential.name, "name", 128)?;
            let item_type = ItemType::parse(&credential.item_type)
                .map_err(|_| "item_type must be password, token, ssh, cisco, or snmp".to_owned())?;
            if !matches!(
                item_type,
                ItemType::Password
                    | ItemType::Token
                    | ItemType::SshKey
                    | ItemType::Cisco
                    | ItemType::Snmp
            ) {
                return Err("item_type must be password, token, ssh, cisco, or snmp".into());
            }
            if !credential.fields.is_empty() {
                crate::credential_fields(item_type, Some(&credential.fields))
                    .map_err(|_| "invalid credential fields".to_owned())?;
            }
            if let Some(value) = &credential.username {
                non_empty(value, "username", 256)?;
            }
            if let Some(value) = &credential.url {
                non_empty(value, "url", 2048)?;
            }
            if let Some(value) = &credential.header {
                non_empty(value, "header", 64)?;
            }
            if let Some(value) = &credential.prefix
                && value.len() > 64
            {
                return Err("prefix is too long".into());
            }
            check_secret(credential.secret.as_ref(), "secret")?;
        }
        ProposalChange::CredentialUpdate { item_id, changes } => {
            non_empty(item_id, "item_id", 32)?;
            if let Some(value) = &changes.name {
                non_empty(value, "name", 128)?;
            }
            if let Some(value) = &changes.username {
                non_empty(value, "username", 256)?;
            }
            if let Some(value) = &changes.url {
                non_empty(value, "url", 2048)?;
            }
            if let Some(value) = &changes.header {
                non_empty(value, "header", 64)?;
            }
            if let Some(value) = &changes.prefix
                && value.len() > 64
            {
                return Err("prefix is too long".into());
            }
            check_secret(changes.secret.as_ref(), "secret")?;
        }
        ProposalChange::AssetCreate {
            name,
            address,
            notes,
            ..
        } => {
            non_empty(name, "name", 128)?;
            non_empty(address, "address", 253)?;
            if let Some(notes) = notes
                && notes.len() > 4000
            {
                return Err("notes are too long".into());
            }
        }
        ProposalChange::AssetUpdate { asset_id, changes } => {
            non_empty(asset_id, "asset_id", 32)?;
            if let Some(name) = &changes.name {
                non_empty(name, "name", 128)?;
            }
            if let Some(address) = &changes.address {
                non_empty(address, "address", 253)?;
            }
        }
        ProposalChange::AssetGroupCreate {
            name,
            description,
            asset_ids,
        } => {
            non_empty(name, "name", 128)?;
            if let Some(description) = description
                && description.len() > 4000
            {
                return Err("description is too long".into());
            }
            check_ids(asset_ids, "asset_ids")?;
        }
        ProposalChange::AssetGroupUpdate {
            asset_group_id,
            changes,
        } => {
            non_empty(asset_group_id, "asset_group_id", 32)?;
            if let Some(name) = &changes.name {
                non_empty(name, "name", 128)?;
            }
            if let Some(ids) = &changes.asset_ids {
                check_ids(ids, "asset_ids")?;
            }
        }
        ProposalChange::EnvironmentCreate {
            name,
            item_ids,
            agent_ids,
            asset_ids,
            asset_group_ids,
        } => {
            non_empty(name, "name", 128)?;
            check_ids(item_ids, "item_ids")?;
            check_ids(agent_ids, "agent_ids")?;
            check_ids(asset_ids, "asset_ids")?;
            check_ids(asset_group_ids, "asset_group_ids")?;
        }
        ProposalChange::EnvironmentUpdate { group_id, changes } => {
            non_empty(group_id, "group_id", 32)?;
            if let Some(name) = &changes.name {
                non_empty(name, "name", 128)?;
            }
            for (label, values) in [
                ("item_ids", changes.item_ids.as_deref()),
                ("agent_ids", changes.agent_ids.as_deref()),
                ("asset_ids", changes.asset_ids.as_deref()),
                ("asset_group_ids", changes.asset_group_ids.as_deref()),
            ] {
                if let Some(values) = values {
                    check_ids(values, label)?;
                }
            }
        }
        ProposalChange::HostKeyTrust {
            host,
            port,
            key_type,
            public_key,
            asset_id,
        } => {
            if !valid_host_key_host(host) {
                return Err("invalid host".into());
            }
            if *port == 0 {
                return Err("port must be 1..65535".into());
            }
            if !valid_host_key_type(key_type) {
                return Err("unsupported host key type".into());
            }
            host_key_fingerprint(public_key)?;
            if let Some(asset_id) = asset_id {
                non_empty(asset_id, "asset_id", 32)?;
            }
        }
    }
    Ok(())
}

fn item_type(value: &str) -> Result<ItemType, String> {
    ItemType::parse(value).map_err(|_| "invalid item type".to_owned())
}

fn parse_item_ids(values: &[String]) -> Result<Vec<ItemId>, String> {
    values
        .iter()
        .map(|value| ItemId::from_hex(value).map_err(|_| format!("invalid item id {value}")))
        .collect()
}

fn credential_payload(
    item_type: ItemType,
    current: &ItemPayload,
    changes: &CredentialPatch,
) -> Result<ItemPayload, String> {
    let mut payload = current.clone();
    if let Some(value) = &changes.name {
        payload.name = value.trim().to_owned();
    }
    if let Some(value) = &changes.username {
        payload.username = Some(value.trim().to_owned());
    }
    if let Some(value) = &changes.url {
        payload.url = Some(value.trim().to_owned());
    }
    if let Some(value) = &changes.notes {
        payload.notes = Some(value.trim().to_owned());
    }
    if let Some(value) = &changes.header {
        payload.header = Some(value.trim().to_owned());
    }
    if let Some(value) = &changes.prefix {
        payload.prefix = Some(value.trim().to_owned());
    }
    if !changes.fields.is_empty() {
        let mut merged = payload.fields.clone();
        for (key, value) in &changes.fields {
            merged.insert(key.clone(), value.clone());
        }
        payload.fields = crate::credential_fields(item_type, Some(&merged))
            .map_err(|_| "invalid credential fields".to_owned())?;
    }
    if let Some(value) = &changes.secret {
        payload.secret = value.as_bytes().to_vec();
    }
    Ok(payload)
}

fn credential_snapshot(item: &ItemPayload) -> Value {
    json!({
        "name": item.name,
        "username": item.username,
        "url": item.url,
        "notes": item.notes,
        "header": item.header,
        "prefix": item.prefix,
        "public_key": item.public_key,
        "fields": masked_fields(&item.fields),
        "secret": if item.secret.is_empty() { "not set" } else { "set" },
    })
}

fn asset_snapshot(asset: &Asset) -> Value {
    json!({
        "name": asset.name,
        "kind": asset.kind,
        "address": asset.address,
        "port": asset.port,
        "notes": asset.notes,
    })
}

fn asset_group_snapshot(group: &AssetGroup) -> Value {
    json!({
        "name": group.name,
        "description": group.description,
        "asset_ids": group.asset_ids,
    })
}

fn environment_snapshot(group: &Group) -> Value {
    json!({
        "name": group.name,
        "item_ids": group.item_ids,
        "agent_ids": group.agent_ids,
        "asset_ids": group.asset_ids,
        "asset_group_ids": group.asset_group_ids,
    })
}

fn host_key_snapshot(key: &HostKey) -> Value {
    json!({
        "host": key.host,
        "port": key.port,
        "key_type": key.key_type,
        "fingerprint": key.fingerprint,
    })
}

pub fn current_and_proposed(
    store: &Store,
    vault: &VaultKey,
    change: &ProposalChange,
) -> Result<(Value, Value), String> {
    match change {
        ProposalChange::CredentialCreate { credential } => Ok((
            Value::Null,
            json!({
                "name": credential.name,
                "type": credential.item_type,
                "username": credential.username,
                "url": credential.url,
                "notes": credential.notes,
                "header": credential.header,
                "prefix": credential.prefix,
                "fields": masked_fields(&credential.fields),
                "secret": if credential.secret.is_some() { "set" } else { "not set" },
            }),
        )),
        ProposalChange::CredentialUpdate { item_id, changes } => {
            let id = ItemId::from_hex(item_id).map_err(|_| "invalid item_id".to_owned())?;
            let item = store
                .get_item(vault, &id)
                .map_err(|error| format!("proposal target: {error}"))?;
            let current = credential_snapshot(&item.payload);
            let mut proposed =
                credential_snapshot(&credential_payload(item.item_type, &item.payload, changes)?);
            if let Some(object) = proposed.as_object_mut() {
                if changes.secret.is_some() {
                    object.insert("secret".into(), json!("replace"));
                }
                if let Some(fields) = object.get_mut("fields").and_then(Value::as_object_mut) {
                    for key in changes.fields.keys() {
                        if is_sensitive_field(key) {
                            fields.insert(key.clone(), json!("replace"));
                        }
                    }
                }
            }
            Ok((current, proposed))
        }
        ProposalChange::AssetCreate {
            name,
            asset_kind,
            address,
            port,
            notes,
        } => Ok((
            Value::Null,
            json!({
                "name": name,
                "kind": asset_kind,
                "address": address,
                "port": port,
                "notes": notes,
            }),
        )),
        ProposalChange::AssetUpdate { asset_id, changes } => {
            let asset = store
                .get_asset(asset_id)
                .map_err(|error| format!("proposal target: {error}"))?;
            let current = asset_snapshot(&asset);
            let mut proposed = current.clone();
            let object = proposed
                .as_object_mut()
                .ok_or_else(|| "asset snapshot".to_owned())?;
            if let Some(value) = &changes.name {
                object.insert("name".into(), json!(value));
            }
            if let Some(value) = &changes.address {
                object.insert("address".into(), json!(value));
            }
            if let Some(value) = changes.port {
                object.insert("port".into(), json!(value));
            }
            if let Some(value) = &changes.notes {
                object.insert("notes".into(), json!(value));
            }
            Ok((current, proposed))
        }
        ProposalChange::AssetGroupCreate {
            name,
            description,
            asset_ids,
        } => Ok((
            Value::Null,
            json!({
                "name": name,
                "description": description,
                "asset_ids": asset_ids,
            }),
        )),
        ProposalChange::AssetGroupUpdate {
            asset_group_id,
            changes,
        } => {
            let group = store
                .get_asset_group(asset_group_id)
                .map_err(|error| format!("proposal target: {error}"))?;
            let current = asset_group_snapshot(&group);
            let mut proposed = current.clone();
            let object = proposed
                .as_object_mut()
                .ok_or_else(|| "asset group snapshot".to_owned())?;
            if let Some(value) = &changes.name {
                object.insert("name".into(), json!(value));
            }
            if let Some(value) = &changes.description {
                object.insert("description".into(), json!(value));
            }
            if let Some(value) = &changes.asset_ids {
                object.insert("asset_ids".into(), json!(value));
            }
            Ok((current, proposed))
        }
        ProposalChange::EnvironmentCreate {
            name,
            item_ids,
            agent_ids,
            asset_ids,
            asset_group_ids,
        } => Ok((
            Value::Null,
            json!({
                "name": name,
                "item_ids": item_ids,
                "agent_ids": agent_ids,
                "asset_ids": asset_ids,
                "asset_group_ids": asset_group_ids,
            }),
        )),
        ProposalChange::EnvironmentUpdate { group_id, changes } => {
            let group = store
                .get_group(group_id)
                .map_err(|error| format!("proposal target: {error}"))?;
            let current = environment_snapshot(&group);
            let mut proposed = current.clone();
            let object = proposed
                .as_object_mut()
                .ok_or_else(|| "environment snapshot".to_owned())?;
            if let Some(value) = &changes.name {
                object.insert("name".into(), json!(value));
            }
            if let Some(value) = &changes.item_ids {
                object.insert("item_ids".into(), json!(value));
            }
            if let Some(value) = &changes.agent_ids {
                object.insert("agent_ids".into(), json!(value));
            }
            if let Some(value) = &changes.asset_ids {
                object.insert("asset_ids".into(), json!(value));
            }
            if let Some(value) = &changes.asset_group_ids {
                object.insert("asset_group_ids".into(), json!(value));
            }
            Ok((current, proposed))
        }
        ProposalChange::HostKeyTrust {
            host,
            port,
            key_type,
            public_key,
            ..
        } => {
            let current = store
                .get_host_key(host, *port, key_type)
                .map(|key| host_key_snapshot(&key))
                .unwrap_or(Value::Null);
            let fingerprint = host_key_fingerprint(public_key)?;
            let proposed = json!({
                "host": host,
                "port": port,
                "key_type": key_type,
                "fingerprint": fingerprint,
            });
            Ok((current, proposed))
        }
    }
}

/// Flatten two JSON documents into field-level changes. Arrays are reported as
/// one row so the GUI can show membership additions and removals together.
pub fn diff(current: &Value, proposed: &Value) -> Vec<Value> {
    fn flatten(value: &Value, prefix: &str, out: &mut Map<String, Value>) {
        match value {
            Value::Object(map) if !map.is_empty() => {
                for (key, child) in map {
                    let path = if prefix.is_empty() {
                        key.clone()
                    } else {
                        format!("{prefix}.{key}")
                    };
                    flatten(child, &path, out);
                }
            }
            _ => {
                out.insert(prefix.to_owned(), value.clone());
            }
        }
    }

    let mut before = Map::new();
    let mut after = Map::new();
    if !current.is_null() {
        flatten(current, "", &mut before);
    }
    flatten(proposed, "", &mut after);
    let mut keys: Vec<String> = before.keys().chain(after.keys()).cloned().collect();
    keys.sort();
    keys.dedup();
    let mut changes = Vec::new();
    for key in keys {
        let old = before.get(&key).cloned().unwrap_or(Value::Null);
        let new = after.get(&key).cloned().unwrap_or(Value::Null);
        if old == new {
            continue;
        }
        let change = if old.is_null() {
            "added"
        } else if new.is_null() {
            "removed"
        } else {
            "changed"
        };
        changes.push(json!({
            "field": key,
            "before": old,
            "after": new,
            "change": change,
        }));
    }
    changes
}

pub fn apply(
    store: &mut Store,
    vault: &VaultKey,
    change: &ProposalChange,
) -> Result<Applied, String> {
    match change {
        ProposalChange::CredentialCreate { credential } => {
            let item_type = item_type(&credential.item_type)?;
            let payload = ItemPayload {
                name: credential.name.trim().to_owned(),
                username: credential
                    .username
                    .as_ref()
                    .map(|value| value.trim().to_owned()),
                url: credential.url.as_ref().map(|value| value.trim().to_owned()),
                notes: credential
                    .notes
                    .as_ref()
                    .map(|value| value.trim().to_owned()),
                secret: credential
                    .secret
                    .as_ref()
                    .map(|value| value.as_bytes().to_vec())
                    .unwrap_or_default(),
                public_key: None,
                header: credential
                    .header
                    .as_ref()
                    .map(|value| value.trim().to_owned()),
                prefix: credential
                    .prefix
                    .as_ref()
                    .map(|value| value.trim().to_owned()),
                canary: false,
                fields: crate::credential_fields(item_type, Some(&credential.fields))
                    .map_err(|_| "invalid credential fields".to_owned())?,
            };
            let id = store
                .insert_item(vault, item_type, &payload)
                .map_err(|error| format!("apply credential: {error}"))?;
            Ok(Applied {
                target_id: id.to_hex(),
                target_label: payload.name,
                detail: json!({ "item_id": id.to_hex(), "secret_set": !payload.secret.is_empty() }),
            })
        }
        ProposalChange::CredentialUpdate { item_id, changes } => {
            let id = ItemId::from_hex(item_id).map_err(|_| "invalid item_id".to_owned())?;
            let item = store
                .get_item(vault, &id)
                .map_err(|error| format!("apply credential: {error}"))?;
            let payload = credential_payload(item.item_type, &item.payload, changes)?;
            let version = store
                .update_item(vault, &id, &payload)
                .map_err(|error| format!("apply credential: {error}"))?;
            Ok(Applied {
                target_id: id.to_hex(),
                target_label: payload.name,
                detail: json!({
                    "item_id": id.to_hex(),
                    "version": version,
                    "secret_replaced": changes.secret.is_some()
                }),
            })
        }
        ProposalChange::AssetCreate {
            name,
            asset_kind,
            address,
            port,
            notes,
        } => {
            let asset = store
                .create_asset(name, asset_kind.clone(), address, *port, notes.as_deref())
                .map_err(|error| format!("apply target: {error}"))?;
            Ok(Applied {
                target_id: asset.id.clone(),
                target_label: asset.name,
                detail: json!({ "asset_id": asset.id }),
            })
        }
        ProposalChange::AssetUpdate { asset_id, changes } => {
            let asset = store
                .get_asset(asset_id)
                .map_err(|error| format!("apply target: {error}"))?;
            let asset = store
                .update_asset(
                    asset_id,
                    changes.name.as_deref().unwrap_or(&asset.name),
                    asset.kind.clone(),
                    changes.address.as_deref().unwrap_or(&asset.address),
                    changes.port.unwrap_or(asset.port),
                    changes.notes.as_deref().or(asset.notes.as_deref()),
                )
                .map_err(|error| format!("apply target: {error}"))?;
            Ok(Applied {
                target_id: asset.id.clone(),
                target_label: asset.name,
                detail: json!({ "asset_id": asset.id }),
            })
        }
        ProposalChange::AssetGroupCreate {
            name,
            description,
            asset_ids,
        } => {
            let group = store
                .create_asset_group(name, description.as_deref(), asset_ids)
                .map_err(|error| format!("apply target group: {error}"))?;
            Ok(Applied {
                target_id: group.id.clone(),
                target_label: group.name,
                detail: json!({ "asset_group_id": group.id }),
            })
        }
        ProposalChange::AssetGroupUpdate {
            asset_group_id,
            changes,
        } => {
            let group = store
                .get_asset_group(asset_group_id)
                .map_err(|error| format!("apply target group: {error}"))?;
            let group = store
                .update_asset_group(
                    asset_group_id,
                    changes.name.as_deref().unwrap_or(&group.name),
                    changes
                        .description
                        .as_deref()
                        .or(group.description.as_deref()),
                    changes.asset_ids.as_deref().unwrap_or(&group.asset_ids),
                )
                .map_err(|error| format!("apply target group: {error}"))?;
            Ok(Applied {
                target_id: group.id.clone(),
                target_label: group.name,
                detail: json!({ "asset_group_id": group.id }),
            })
        }
        ProposalChange::EnvironmentCreate {
            name,
            item_ids,
            agent_ids,
            asset_ids,
            asset_group_ids,
        } => {
            let items = parse_item_ids(item_ids)?;
            let group = store
                .create_group(
                    name,
                    false,
                    false,
                    GroupAccessMode::Inherit,
                    &items,
                    &[],
                    agent_ids,
                    asset_ids,
                    asset_group_ids,
                )
                .map_err(|error| format!("apply environment: {error}"))?;
            Ok(Applied {
                target_id: group.id.clone(),
                target_label: group.name,
                detail: json!({ "group_id": group.id }),
            })
        }
        ProposalChange::EnvironmentUpdate { group_id, changes } => {
            let group = store
                .get_group(group_id)
                .map_err(|error| format!("apply environment: {error}"))?;
            let current_items = parse_item_ids(&group.item_ids)?;
            let next_items = match &changes.item_ids {
                Some(values) => parse_item_ids(values)?,
                None => current_items,
            };
            let name = changes.name.as_deref().unwrap_or(&group.name);
            let agent_ids = changes.agent_ids.as_deref().unwrap_or(&group.agent_ids);
            let asset_ids = changes.asset_ids.as_deref().unwrap_or(&group.asset_ids);
            let asset_group_ids = changes
                .asset_group_ids
                .as_deref()
                .unwrap_or(&group.asset_group_ids);
            let group = store
                .update_group(
                    group_id,
                    name,
                    group.high_risk,
                    group.access_mode,
                    &next_items,
                    &group.credential_group_ids,
                    agent_ids,
                    asset_ids,
                    asset_group_ids,
                )
                .map_err(|error| format!("apply environment: {error}"))?;
            Ok(Applied {
                target_id: group.id.clone(),
                target_label: group.name,
                detail: json!({ "group_id": group.id }),
            })
        }
        ProposalChange::HostKeyTrust {
            host,
            port,
            key_type,
            public_key,
            asset_id,
        } => {
            let fingerprint = host_key_fingerprint(public_key)?;
            let key = store
                .upsert_host_key(
                    host,
                    *port,
                    key_type,
                    public_key,
                    &fingerprint,
                    asset_id.as_deref(),
                    None,
                )
                .map_err(|error| format!("apply host key: {error}"))?;
            Ok(Applied {
                target_id: key.id.clone(),
                target_label: format!("{}:{}", key.host, key.port),
                detail: json!({
                    "host": key.host,
                    "port": key.port,
                    "key_type": key.key_type,
                    "fingerprint": key.fingerprint,
                }),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn draft() -> CredentialDraft {
        CredentialDraft {
            name: "edge-router".into(),
            item_type: "snmp".into(),
            username: Some("snmpuser".into()),
            fields: BTreeMap::from([
                ("snmp_version".into(), "v3".into()),
                ("snmp_username".into(), "snmpuser".into()),
                ("snmp_auth_protocol".into(), "md5".into()),
                ("snmp_auth_password".into(), "auth-secret".into()),
                ("snmp_priv_protocol".into(), "aes128".into()),
                ("snmp_priv_password".into(), "priv-secret".into()),
            ]),
            ..CredentialDraft::default()
        }
    }

    #[test]
    fn redaction_removes_sensitive_snmp_fields() {
        let document = ProposalDocument {
            title: "SNMP test credential".into(),
            change: ProposalChange::CredentialCreate {
                credential: draft(),
            },
        };
        let redacted = redact_secret(&document);
        let rendered = format!("{redacted:?}");
        assert!(!rendered.contains("auth-secret"));
        assert!(!rendered.contains("priv-secret"));
        let ProposalChange::CredentialCreate { credential } = &redacted.change else {
            panic!("expected credential create");
        };
        assert_eq!(
            credential
                .fields
                .get("snmp_auth_protocol")
                .map(String::as_str),
            Some("md5")
        );
        assert!(!credential.fields.contains_key("snmp_auth_password"));
    }

    #[test]
    fn masking_marks_secret_fields_and_keeps_protocols() {
        let masked = masked_fields(&draft().fields);
        assert_eq!(masked["snmp_auth_password"], "set");
        assert_eq!(masked["snmp_priv_password"], "set");
        assert_eq!(masked["snmp_auth_protocol"], "md5");
        assert!(!masked.to_string().contains("auth-secret"));
    }

    #[test]
    fn host_key_proposal_applies_as_public_metadata() {
        let mut store = Store::open_in_memory().expect("open");
        let vault = store
            .initialize(
                b"passphrase",
                lotus_core::KdfParams::new(256, 2, 1).unwrap(),
            )
            .expect("initialize");
        let change = ProposalChange::HostKeyTrust {
            host: "service.example".into(),
            port: 2222,
            key_type: "ssh-ed25519".into(),
            public_key: "AAAAC3NzaC1lZDI1NTE5AAAAIKq0H0j5k3xJ9w3x7v5f5r5w5n5m5b5c5d5e5f5g5h5i"
                .into(),
            asset_id: None,
        };
        validate(&change).expect("validate");
        let applied = apply(&mut store, &vault, &change).expect("apply");
        assert_eq!(applied.target_label, "service.example:2222");
        let keys = store.host_keys_for("service.example", 2222).expect("keys");
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].key_type, "ssh-ed25519");
        assert_eq!(keys[0].fingerprint, applied.detail["fingerprint"]);
    }

    #[test]
    fn host_key_proposals_validate_and_fingerprint_public_keys() {
        // A public Ed25519 key blob; the fingerprint is computed from the
        // decoded key, exactly as OpenSSH displays it.
        let public_key = "AAAAC3NzaC1lZDI1NTE5AAAAIKq0H0j5k3xJ9w3x7v5f5r5w5n5m5b5c5d5e5f5g5h5i";
        let change = ProposalChange::HostKeyTrust {
            host: "service.example".into(),
            port: 22,
            key_type: "ssh-ed25519".into(),
            public_key: public_key.into(),
            asset_id: None,
        };
        validate(&change).expect("valid host key");
        let fingerprint = host_key_fingerprint(public_key).expect("fingerprint");
        assert!(fingerprint.starts_with("SHA256:"));
        assert!(!fingerprint.ends_with('='));

        let mut bad = change.clone();
        if let ProposalChange::HostKeyTrust { host, .. } = &mut bad {
            *host = "-oProxyCommand=evil".into();
        }
        assert!(validate(&bad).is_err());

        let mut bad = change;
        if let ProposalChange::HostKeyTrust { key_type, .. } = &mut bad {
            *key_type = "ssh-dss".into();
        }
        assert!(validate(&bad).is_err());
    }
}
