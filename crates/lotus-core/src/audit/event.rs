use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

use super::AuditError;

pub const ZERO_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const EVENT_VERSION: u8 = 1;
const MAX_DETAIL_FIELDS: usize = 12;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ActorType {
    Human,
    Agent,
    System,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Decision {
    Allow,
    Deny,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Surface {
    Gui,
    Api,
    Mcp,
    Cli,
    System,
    Proxy,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    pub surface: Surface,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub addr: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum DetailValue {
    String(String),
    Integer(i64),
    Bool(bool),
    Null,
}

/// One audit record. `hash` is SHA-256 over the canonical JSON of the record
/// with `hash` removed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditEvent {
    pub v: u8,
    pub seq: u64,
    pub ts: String,
    pub actor_type: ActorType,
    pub actor_id: String,
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    pub decision: Decision,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_id: Option<String>,
    pub request_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<Source>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub detail: BTreeMap<String, DetailValue>,
    pub prev_hash: String,
    pub hash: String,
}

/// Fields supplied by the caller; the chain fills `seq`, `prev_hash` and `hash`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventInput {
    pub ts: Option<String>,
    pub actor_type: ActorType,
    pub actor_id: String,
    pub action: String,
    pub target: Option<String>,
    pub decision: Decision,
    pub reason: Option<String>,
    pub grant_id: Option<String>,
    pub request_id: String,
    pub source: Option<Source>,
    pub detail: BTreeMap<String, DetailValue>,
}

impl EventInput {
    pub fn new(
        actor_type: ActorType,
        actor_id: impl Into<String>,
        action: impl Into<String>,
        decision: Decision,
        request_id: impl Into<String>,
    ) -> Self {
        Self {
            ts: None,
            actor_type,
            actor_id: actor_id.into(),
            action: action.into(),
            target: None,
            decision,
            reason: None,
            grant_id: None,
            request_id: request_id.into(),
            source: None,
            detail: BTreeMap::new(),
        }
    }

    pub fn at_time(mut self, ts: impl Into<String>) -> Self {
        self.ts = Some(ts.into());
        self
    }

    pub fn target(mut self, target: impl Into<String>) -> Self {
        self.target = Some(target.into());
        self
    }

    pub fn reason(mut self, reason: impl Into<String>) -> Self {
        self.reason = Some(reason.into());
        self
    }

    pub fn grant(mut self, grant_id: impl Into<String>) -> Self {
        self.grant_id = Some(grant_id.into());
        self
    }

    pub fn source(mut self, surface: Surface, addr: Option<impl Into<String>>) -> Self {
        self.source = Some(Source {
            surface,
            addr: addr.map(Into::into),
        });
        self
    }

    pub fn detail(mut self, key: impl Into<String>, value: DetailValue) -> Self {
        self.detail.insert(key.into(), value);
        self
    }
}

impl AuditEvent {
    pub fn seal(input: EventInput, seq: u64, prev_hash: &str) -> Result<Self, AuditError> {
        let mut event = Self {
            v: EVENT_VERSION,
            seq,
            ts: input.ts.unwrap_or_else(now_rfc3339),
            actor_type: input.actor_type,
            actor_id: input.actor_id,
            action: input.action,
            target: input.target,
            decision: input.decision,
            reason: input.reason,
            grant_id: input.grant_id,
            request_id: input.request_id,
            source: input.source,
            detail: input.detail,
            prev_hash: prev_hash.to_owned(),
            hash: ZERO_HASH.to_owned(),
        };
        event.validate_unsigned()?;
        event.hash = event.compute_hash()?;
        event.validate_sealed()?;
        Ok(event)
    }

    pub fn compute_hash(&self) -> Result<String, AuditError> {
        hash_value(&serde_json::to_value(self)?)
    }

    pub fn validate_unsigned(&self) -> Result<(), AuditError> {
        if self.v != EVENT_VERSION {
            return Err(AuditError::Invalid("unsupported event version"));
        }
        if !is_timestamp(&self.ts) {
            return Err(AuditError::Invalid("bad timestamp"));
        }
        if !valid_actor_id(&self.actor_id) {
            return Err(AuditError::Invalid("bad actor id"));
        }
        if !valid_action(&self.action) {
            return Err(AuditError::Invalid("bad action"));
        }
        if let Some(target) = &self.target
            && !valid_target(target)
        {
            return Err(AuditError::Invalid("bad target"));
        }
        if let Some(reason) = &self.reason
            && reason.len() > 128
        {
            return Err(AuditError::Invalid("reason too long"));
        }
        if self.decision == Decision::Deny && self.reason.is_none() {
            return Err(AuditError::Invalid("denial requires a reason"));
        }
        if let Some(grant) = &self.grant_id
            && !valid_grant_id(grant)
        {
            return Err(AuditError::Invalid("bad grant id"));
        }
        if !valid_request_id(&self.request_id) {
            return Err(AuditError::Invalid("bad request id"));
        }
        if let Some(source) = &self.source
            && let Some(addr) = &source.addr
            && addr.len() > 64
        {
            return Err(AuditError::Invalid("source address too long"));
        }
        if self.detail.len() > MAX_DETAIL_FIELDS {
            return Err(AuditError::Invalid("too many detail fields"));
        }
        if self
            .detail
            .keys()
            .any(|key| key.is_empty() || key.len() > 64)
        {
            return Err(AuditError::Invalid("bad detail key"));
        }
        if !is_hash(&self.prev_hash) {
            return Err(AuditError::Invalid("bad prev_hash"));
        }
        if !is_hash(&self.hash) {
            return Err(AuditError::Invalid("bad hash"));
        }
        Ok(())
    }

    pub fn validate_sealed(&self) -> Result<(), AuditError> {
        self.validate_unsigned()?;
        if self.hash != self.compute_hash()? {
            return Err(AuditError::Invalid("hash mismatch"));
        }
        Ok(())
    }

    pub fn to_line(&self) -> Result<Vec<u8>, AuditError> {
        let mut line = canonical_json(&serde_json::to_value(self)?);
        line.push(b'\n');
        Ok(line)
    }

    /// Parse one sealed line, validate the schema and check the hash over the
    /// exact JSON that was stored.
    pub fn parse_line(line: &str) -> Result<Self, AuditError> {
        let value: Value = serde_json::from_str(line)?;
        let event: Self = serde_json::from_value(value.clone())?;
        event.validate_unsigned()?;
        let actual = hash_value(&value)?;
        if event.hash != actual {
            return Err(AuditError::Invalid("hash mismatch"));
        }
        Ok(event)
    }
}

pub fn now_rfc3339() -> String {
    OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .ok()
        .and_then(|now| now.format(&Rfc3339).ok())
        .unwrap_or_else(|| "1970-01-01T00:00:00Z".to_owned())
}

/// Canonical JSON: sorted object keys, no whitespace, UTF-8, no ASCII escaping.
pub fn canonical_json(value: &Value) -> Vec<u8> {
    let mut out = String::new();
    write_canonical(value, &mut out);
    out.into_bytes()
}

fn write_canonical(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(number) => out.push_str(&number.to_string()),
        Value::String(string) => {
            out.push_str(&serde_json::to_string(string).expect("string serialization"));
        }
        Value::Array(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            out.push('{');
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            for (index, key) in keys.into_iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(key).expect("key serialization"));
                out.push(':');
                write_canonical(&map[key], out);
            }
            out.push('}');
        }
    }
}

/// Hash a JSON record with its `hash` field removed.
pub fn hash_value(value: &Value) -> Result<String, AuditError> {
    let mut body = value.clone();
    let object = body
        .as_object_mut()
        .ok_or(AuditError::Invalid("event is not an object"))?;
    object.remove("hash");
    let bytes = canonical_json(&body);
    Ok(hex::encode(Sha256::digest(bytes)))
}

fn is_timestamp(value: &str) -> bool {
    value.len() == 20
        && value.ends_with('Z')
        && !value.contains('.')
        && OffsetDateTime::parse(value, &Rfc3339).is_ok()
}

fn valid_actor_id(value: &str) -> bool {
    !value.is_empty() && value.len() <= 64
}

fn valid_action(value: &str) -> bool {
    let mut parts = value.split('.');
    let first = match parts.next() {
        Some(part) => part,
        None => return false,
    };
    if !valid_action_segment(first) {
        return false;
    }
    let mut count = 1;
    for part in parts {
        if !valid_action_segment(part) {
            return false;
        }
        count += 1;
    }
    count >= 2
}

fn valid_action_segment(value: &str) -> bool {
    let mut chars = value.chars();
    match chars.next() {
        Some(first) if first.is_ascii_lowercase() => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

fn valid_target(value: &str) -> bool {
    let Some((prefix, rest)) = value.split_once(':') else {
        return false;
    };
    !prefix.is_empty()
        && prefix.chars().all(|c| c.is_ascii_lowercase())
        && (1..=128).contains(&rest.len())
        && rest
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '-'))
}

fn valid_grant_id(value: &str) -> bool {
    value
        .strip_prefix("grant:")
        .is_some_and(|rest| (1..=64).contains(&rest.len()) && valid_ref_chars(rest))
}

fn valid_request_id(value: &str) -> bool {
    value
        .strip_prefix("req:")
        .is_some_and(|rest| (1..=64).contains(&rest.len()) && valid_ref_chars(rest))
}

fn valid_ref_chars(value: &str) -> bool {
    value
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '-'))
}

fn is_hash(value: &str) -> bool {
    value.len() == 64
        && value
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> AuditEvent {
        AuditEvent {
            v: 1,
            seq: 0,
            ts: "2026-12-11T18:04:22Z".into(),
            actor_type: ActorType::Agent,
            actor_id: "example-agent".into(),
            action: "grant.redeem".into(),
            target: Some("item:0001".into()),
            decision: Decision::Allow,
            reason: Some("policy:research-read".into()),
            grant_id: Some("grant:7d1a".into()),
            request_id: "req:0001".into(),
            source: Some(Source {
                surface: Surface::Mcp,
                addr: Some("192.0.2.12".into()),
            }),
            detail: BTreeMap::from([
                ("mode".to_owned(), DetailValue::String("proxy".into())),
                ("ttl_s".to_owned(), DetailValue::Integer(300)),
            ]),
            prev_hash: ZERO_HASH.into(),
            hash: ZERO_HASH.into(),
        }
    }

    #[test]
    fn matches_reference_hash() {
        let mut event = fixture();
        event.hash = event.compute_hash().unwrap();
        assert_eq!(
            event.hash,
            "6ae5b8a73708726ba02bac2f5fe00cc82caf0b45130ca8b029ddb29b77c1247a"
        );
    }

    #[test]
    fn canonical_json_sorts_keys_and_keeps_unicode() {
        let value = serde_json::json!({"b": 1, "a": {"z": true, "y": "é"}});
        assert_eq!(
            String::from_utf8(canonical_json(&value)).unwrap(),
            "{\"a\":{\"y\":\"é\",\"z\":true},\"b\":1}"
        );
    }

    #[test]
    fn seal_and_parse_round_trip() {
        let input = EventInput::new(
            ActorType::Agent,
            "example-agent",
            "grant.redeem",
            Decision::Allow,
            "req:0001",
        )
        .target("item:0001")
        .reason("policy:research-read")
        .at_time("2026-12-11T18:04:22Z");
        let event = AuditEvent::seal(input, 0, ZERO_HASH).unwrap();
        let line = String::from_utf8(event.to_line().unwrap()).unwrap();
        assert_eq!(AuditEvent::parse_line(&line).unwrap(), event);
    }

    #[test]
    fn denial_requires_a_reason() {
        let input = EventInput::new(
            ActorType::Human,
            "human:sam",
            "grant.deny",
            Decision::Deny,
            "req:0002",
        );
        assert!(matches!(
            AuditEvent::seal(input, 0, ZERO_HASH),
            Err(AuditError::Invalid("denial requires a reason"))
        ));
    }

    #[test]
    fn rejects_bad_patterns() {
        let base = EventInput::new(
            ActorType::System,
            "system",
            "grant.redeem",
            Decision::Allow,
            "req:0003",
        );
        assert!(AuditEvent::seal(base.clone().target("item"), 0, ZERO_HASH).is_err());
        assert!(AuditEvent::seal(base.clone().grant("7d1a"), 0, ZERO_HASH).is_err());
        assert!(AuditEvent::seal(base, 0, "not-a-hash").is_err());
    }

    #[test]
    fn detects_hash_tampering() {
        let input = EventInput::new(
            ActorType::Agent,
            "example-agent",
            "item.reveal",
            Decision::Allow,
            "req:0004",
        );
        let mut event = AuditEvent::seal(input, 0, ZERO_HASH).unwrap();
        event.action = "item.delete".into();
        assert!(matches!(
            event.validate_sealed(),
            Err(AuditError::Invalid("hash mismatch"))
        ));
    }
}
