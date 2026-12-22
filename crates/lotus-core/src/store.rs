use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;
use std::path::Path;

use ipnet::IpNet;
use rusqlite::types::Type;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use time_tz::{ToTimezone, timezones};
use url::Url;

use crate::aead;
use crate::agent::{
    Agent, AgentAccessMode, AgentStatus, AgentUnlockMode, Grant, GrantMode, GrantStatus, Policy,
};
use crate::audit::AuditKey;
use crate::envelope::Envelope;
use crate::error::Error;
use crate::item::{open_item, seal_item};
use crate::kdf::KdfParams;
use crate::kem;
use crate::recovery::{RecoveryEnvelope, RecoveryKey, unwrap_vault, wrap_vault};
use crate::secret::VaultKey;
use crate::vault::{create_vault, open_secret, seal_secret, unlock_vault, wrap_vault_key};

const SCHEMA_VERSION: &str = "21";
const SUITE_AEAD: &str = "v1:xchacha20poly1305";
const AUDIT_KEY_META: &str = "audit_signing_key";
const AUDIT_KEY_AAD: &[u8] = b"lotus-bearer:audit-signing-key:v1";
const BACKUP_CONFIG_META: &str = "backup_config";
const BACKUP_CONFIG_AAD: &[u8] = b"lotus-bearer:backup-config:v1";
const BACKUP_STATUS_META: &str = "backup_status";
const POLICY_AAD: &[u8] = b"lotus-bearer:policy:v1";
const AGENT_SEED_AAD: &[u8] = b"lotus-bearer:agent-seed:v1";
const RECOVERY_META: &str = "recovery_envelope";

#[derive(Debug, Serialize, Deserialize)]
struct PolicyBody {
    mode: GrantMode,
    high_risk: bool,
    #[serde(default)]
    proxy: Option<crate::agent::ProxyPolicy>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum GroupAccessMode {
    #[default]
    Inherit,
    Brokered,
}

impl GroupAccessMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Inherit => "inherit",
            Self::Brokered => "brokered",
        }
    }

    pub fn parse(value: &str) -> Result<Self, StoreError> {
        match value {
            "inherit" => Ok(Self::Inherit),
            "brokered" => Ok(Self::Brokered),
            // Legacy rows: reveal is no longer an available mode.
            "plaintext" => Ok(Self::Brokered),
            _ => Err(StoreError::Corrupt("group access mode")),
        }
    }
}

/// A named bundle of credentials and the agents it is applied to.
#[derive(Debug, Clone, Serialize)]
pub struct Group {
    pub id: String,
    pub name: String,
    pub high_risk: bool,
    pub can_unlock: bool,
    pub access_mode: GroupAccessMode,
    pub item_ids: Vec<String>,
    pub direct_item_ids: Vec<String>,
    pub credential_group_ids: Vec<String>,
    pub agent_ids: Vec<String>,
    pub direct_agent_ids: Vec<String>,
    pub agent_group_ids: Vec<String>,
    pub group_ref_ids: Vec<String>,
    pub asset_ids: Vec<String>,
    pub direct_asset_ids: Vec<String>,
    pub asset_group_ids: Vec<String>,
    pub exclusions: Vec<GraftExclusion>,
    pub created_at: String,
    pub updated_at: String,
}

/// A policy-local removal. Inventory membership is unchanged; the item is
/// hidden and unauthorized only inside this Graft.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraftExclusion {
    pub kind: String,
    pub entity_id: String,
}

/// One visual placement inside a Graft. The layout is presentation only; the
/// policy is still derived from the group reference tables.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupLayoutEntry {
    pub group_id: String,
    pub node_kind: String,
    pub node_id: String,
    pub parent_kind: String,
    pub parent_id: String,
    #[serde(default)]
    pub position: i64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct GroupLayoutInput {
    pub node_kind: String,
    pub node_id: String,
    pub parent_kind: String,
    pub parent_id: String,
    #[serde(default)]
    pub position: i64,
}

/// An inventory folder of agents, owned by the Agents page. A Graft references
/// one or more agent groups; membership changes here flow to every Graft.
#[derive(Debug, Clone, Serialize)]
pub struct AgentGroup {
    pub id: String,
    pub name: String,
    pub description: Option<String>,
    pub can_unlock: bool,
    pub agent_ids: Vec<String>,
    pub created_at: String,
    pub updated_at: String,
}

/// A target an agent can reach with a credential. Hosts are exact
/// destinations; networks are CIDR scopes; URLs are HTTP origins with an
/// optional path prefix.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssetKind {
    /// Legacy exact destination. New assets use `Network` or `Domain`.
    Host,
    /// An IP or CIDR. Any host and port inside the range is in scope.
    Network,
    /// A DNS name, optionally `*.` wildcard, with any port and path.
    Domain,
    /// Legacy HTTP origin with an optional path prefix.
    Url,
}

impl AssetKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Host => "host",
            Self::Network => "network",
            Self::Domain => "domain",
            Self::Url => "url",
        }
    }

    pub fn parse(value: &str) -> Result<Self, StoreError> {
        match value {
            "host" => Ok(Self::Host),
            "network" => Ok(Self::Network),
            "domain" => Ok(Self::Domain),
            "url" => Ok(Self::Url),
            _ => Err(StoreError::Corrupt("asset kind")),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Asset {
    pub id: String,
    pub name: String,
    pub kind: AssetKind,
    pub address: String,
    pub port: u16,
    pub allow_private: bool,
    pub notes: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AssetGroup {
    pub id: String,
    pub name: String,
    pub description: Option<String>,
    pub asset_ids: Vec<String>,
    pub created_at: String,
    pub updated_at: String,
}

/// A user-defined folder for credentials. Membership is organizational only;
/// it never grants access to an agent. Access still comes from environments,
/// access groups and asset alignment.
#[derive(Debug, Clone, Serialize)]
pub struct CredentialGroup {
    pub id: String,
    pub name: String,
    pub description: Option<String>,
    pub item_ids: Vec<String>,
    pub created_at: String,
    pub updated_at: String,
}

/// An owner-encrypted group-key wrap delivered to one agent.
#[derive(Debug, Clone, Serialize)]
pub struct AgentUnlockWrap {
    pub group_id: String,
    pub group_name: String,
    pub kem_ciphertext: Vec<u8>,
    pub nonce: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentDirectUnlockWrap {
    pub kem_ciphertext: Vec<u8>,
    pub nonce: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

type AgentRow = (
    String,
    String,
    String,
    Option<String>,
    String,
    String,
    String,
    String,
    Option<String>,
    Option<String>,
);

/// A pending agent enrollment awaiting GUI approval. Only public keys are
/// stored; the private ML-DSA and ML-KEM keys stay with the agent.
#[derive(Debug, Clone, Serialize)]
pub struct AgentEnrollment {
    pub id: String,
    pub name: String,
    pub public_key: String,
    pub kem_public_key: String,
    pub code: String,
    pub csr_pem: Option<String>,
    pub status: String,
    pub agent_id: Option<String>,
    pub created_at: String,
    pub expires_at: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AgentCertificateRecord {
    pub agent_id: String,
    pub cert_pem: String,
    pub serial: String,
    pub issued_at: String,
    pub expires_at: String,
    pub revoked_at: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SeasonMode {
    Always,
    Window,
}

impl SeasonMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Always => "always",
            Self::Window => "window",
        }
    }

    pub fn parse(value: &str) -> Result<Self, Error> {
        match value {
            "always" => Ok(Self::Always),
            "window" => Ok(Self::Window),
            _ => Err(Error::UnsupportedSuite("unknown season mode".into())),
        }
    }
}

/// A recurring access window plus optional expiry and auto-prune dates.
/// All weekdays use a Monday-first bitmask (bit 0 = Monday .. bit 6 = Sunday).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Season {
    pub agent_id: String,
    pub mode: SeasonMode,
    pub days: u8,
    pub start_minute: u32,
    pub end_minute: u32,
    pub timezone: String,
    pub expires_at: Option<String>,
    pub auto_delete_at: Option<String>,
    pub updated_at: String,
}

impl Season {
    pub fn allows(&self, now: OffsetDateTime) -> bool {
        schedule_allows(
            self.mode,
            self.days,
            self.start_minute,
            self.end_minute,
            &self.timezone,
            self.expires_at.as_deref(),
            self.auto_delete_at.as_deref(),
            now,
        )
    }

    pub fn allows_now(&self) -> bool {
        self.allows(OffsetDateTime::now_utc())
    }

    pub fn valid_timezone(value: &str) -> bool {
        timezones::get_by_name(value).is_some()
    }
}

/// A group-scoped access window. It gates credentials granted through this
/// group and group unlock; direct agent grants are unaffected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupSeason {
    pub group_id: String,
    pub mode: SeasonMode,
    pub days: u8,
    pub start_minute: u32,
    pub end_minute: u32,
    pub timezone: String,
    pub expires_at: Option<String>,
    pub auto_delete_at: Option<String>,
    pub updated_at: String,
}

impl GroupSeason {
    pub fn allows(&self, now: OffsetDateTime) -> bool {
        schedule_allows(
            self.mode,
            self.days,
            self.start_minute,
            self.end_minute,
            &self.timezone,
            self.expires_at.as_deref(),
            self.auto_delete_at.as_deref(),
            now,
        )
    }

    pub fn allows_now(&self) -> bool {
        self.allows(OffsetDateTime::now_utc())
    }

    pub fn valid_timezone(value: &str) -> bool {
        timezones::get_by_name(value).is_some()
    }
}

#[allow(clippy::too_many_arguments)]
fn schedule_allows(
    mode: SeasonMode,
    days: u8,
    start_minute: u32,
    end_minute: u32,
    timezone: &str,
    expires_at: Option<&str>,
    auto_delete_at: Option<&str>,
    now: OffsetDateTime,
) -> bool {
    if let Some(value) = expires_at {
        let Ok(expires) = OffsetDateTime::parse(value, &Rfc3339) else {
            return false;
        };
        if now >= expires {
            return false;
        }
    }
    if let Some(value) = auto_delete_at {
        let Ok(delete_at) = OffsetDateTime::parse(value, &Rfc3339) else {
            return false;
        };
        if now >= delete_at {
            return false;
        }
    }
    if mode == SeasonMode::Always {
        return true;
    }
    let Some(tz) = timezones::get_by_name(timezone) else {
        return false;
    };
    let local = now.to_timezone(tz);
    let weekday = local.weekday().number_from_monday();
    if days & (1 << (weekday - 1)) == 0 {
        return false;
    }
    let minute = u32::from(local.hour()) * 60 + u32::from(local.minute());
    if start_minute <= end_minute {
        minute >= start_minute && minute <= end_minute
    } else {
        minute >= start_minute || minute <= end_minute
    }
}

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value BLOB NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS items (
    id         BLOB PRIMARY KEY,
    type       TEXT NOT NULL,
    version    INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    suite      TEXT NOT NULL,
    blob       BLOB NOT NULL
) STRICT;

CREATE INDEX IF NOT EXISTS items_created_at ON items(created_at);

CREATE TABLE IF NOT EXISTS agents (
    id         TEXT PRIMARY KEY,
    name       TEXT NOT NULL,
    public_key TEXT NOT NULL,
    kem_public_key TEXT,
    access_mode TEXT NOT NULL DEFAULT 'inherit',
    unlock_mode TEXT NOT NULL DEFAULT 'inherit',
    status     TEXT NOT NULL,
    created_at TEXT NOT NULL,
    last_seen_at TEXT,
    revoked_at TEXT
) STRICT;

CREATE TABLE IF NOT EXISTS policies (
    id         TEXT PRIMARY KEY,
    agent_id   TEXT NOT NULL REFERENCES agents(id),
    item_id    BLOB NOT NULL REFERENCES items(id),
    mode       TEXT NOT NULL,
    high_risk  INTEGER NOT NULL DEFAULT 0,
    version    INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    blob       BLOB NOT NULL,
    UNIQUE(agent_id, item_id)
) STRICT;

CREATE TABLE IF NOT EXISTS grants (
    id         TEXT PRIMARY KEY,
    agent_id   TEXT NOT NULL REFERENCES agents(id),
    item_id    BLOB NOT NULL REFERENCES items(id),
    mode       TEXT NOT NULL,
    ttl_s      INTEGER NOT NULL,
    uses_left  INTEGER NOT NULL,
    issued_at  TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    status     TEXT NOT NULL,
    request_id TEXT NOT NULL,
    signature  BLOB NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS groups (
    id         TEXT PRIMARY KEY,
    name       TEXT NOT NULL COLLATE NOCASE UNIQUE,
    high_risk  INTEGER NOT NULL DEFAULT 0,
    can_unlock INTEGER NOT NULL DEFAULT 0,
    access_mode TEXT NOT NULL DEFAULT 'inherit',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS group_refs (
    parent_group_id TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    child_group_id  TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    created_at      TEXT NOT NULL,
    PRIMARY KEY(parent_group_id, child_group_id),
    CHECK (parent_group_id <> child_group_id)
) STRICT;

-- Every policy plus every policy it references, recursively. A Graft can use
-- another Graft as a branch without copying its inventory.
CREATE VIEW IF NOT EXISTS group_closure AS
WITH RECURSIVE closure(group_id, member_group_id) AS (
    SELECT id, id FROM groups
    UNION
    SELECT closure.group_id, group_refs.child_group_id
    FROM closure
    JOIN group_refs ON group_refs.parent_group_id = closure.member_group_id
)
SELECT group_id, member_group_id FROM closure;

CREATE TABLE IF NOT EXISTS group_items (
    group_id TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    item_id  BLOB NOT NULL REFERENCES items(id) ON DELETE CASCADE,
    PRIMARY KEY(group_id, item_id)
) STRICT;

CREATE TABLE IF NOT EXISTS group_agents (
    group_id TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    PRIMARY KEY(group_id, agent_id)
) STRICT;

CREATE TABLE IF NOT EXISTS agent_groups (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL COLLATE NOCASE UNIQUE,
    description TEXT,
    can_unlock  INTEGER NOT NULL DEFAULT 0,
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS agent_group_agents (
    agent_group_id TEXT NOT NULL REFERENCES agent_groups(id) ON DELETE CASCADE,
    agent_id       TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    PRIMARY KEY(agent_group_id, agent_id)
) STRICT;

CREATE TABLE IF NOT EXISTS agent_group_unlock_keys (
    agent_group_id TEXT PRIMARY KEY REFERENCES agent_groups(id) ON DELETE CASCADE,
    key_nonce      BLOB NOT NULL,
    key_cipher     BLOB NOT NULL,
    created_at     TEXT NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS agent_group_unlock_vault (
    agent_group_id TEXT PRIMARY KEY REFERENCES agent_groups(id) ON DELETE CASCADE,
    nonce          BLOB NOT NULL,
    ciphertext     BLOB NOT NULL,
    created_at     TEXT NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS agent_group_unlock_wraps (
    agent_group_id TEXT NOT NULL REFERENCES agent_groups(id) ON DELETE CASCADE,
    agent_id       TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    kem_ciphertext BLOB NOT NULL,
    nonce          BLOB NOT NULL,
    ciphertext     BLOB NOT NULL,
    created_at     TEXT NOT NULL,
    PRIMARY KEY(agent_group_id, agent_id)
) STRICT;

CREATE TABLE IF NOT EXISTS group_agent_groups (
    group_id       TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    agent_group_id TEXT NOT NULL REFERENCES agent_groups(id) ON DELETE CASCADE,
    PRIMARY KEY(group_id, agent_group_id)
) STRICT;

-- Effective agent membership for a Graft: direct agents plus every agent in
-- each linked inventory agent group. The view keeps Graft live when an agent
-- group changes on the Agents page.
CREATE VIEW IF NOT EXISTS group_effective_agents AS
SELECT closure.group_id, ga.agent_id
FROM group_closure closure
JOIN group_agents ga ON ga.group_id = closure.member_group_id
WHERE NOT EXISTS (
    SELECT 1 FROM graft_exclusions exclusion
    WHERE exclusion.group_id = closure.group_id
      AND exclusion.kind = 'agent' AND exclusion.entity_id = ga.agent_id
)
UNION
SELECT closure.group_id, aga.agent_id
FROM group_closure closure
JOIN group_agent_groups gag ON gag.group_id = closure.member_group_id
JOIN agent_group_agents aga ON aga.agent_group_id = gag.agent_group_id
WHERE NOT EXISTS (
    SELECT 1 FROM graft_exclusions exclusion
    WHERE exclusion.group_id = closure.group_id
      AND (
          (exclusion.kind = 'agentgroup' AND exclusion.entity_id = gag.agent_group_id)
          OR (exclusion.kind = 'agent' AND exclusion.entity_id = aga.agent_id)
      )
);

CREATE TABLE IF NOT EXISTS assets (
    id         TEXT PRIMARY KEY,
    name       TEXT NOT NULL,
    kind       TEXT NOT NULL,
    address       TEXT NOT NULL,
    port          INTEGER NOT NULL DEFAULT 0,
    allow_private INTEGER NOT NULL DEFAULT 0,
    notes         TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(kind, address, port)
) STRICT;

CREATE TABLE IF NOT EXISTS asset_groups (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL COLLATE NOCASE UNIQUE,
    description TEXT,
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS asset_group_assets (
    asset_group_id TEXT NOT NULL REFERENCES asset_groups(id) ON DELETE CASCADE,
    asset_id       TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    PRIMARY KEY(asset_group_id, asset_id)
) STRICT;

CREATE TABLE IF NOT EXISTS credential_groups (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL COLLATE NOCASE UNIQUE,
    description TEXT,
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS credential_group_items (
    credential_group_id TEXT NOT NULL REFERENCES credential_groups(id) ON DELETE CASCADE,
    item_id             BLOB NOT NULL REFERENCES items(id) ON DELETE CASCADE,
    PRIMARY KEY(credential_group_id, item_id)
) STRICT;

CREATE TABLE IF NOT EXISTS group_credential_groups (
    group_id             TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    credential_group_id  TEXT NOT NULL REFERENCES credential_groups(id) ON DELETE CASCADE,
    PRIMARY KEY(group_id, credential_group_id)
) STRICT;

-- Policy-local removal. The inventory link stays; this policy just stops
-- showing/using the entity. Adding it back clears the row.
CREATE TABLE IF NOT EXISTS graft_exclusions (
    group_id   TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    kind       TEXT NOT NULL CHECK(kind IN ('agent', 'agentgroup', 'credential', 'credentialgroup', 'asset', 'assetgroup')),
    entity_id  TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY(group_id, kind, entity_id)
) STRICT;

-- Target scope for a credential inside one Graft. It grants the credential on
-- the target without changing the credential's inventory-wide alignment.
CREATE TABLE IF NOT EXISTS graft_scopes (
    group_id    TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    item_id     BLOB NOT NULL REFERENCES items(id) ON DELETE CASCADE,
    target_kind TEXT NOT NULL CHECK(target_kind IN ('asset', 'assetgroup')),
    target_id   TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    PRIMARY KEY(group_id, item_id, target_kind, target_id)
) STRICT;

-- Agent-scoped target for one Graft branch. An empty agent set means the
-- target applies to every agent in the policy.
CREATE TABLE IF NOT EXISTS graft_agent_scopes (
    group_id    TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    item_id     BLOB NOT NULL REFERENCES items(id) ON DELETE CASCADE,
    agent_id    TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    target_kind TEXT NOT NULL CHECK(target_kind IN ('asset', 'assetgroup')),
    target_id   TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    PRIMARY KEY(group_id, item_id, agent_id, target_kind, target_id)
) STRICT;

-- Agent-group-scoped target for one Graft branch.
CREATE TABLE IF NOT EXISTS graft_agent_group_scopes (
    group_id       TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    item_id        BLOB NOT NULL REFERENCES items(id) ON DELETE CASCADE,
    agent_group_id TEXT NOT NULL REFERENCES agent_groups(id) ON DELETE CASCADE,
    target_kind    TEXT NOT NULL CHECK(target_kind IN ('asset', 'assetgroup')),
    target_id      TEXT NOT NULL,
    created_at     TEXT NOT NULL,
    PRIMARY KEY(group_id, item_id, agent_group_id, target_kind, target_id)
) STRICT;

-- Visual tree placement for one Graft. Presentation only.
CREATE TABLE IF NOT EXISTS graft_layout (
    group_id    TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    node_kind   TEXT NOT NULL,
    node_id     TEXT NOT NULL,
    parent_kind TEXT NOT NULL,
    parent_id   TEXT NOT NULL,
    position    INTEGER NOT NULL DEFAULT 0,
    updated_at  TEXT NOT NULL,
    PRIMARY KEY(group_id, node_kind, node_id)
) STRICT;

-- Sibling order for each Graft. Presentation only.
CREATE TABLE IF NOT EXISTS graft_order (
    group_id   TEXT PRIMARY KEY REFERENCES groups(id) ON DELETE CASCADE,
    order_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
) STRICT;

-- Effective credential membership for an access group: direct credentials
-- plus every credential currently inside each linked credential group. The
-- view keeps access groups live when a credential group changes.
CREATE VIEW IF NOT EXISTS group_effective_items AS
SELECT closure.group_id, gi.item_id
FROM group_closure closure
JOIN group_items gi ON gi.group_id = closure.member_group_id
WHERE NOT EXISTS (
    SELECT 1 FROM graft_exclusions exclusion
    WHERE exclusion.group_id = closure.group_id
      AND exclusion.kind = 'credential' AND exclusion.entity_id = lower(hex(gi.item_id))
)
UNION
SELECT closure.group_id, cgi.item_id
FROM group_closure closure
JOIN group_credential_groups gcg ON gcg.group_id = closure.member_group_id
JOIN credential_group_items cgi ON cgi.credential_group_id = gcg.credential_group_id
WHERE NOT EXISTS (
    SELECT 1 FROM graft_exclusions exclusion
    WHERE exclusion.group_id = closure.group_id
      AND (
          (exclusion.kind = 'credentialgroup' AND exclusion.entity_id = gcg.credential_group_id)
          OR (exclusion.kind = 'credential' AND exclusion.entity_id = lower(hex(cgi.item_id)))
      )
)
UNION
SELECT base.group_id, sibling.item_id
FROM (
    SELECT closure.group_id, gi.item_id
    FROM group_closure closure
    JOIN group_items gi ON gi.group_id = closure.member_group_id
    WHERE NOT EXISTS (
        SELECT 1 FROM graft_exclusions exclusion
        WHERE exclusion.group_id = closure.group_id
          AND exclusion.kind = 'credential' AND exclusion.entity_id = lower(hex(gi.item_id))
    )
) base
JOIN credential_group_items own ON own.item_id = base.item_id
JOIN credential_group_items sibling ON sibling.credential_group_id = own.credential_group_id
WHERE NOT EXISTS (
    SELECT 1 FROM graft_exclusions exclusion
    WHERE exclusion.group_id = base.group_id
      AND exclusion.kind = 'credential' AND exclusion.entity_id = lower(hex(sibling.item_id))
);

CREATE TABLE IF NOT EXISTS credential_assets (
    item_id  BLOB NOT NULL REFERENCES items(id) ON DELETE CASCADE,
    asset_id TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    PRIMARY KEY(item_id, asset_id)
) STRICT;

CREATE TABLE IF NOT EXISTS credential_asset_groups (
    item_id        BLOB NOT NULL REFERENCES items(id) ON DELETE CASCADE,
    asset_group_id TEXT NOT NULL REFERENCES asset_groups(id) ON DELETE CASCADE,
    PRIMARY KEY(item_id, asset_group_id)
) STRICT;

CREATE TABLE IF NOT EXISTS group_assets (
    group_id TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    asset_id TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    PRIMARY KEY(group_id, asset_id)
) STRICT;

CREATE TABLE IF NOT EXISTS group_asset_groups (
    group_id       TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    asset_group_id TEXT NOT NULL REFERENCES asset_groups(id) ON DELETE CASCADE,
    PRIMARY KEY(group_id, asset_group_id)
) STRICT;

CREATE TABLE IF NOT EXISTS group_unlock_keys (
    group_id     TEXT PRIMARY KEY REFERENCES groups(id) ON DELETE CASCADE,
    key_nonce    BLOB NOT NULL,
    key_cipher   BLOB NOT NULL,
    created_at   TEXT NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS group_unlock_vault (
    group_id     TEXT PRIMARY KEY REFERENCES groups(id) ON DELETE CASCADE,
    nonce        BLOB NOT NULL,
    ciphertext   BLOB NOT NULL,
    created_at   TEXT NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS group_agent_wraps (
    group_id       TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    agent_id       TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    kem_ciphertext BLOB NOT NULL,
    nonce          BLOB NOT NULL,
    ciphertext     BLOB NOT NULL,
    created_at     TEXT NOT NULL,
    PRIMARY KEY(group_id, agent_id)
) STRICT;

CREATE TABLE IF NOT EXISTS agent_unlock_keys (
    agent_id   TEXT PRIMARY KEY REFERENCES agents(id) ON DELETE CASCADE,
    key_nonce  BLOB NOT NULL,
    key_cipher BLOB NOT NULL,
    created_at TEXT NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS agent_unlock_vault (
    agent_id   TEXT PRIMARY KEY REFERENCES agents(id) ON DELETE CASCADE,
    nonce      BLOB NOT NULL,
    ciphertext BLOB NOT NULL,
    created_at TEXT NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS agent_unlock_wraps (
    agent_id       TEXT PRIMARY KEY REFERENCES agents(id) ON DELETE CASCADE,
    kem_ciphertext BLOB NOT NULL,
    nonce          BLOB NOT NULL,
    ciphertext     BLOB NOT NULL,
    created_at     TEXT NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS agent_seeds (
    agent_id   TEXT PRIMARY KEY REFERENCES agents(id) ON DELETE CASCADE,
    blob       BLOB,
    token_hash TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    claimed_at TEXT
) STRICT;

CREATE TABLE IF NOT EXISTS agent_enrollments (
    id             TEXT PRIMARY KEY,
    name           TEXT NOT NULL,
    public_key     TEXT NOT NULL,
    kem_public_key TEXT NOT NULL,
    nonce          TEXT NOT NULL,
    code           TEXT NOT NULL,
    csr_pem        TEXT,
    status         TEXT NOT NULL,
    agent_id       TEXT,
    created_at     TEXT NOT NULL,
    expires_at     TEXT NOT NULL,
    decided_at     TEXT
) STRICT;

CREATE INDEX IF NOT EXISTS agent_enrollments_status
    ON agent_enrollments(status, expires_at);

CREATE TABLE IF NOT EXISTS agent_certificates (
    agent_id   TEXT PRIMARY KEY REFERENCES agents(id) ON DELETE CASCADE,
    cert_pem   TEXT NOT NULL,
    serial     TEXT NOT NULL,
    issued_at  TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    revoked_at TEXT
) STRICT;

CREATE TABLE IF NOT EXISTS agent_seasons (
    agent_id      TEXT PRIMARY KEY REFERENCES agents(id) ON DELETE CASCADE,
    mode          TEXT NOT NULL,
    days          INTEGER NOT NULL,
    start_minute  INTEGER NOT NULL,
    end_minute    INTEGER NOT NULL,
    timezone      TEXT NOT NULL,
    expires_at    TEXT,
    auto_delete_at TEXT,
    updated_at    TEXT NOT NULL
) STRICT;

CREATE INDEX IF NOT EXISTS agent_seasons_auto_delete ON agent_seasons(auto_delete_at);

CREATE TABLE IF NOT EXISTS group_seasons (
    group_id      TEXT PRIMARY KEY REFERENCES groups(id) ON DELETE CASCADE,
    mode          TEXT NOT NULL,
    days          INTEGER NOT NULL,
    start_minute  INTEGER NOT NULL,
    end_minute    INTEGER NOT NULL,
    timezone      TEXT NOT NULL,
    expires_at    TEXT,
    auto_delete_at TEXT,
    updated_at    TEXT NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS proposals (
    id         TEXT PRIMARY KEY,
    agent_id   TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    kind       TEXT NOT NULL,
    status     TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    decided_at TEXT,
    decided_by TEXT,
    applied_at TEXT,
    error      TEXT,
    payload    BLOB NOT NULL
) STRICT;

CREATE INDEX IF NOT EXISTS proposals_status ON proposals(status, created_at);
CREATE INDEX IF NOT EXISTS proposals_agent ON proposals(agent_id, created_at);

-- Public SSH host keys the Bearer has approved. Host keys are public
-- configuration, not secrets; the executor materializes the matching
-- known_hosts lines for each Brokered SSH request.
CREATE TABLE IF NOT EXISTS host_keys (
    id          TEXT PRIMARY KEY,
    host        TEXT NOT NULL,
    port        INTEGER NOT NULL DEFAULT 22,
    key_type    TEXT NOT NULL,
    public_key  TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    asset_id    TEXT,
    source_proposal_id TEXT,
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL,
    UNIQUE(host, port, key_type)
) STRICT;

CREATE INDEX IF NOT EXISTS host_keys_host ON host_keys(host, port);

CREATE INDEX IF NOT EXISTS grants_agent ON grants(agent_id);
"#;

/// The effective-credential view is derived from the access graph, not stored.
/// A credential group is an upstream bucket: when any of its credentials is a
/// direct member of an access group, every credential in that folder is
/// effective for the access group. The explicit `group_credential_groups`
/// link remains supported and is redundant with the shared-member rule.
const GROUP_EFFECTIVE_ITEMS_VIEW: &str = r#"
DROP VIEW IF EXISTS group_effective_items;
CREATE VIEW group_effective_items AS
SELECT closure.group_id, gi.item_id
FROM group_closure closure
JOIN group_items gi ON gi.group_id = closure.member_group_id
WHERE NOT EXISTS (
    SELECT 1 FROM graft_exclusions exclusion
    WHERE exclusion.group_id = closure.group_id
      AND exclusion.kind = 'credential' AND exclusion.entity_id = lower(hex(gi.item_id))
)
UNION
SELECT closure.group_id, cgi.item_id
FROM group_closure closure
JOIN group_credential_groups gcg ON gcg.group_id = closure.member_group_id
JOIN credential_group_items cgi ON cgi.credential_group_id = gcg.credential_group_id
WHERE NOT EXISTS (
    SELECT 1 FROM graft_exclusions exclusion
    WHERE exclusion.group_id = closure.group_id
      AND (
          (exclusion.kind = 'credentialgroup' AND exclusion.entity_id = gcg.credential_group_id)
          OR (exclusion.kind = 'credential' AND exclusion.entity_id = lower(hex(cgi.item_id)))
      )
)
UNION
SELECT base.group_id, sibling.item_id
FROM (
    SELECT closure.group_id, gi.item_id
    FROM group_closure closure
    JOIN group_items gi ON gi.group_id = closure.member_group_id
    WHERE NOT EXISTS (
        SELECT 1 FROM graft_exclusions exclusion
        WHERE exclusion.group_id = closure.group_id
          AND exclusion.kind = 'credential' AND exclusion.entity_id = lower(hex(gi.item_id))
    )
) base
JOIN credential_group_items own ON own.item_id = base.item_id
JOIN credential_group_items sibling ON sibling.credential_group_id = own.credential_group_id
WHERE NOT EXISTS (
    SELECT 1 FROM graft_exclusions exclusion
    WHERE exclusion.group_id = base.group_id
      AND exclusion.kind = 'credential' AND exclusion.entity_id = lower(hex(sibling.item_id))
);
"#;

fn refresh_group_effective_items_view(conn: &Connection) -> Result<(), rusqlite::Error> {
    conn.execute_batch(GROUP_EFFECTIVE_ITEMS_VIEW)
}

/// The effective-agent view is derived from the policy graph. A Graft may list
/// an inventory agent group by reference; adding or removing an agent on the
/// Agents page changes every Graft that references the group, with no apply.
const GROUP_EFFECTIVE_AGENTS_VIEW: &str = r#"
DROP VIEW IF EXISTS group_effective_agents;
CREATE VIEW group_effective_agents AS
SELECT closure.group_id, ga.agent_id
FROM group_closure closure
JOIN group_agents ga ON ga.group_id = closure.member_group_id
WHERE NOT EXISTS (
    SELECT 1 FROM graft_exclusions exclusion
    WHERE exclusion.group_id = closure.group_id
      AND exclusion.kind = 'agent' AND exclusion.entity_id = ga.agent_id
)
UNION
SELECT closure.group_id, aga.agent_id
FROM group_closure closure
JOIN group_agent_groups gag ON gag.group_id = closure.member_group_id
JOIN agent_group_agents aga ON aga.agent_group_id = gag.agent_group_id
WHERE NOT EXISTS (
    SELECT 1 FROM graft_exclusions exclusion
    WHERE exclusion.group_id = closure.group_id
      AND (
          (exclusion.kind = 'agentgroup' AND exclusion.entity_id = gag.agent_group_id)
          OR (exclusion.kind = 'agent' AND exclusion.entity_id = aga.agent_id)
      )
);
"#;

fn refresh_group_effective_agents_view(conn: &Connection) -> Result<(), rusqlite::Error> {
    conn.execute_batch(GROUP_EFFECTIVE_AGENTS_VIEW)
}

/// Effective assets for an access group: direct assets plus the members of
/// every asset group the Graft references, honoring policy-local exclusions.
const GROUP_EFFECTIVE_ASSETS_VIEW: &str = r#"
DROP VIEW IF EXISTS group_effective_assets;
CREATE VIEW group_effective_assets AS
SELECT closure.group_id, ga.asset_id
FROM group_closure closure
JOIN group_assets ga ON ga.group_id = closure.member_group_id
WHERE NOT EXISTS (
    SELECT 1 FROM graft_exclusions exclusion
    WHERE exclusion.group_id = closure.group_id
      AND exclusion.kind = 'asset' AND exclusion.entity_id = ga.asset_id
)
UNION
SELECT closure.group_id, aga.asset_id
FROM group_closure closure
JOIN group_asset_groups gag ON gag.group_id = closure.member_group_id
JOIN asset_group_assets aga ON aga.asset_group_id = gag.asset_group_id
WHERE NOT EXISTS (
    SELECT 1 FROM graft_exclusions exclusion
    WHERE exclusion.group_id = closure.group_id
      AND (
          (exclusion.kind = 'assetgroup' AND exclusion.entity_id = gag.asset_group_id)
          OR (exclusion.kind = 'asset' AND exclusion.entity_id = aga.asset_id)
      )
);
"#;

fn refresh_group_effective_assets_view(conn: &Connection) -> Result<(), rusqlite::Error> {
    conn.execute_batch(GROUP_EFFECTIVE_ASSETS_VIEW)
}

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("sqlite: {0}")]
    Sqlite(#[from] rusqlite::Error),

    #[error("core: {0}")]
    Core(#[from] Error),

    #[error("json: {0}")]
    Json(#[from] serde_json::Error),

    #[error("vault already initialized")]
    AlreadyInitialized,

    #[error("vault not initialized")]
    NotInitialized,

    #[error("unsupported schema version")]
    UnsupportedSchema,

    #[error("item not found")]
    NotFound,

    #[error("version conflict")]
    Conflict,

    #[error("invalid item type")]
    InvalidItemType,

    #[error("invalid item id")]
    InvalidItemId,

    #[error("invalid agent key")]
    InvalidAgentKey,

    #[error("agent revoked")]
    AgentRevoked,

    #[error("group name already exists")]
    GroupExists,

    #[error("invalid asset: {0}")]
    InvalidAsset(&'static str),

    #[error("asset already exists")]
    AssetExists,

    #[error("credential group name already exists")]
    CredentialGroupExists,

    #[error("invalid credential group: {0}")]
    InvalidCredentialGroup(&'static str),

    #[error("grant is not redeemable")]
    GrantUnavailable,

    #[error("recovery key is not configured")]
    RecoveryUnavailable,

    #[error("corrupt stored value: {0}")]
    Corrupt(&'static str),

    #[error("audit: {0}")]
    Audit(#[from] crate::audit::AuditError),
}

/// A random 16-byte item identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ItemId([u8; 16]);

impl ItemId {
    pub fn random() -> Result<Self, StoreError> {
        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes).map_err(|_| StoreError::Core(Error::Randomness))?;
        Ok(Self(bytes))
    }

    pub fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    pub fn from_hex(value: &str) -> Result<Self, StoreError> {
        let bytes = hex::decode(value).map_err(|_| StoreError::InvalidItemId)?;
        let bytes: [u8; 16] = bytes.try_into().map_err(|_| StoreError::InvalidItemId)?;
        Ok(Self(bytes))
    }
}

impl fmt::Display for ItemId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// The ways a credential can be exercised. Proxy and SSH exec are
/// protocol-specific capabilities; agents never receive the secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UseMode {
    Proxy,
    SshExec,
    Snmp,
}

impl UseMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Proxy => "proxy",
            Self::SshExec => "ssh_exec",
            Self::Snmp => "snmp",
        }
    }
}

/// The clear, indexed item type. Names and secrets remain inside the blob.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ItemType {
    Password,
    Token,
    SshKey,
    Cisco,
    Snmp,
    RecoveryCode,
    Note,
}

impl ItemType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::Token => "token",
            Self::SshKey => "ssh",
            Self::Cisco => "cisco",
            Self::Snmp => "snmp",
            Self::RecoveryCode => "recovery",
            Self::Note => "note",
        }
    }

    /// Capabilities are explicit so the API, GUI and agent broker cannot
    /// advertise a mode the item type cannot support.
    pub fn use_modes(self) -> &'static [UseMode] {
        match self {
            Self::Password => &[UseMode::Proxy, UseMode::SshExec],
            Self::Token => &[UseMode::Proxy],
            Self::SshKey => &[UseMode::SshExec],
            Self::Cisco => &[UseMode::SshExec],
            Self::Snmp => &[UseMode::Snmp],
            Self::RecoveryCode | Self::Note => &[],
        }
    }

    pub fn supports_use_mode(self, mode: UseMode) -> bool {
        self.use_modes().contains(&mode)
    }

    pub fn parse(value: &str) -> Result<Self, StoreError> {
        match value {
            "password" => Ok(Self::Password),
            "token" => Ok(Self::Token),
            "ssh" => Ok(Self::SshKey),
            "cisco" => Ok(Self::Cisco),
            "snmp" => Ok(Self::Snmp),
            "recovery" => Ok(Self::RecoveryCode),
            "note" => Ok(Self::Note),
            _ => Err(StoreError::InvalidItemType),
        }
    }
}

/// The plaintext of an item. This structure is serialized and encrypted as one blob.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemPayload {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    #[serde(with = "serde_bytes")]
    pub secret: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
    /// Optional header name for an API token. Defaults to `Authorization`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header: Option<String>,
    /// Optional prefix prepended to the token value, for example `Bearer`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
    #[serde(default)]
    pub canary: bool,
    /// Encrypted type-specific fields (Cisco enable password, SNMP settings).
    /// Never part of the clear index; list responses do not expose them.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub fields: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ItemSummary {
    pub id: ItemId,
    pub item_type: ItemType,
    pub version: u32,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredItem {
    pub id: ItemId,
    pub item_type: ItemType,
    pub version: u32,
    pub payload: ItemPayload,
    pub created_at: String,
    pub updated_at: String,
}

/// Lifecycle of an agent-staged change. A proposal never grants access by
/// itself; the Bearer approves it in the GUI and the daemon applies it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProposalStatus {
    Pending,
    Approved,
    Rejected,
    Withdrawn,
    Failed,
    Deleted,
}

impl ProposalStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Rejected => "rejected",
            Self::Withdrawn => "withdrawn",
            Self::Failed => "failed",
            Self::Deleted => "deleted",
        }
    }

    pub fn parse(value: &str) -> Result<Self, StoreError> {
        match value {
            "pending" => Ok(Self::Pending),
            "approved" => Ok(Self::Approved),
            "rejected" => Ok(Self::Rejected),
            "withdrawn" => Ok(Self::Withdrawn),
            "failed" => Ok(Self::Failed),
            "deleted" => Ok(Self::Deleted),
            _ => Err(StoreError::Corrupt("proposal status")),
        }
    }
}

/// A staged, encrypted change. The payload is clear only after the vault is
/// unlocked; the kind and lifecycle columns are non-secret routing metadata.
#[derive(Debug, Clone, Serialize)]
pub struct Proposal {
    pub id: String,
    pub agent_id: String,
    pub kind: String,
    pub status: ProposalStatus,
    pub created_at: String,
    pub updated_at: String,
    pub decided_at: Option<String>,
    pub decided_by: Option<String>,
    pub applied_at: Option<String>,
    pub error: Option<String>,
    #[serde(skip_serializing)]
    pub payload: Vec<u8>,
}

/// A public SSH host key approved by the Bearer. The key is clear metadata,
/// like an asset address; it is not vault secret material.
#[derive(Debug, Clone, Serialize)]
pub struct HostKey {
    pub id: String,
    pub host: String,
    pub port: u16,
    pub key_type: String,
    pub public_key: String,
    pub fingerprint: String,
    pub asset_id: Option<String>,
    pub source_proposal_id: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

type ProposalColumns = (
    String,
    String,
    String,
    String,
    String,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Vec<u8>,
);

fn host_key_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<HostKey> {
    Ok(HostKey {
        id: row.get(0)?,
        host: row.get(1)?,
        port: row.get(2)?,
        key_type: row.get(3)?,
        public_key: row.get(4)?,
        fingerprint: row.get(5)?,
        asset_id: row.get(6)?,
        source_proposal_id: row.get(7)?,
        created_at: row.get(8)?,
        updated_at: row.get(9)?,
    })
}

fn proposal_from_row(vault: &VaultKey, row: ProposalColumns) -> Result<Proposal, StoreError> {
    let (
        id,
        agent_id,
        kind,
        status,
        created_at,
        updated_at,
        decided_at,
        decided_by,
        applied_at,
        error,
        payload,
    ) = row;
    let bytes = hex::decode(&id).map_err(|_| StoreError::Corrupt("proposal id"))?;
    let bytes: [u8; 16] = bytes
        .try_into()
        .map_err(|_| StoreError::Corrupt("proposal id"))?;
    let envelope = Envelope::parse(
        std::str::from_utf8(&payload).map_err(|_| StoreError::Corrupt("proposal envelope"))?,
    )?;
    let envelope = match envelope {
        Envelope::Aead(envelope) => envelope,
        _ => return Err(StoreError::Corrupt("proposal envelope kind")),
    };
    let payload = open_item(vault, &bytes, 1, &envelope)?;
    Ok(Proposal {
        id,
        agent_id,
        kind,
        status: ProposalStatus::parse(&status)?,
        created_at,
        updated_at,
        decided_at,
        decided_by,
        applied_at,
        error,
        payload,
    })
}

/// A SQLite-backed item store. The daemon owns the only open connection.
pub struct Store {
    conn: Connection,
}

impl Store {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let conn = Connection::open(path)?;
        Self::from_conn(conn)
    }

    pub fn open_in_memory() -> Result<Self, StoreError> {
        let conn = Connection::open_in_memory()?;
        Self::from_conn(conn)
    }

    fn from_conn(conn: Connection) -> Result<Self, StoreError> {
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=FULL;
             PRAGMA foreign_keys=ON;
             PRAGMA busy_timeout=5000;",
        )?;
        conn.execute_batch(SCHEMA)?;
        ensure_v14_columns(&conn)?;
        ensure_v15_columns(&conn)?;
        ensure_v16_columns(&conn)?;
        ensure_v21_columns(&conn)?;
        refresh_group_effective_items_view(&conn)?;
        refresh_group_effective_agents_view(&conn)?;
        refresh_group_effective_assets_view(&conn)?;

        if let Some(raw) = meta_get(&conn, "schema_version")? {
            let version = std::str::from_utf8(&raw).map_err(|_| StoreError::Corrupt("schema"))?;
            if version != "19" && version != "20" && version != "21" {
                migrate_v19_agent_groups(&conn)?;
                refresh_group_effective_agents_view(&conn)?;
            }
            match version {
                "21" => {}
                "20" => {
                    meta_insert(&conn, "schema_version", SCHEMA_VERSION.as_bytes())?;
                }
                "19" => {
                    meta_insert(&conn, "schema_version", SCHEMA_VERSION.as_bytes())?;
                }
                "18" => {
                    meta_insert(&conn, "schema_version", SCHEMA_VERSION.as_bytes())?;
                }
                "17" => {
                    conn.execute("DROP TABLE IF EXISTS graft_hidden", [])?;
                    meta_insert(&conn, "schema_version", SCHEMA_VERSION.as_bytes())?;
                }
                "16" => {
                    meta_insert(&conn, "schema_version", SCHEMA_VERSION.as_bytes())?;
                }
                "15" => {
                    meta_insert(&conn, "schema_version", SCHEMA_VERSION.as_bytes())?;
                }
                "14" => {
                    meta_insert(&conn, "schema_version", SCHEMA_VERSION.as_bytes())?;
                }
                "13" => {
                    ensure_v14_columns(&conn)?;
                    meta_insert(&conn, "schema_version", SCHEMA_VERSION.as_bytes())?;
                }
                "12" => {
                    ensure_v14_columns(&conn)?;
                    meta_insert(&conn, "schema_version", SCHEMA_VERSION.as_bytes())?;
                }
                "11" => {
                    meta_insert(&conn, "schema_version", SCHEMA_VERSION.as_bytes())?;
                }
                "10" => {
                    meta_insert(&conn, "schema_version", SCHEMA_VERSION.as_bytes())?;
                }
                "9" => {
                    meta_insert(&conn, "schema_version", SCHEMA_VERSION.as_bytes())?;
                }
                "8" => {
                    meta_insert(&conn, "schema_version", SCHEMA_VERSION.as_bytes())?;
                }
                "7" => {
                    meta_insert(&conn, "schema_version", SCHEMA_VERSION.as_bytes())?;
                }
                "6" => {
                    ensure_v7_columns(&conn)?;
                    meta_insert(&conn, "schema_version", SCHEMA_VERSION.as_bytes())?;
                }
                "1" | "2" | "3" | "4" | "5" => {
                    if !column_exists(&conn, "agents", "kem_public_key")? {
                        conn.execute("ALTER TABLE agents ADD COLUMN kem_public_key TEXT", [])?;
                    }
                    if !column_exists(&conn, "groups", "can_unlock")? {
                        conn.execute(
                            "ALTER TABLE groups ADD COLUMN can_unlock INTEGER NOT NULL DEFAULT 0",
                            [],
                        )?;
                    }
                    ensure_v7_columns(&conn)?;
                    meta_insert(&conn, "schema_version", SCHEMA_VERSION.as_bytes())?;
                }
                _ => return Err(StoreError::UnsupportedSchema),
            }
        }

        let store = Self { conn };
        store.reconcile_alignments_once()?;
        Ok(store)
    }

    /// One-time repair for environments whose credentials were cross-aligned
    /// to every asset group. Runs before the daemon serves requests; the meta
    /// flag keeps later opens from rewriting operator-made alignments.
    fn reconcile_alignments_once(&self) -> Result<(), StoreError> {
        if meta_get(&self.conn, "alignment_bucket_v2")?.is_some() {
            return Ok(());
        }
        let group_ids: Vec<String> = {
            let mut statement = self.conn.prepare("SELECT id FROM groups ORDER BY id")?;
            let rows = statement.query_map([], |row| row.get(0))?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        for group_id in group_ids {
            self.align_group_credentials_to_targets(&group_id)?;
        }
        meta_insert(&self.conn, "alignment_bucket_v2", b"1")?;
        Ok(())
    }

    /// Create the vault envelope and store it. Returns the unlocked vault key.
    /// The recovery phrase is generated by `initialize_with_recovery`; this
    /// wrapper exists for callers that do not need a recovery key.
    pub fn initialize(
        &mut self,
        passphrase: &[u8],
        params: KdfParams,
    ) -> Result<VaultKey, StoreError> {
        Ok(self.initialize_with_recovery(passphrase, params)?.0)
    }

    /// Create the vault, the recovery wrap and the one-time recovery phrase in
    /// one transaction. The phrase is returned once and never stored.
    pub fn initialize_with_recovery(
        &mut self,
        passphrase: &[u8],
        params: KdfParams,
    ) -> Result<(VaultKey, String), StoreError> {
        if meta_get(&self.conn, "vault_envelope")?.is_some() {
            return Err(StoreError::AlreadyInitialized);
        }

        let (vault, envelope) = create_vault(passphrase, params)?;
        let recovery = RecoveryKey::generate()?;
        let recovery_envelope = wrap_vault(&vault, &recovery)?;
        let phrase = recovery.phrase()?;
        let now = now_rfc3339()?;

        let mut vault_id = [0u8; 16];
        getrandom::fill(&mut vault_id).map_err(|_| StoreError::Core(Error::Randomness))?;

        let tx = self.conn.transaction()?;
        meta_insert(&tx, "schema_version", SCHEMA_VERSION.as_bytes())?;
        meta_insert(&tx, "vault_id", hex::encode(vault_id).as_bytes())?;
        meta_insert(&tx, "vault_envelope", envelope.encode().as_bytes())?;
        meta_insert(&tx, RECOVERY_META, recovery_envelope.encode().as_bytes())?;
        meta_insert(&tx, "created_at", now.as_bytes())?;
        tx.commit()?;

        Ok((vault, phrase))
    }

    /// Whether a recovery wrap exists for this vault.
    pub fn has_recovery(&self) -> Result<bool, StoreError> {
        Ok(meta_get(&self.conn, RECOVERY_META)?.is_some())
    }

    /// Unlock with the recovery phrase and replace the passphrase wrap. The
    /// vault key is unchanged, so item ciphertext and the audit key stay valid.
    pub fn recover(
        &mut self,
        phrase: &str,
        new_passphrase: &[u8],
        params: KdfParams,
    ) -> Result<VaultKey, StoreError> {
        let raw = meta_get(&self.conn, RECOVERY_META)?.ok_or(StoreError::RecoveryUnavailable)?;
        let text =
            std::str::from_utf8(&raw).map_err(|_| StoreError::Corrupt("recovery envelope"))?;
        let envelope = RecoveryEnvelope::parse(text)?;
        let recovery = RecoveryKey::from_phrase(phrase)?;
        let vault = unwrap_vault(&envelope, &recovery)?;
        let new_envelope = wrap_vault_key(&vault, new_passphrase, params)?;

        let tx = self.conn.transaction()?;
        meta_insert(&tx, "vault_envelope", new_envelope.encode().as_bytes())?;
        tx.commit()?;

        Ok(vault)
    }

    /// The stable random identifier of this vault.
    pub fn vault_id(&self) -> Result<String, StoreError> {
        let raw = meta_get(&self.conn, "vault_id")?.ok_or(StoreError::NotInitialized)?;
        String::from_utf8(raw).map_err(|_| StoreError::Corrupt("vault id"))
    }

    /// Consistent SQLite snapshot using SQLite's online backup API. The
    /// destination must not already exist.
    pub fn backup_to(&self, path: impl AsRef<Path>) -> Result<(), StoreError> {
        let path = path.as_ref();
        if path.exists() {
            return Err(StoreError::Corrupt("backup destination exists"));
        }
        self.conn.backup(
            rusqlite::MAIN_DB,
            path,
            None::<fn(rusqlite::backup::Progress)>,
        )?;
        Ok(())
    }

    /// Whether a vault envelope exists in this database.
    pub fn is_initialized(&self) -> Result<bool, StoreError> {
        Ok(meta_get(&self.conn, "vault_envelope")?.is_some())
    }

    /// Unlock the vault with the passphrase stored at initialization.
    pub fn unlock(&self, passphrase: &[u8]) -> Result<VaultKey, StoreError> {
        let raw = meta_get(&self.conn, "vault_envelope")?.ok_or(StoreError::NotInitialized)?;
        let text = std::str::from_utf8(&raw).map_err(|_| StoreError::Corrupt("vault envelope"))?;
        let envelope = Envelope::parse(text)?;
        Ok(unlock_vault(passphrase, &envelope)?)
    }

    /// Load the checkpoint signing seed, or generate and store one under the
    /// vault key on first use. The seed never touches disk in clear.
    pub fn audit_key(&self, vault: &VaultKey) -> Result<AuditKey, StoreError> {
        if let Some(raw) = meta_get(&self.conn, AUDIT_KEY_META)? {
            let text =
                std::str::from_utf8(&raw).map_err(|_| StoreError::Corrupt("audit signing key"))?;
            let envelope = Envelope::parse(text)?;
            let envelope = match envelope {
                Envelope::Aead(envelope) => envelope,
                _ => return Err(StoreError::Corrupt("wrong audit envelope kind")),
            };
            let seed = open_secret(vault, AUDIT_KEY_AAD, &envelope)?;
            return Ok(AuditKey::from_seed(&seed)?);
        }

        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).map_err(|_| StoreError::Core(Error::Randomness))?;
        let envelope = seal_secret(vault, AUDIT_KEY_AAD, &seed)?;
        let encoded = Envelope::Aead(envelope).encode();
        meta_insert(&self.conn, AUDIT_KEY_META, encoded.as_bytes())?;
        Ok(AuditKey::from_seed(&seed)?)
    }

    /// Save backup destination and schedule. The destination may contain an
    /// SMB password, so the whole configuration is sealed under the vault key.
    pub fn set_backup_config(
        &self,
        vault: &VaultKey,
        config: &crate::BackupConfig,
    ) -> Result<(), StoreError> {
        let plaintext = serde_json::to_vec(config)?;
        let envelope = seal_secret(vault, BACKUP_CONFIG_AAD, &plaintext)?;
        let encoded = Envelope::Aead(envelope).encode();
        meta_insert(&self.conn, BACKUP_CONFIG_META, encoded.as_bytes())
    }

    pub fn backup_config(
        &self,
        vault: &VaultKey,
    ) -> Result<Option<crate::BackupConfig>, StoreError> {
        let Some(raw) = meta_get(&self.conn, BACKUP_CONFIG_META)? else {
            return Ok(None);
        };
        let text = std::str::from_utf8(&raw).map_err(|_| StoreError::Corrupt("backup config"))?;
        let envelope = Envelope::parse(text)?;
        let envelope = match envelope {
            Envelope::Aead(envelope) => envelope,
            _ => return Err(StoreError::Corrupt("wrong backup config envelope kind")),
        };
        let plaintext = open_secret(vault, BACKUP_CONFIG_AAD, &envelope)?;
        Ok(Some(serde_json::from_slice(&plaintext)?))
    }

    /// Backup status is not secret; keep it in clear meta so the GUI can show
    /// the last result without unlocking a second time.
    pub fn backup_status(&self) -> Result<crate::BackupStatus, StoreError> {
        let Some(raw) = meta_get(&self.conn, BACKUP_STATUS_META)? else {
            return Ok(crate::BackupStatus::default());
        };
        Ok(serde_json::from_slice(&raw)?)
    }

    pub fn set_backup_status(&self, status: &crate::BackupStatus) -> Result<(), StoreError> {
        let encoded = serde_json::to_vec(status)?;
        meta_insert(&self.conn, BACKUP_STATUS_META, &encoded)
    }

    /// Insert a new item and return its id.
    pub fn insert_item(
        &self,
        vault: &VaultKey,
        item_type: ItemType,
        payload: &ItemPayload,
    ) -> Result<ItemId, StoreError> {
        let id = ItemId::random()?;
        self.insert_item_with_id(vault, &id, item_type, payload)?;
        Ok(id)
    }

    /// Insert an item under a caller-chosen id so the audit event can name it
    /// before the row exists.
    pub fn insert_item_with_id(
        &self,
        vault: &VaultKey,
        id: &ItemId,
        item_type: ItemType,
        payload: &ItemPayload,
    ) -> Result<(), StoreError> {
        let version = 1u32;
        let now = now_rfc3339()?;
        let plaintext = serde_json::to_vec(payload)?;
        let envelope = seal_item(vault, id.as_bytes(), version, &plaintext)?;
        let encoded = Envelope::Aead(envelope).encode();

        self.conn.execute(
            "INSERT INTO items (id, type, version, created_at, updated_at, suite, blob)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                &id.0[..],
                item_type.as_str(),
                i64::from(version),
                now,
                now,
                SUITE_AEAD,
                encoded.as_bytes()
            ],
        )?;

        Ok(())
    }

    /// Decrypt and return one item.
    pub fn get_item(&self, vault: &VaultKey, id: &ItemId) -> Result<StoredItem, StoreError> {
        let row: Option<(String, i64, String, String, String, Vec<u8>)> = self
            .conn
            .query_row(
                "SELECT type, version, created_at, updated_at, suite, blob
                 FROM items WHERE id = ?1",
                params![&id.0[..]],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                    ))
                },
            )
            .optional()?;

        let (item_type, version, created_at, updated_at, suite, blob) =
            row.ok_or(StoreError::NotFound)?;
        let version = u32::try_from(version).map_err(|_| StoreError::Corrupt("version"))?;
        if suite != SUITE_AEAD {
            return Err(StoreError::Corrupt("unexpected suite"));
        }

        let text = std::str::from_utf8(&blob).map_err(|_| StoreError::Corrupt("blob utf8"))?;
        let envelope = Envelope::parse(text)?;
        let aead = match envelope {
            Envelope::Aead(envelope) => envelope,
            _ => return Err(StoreError::Corrupt("wrong envelope kind")),
        };

        let plaintext = open_item(vault, id.as_bytes(), version, &aead)?;
        let payload: ItemPayload = serde_json::from_slice(&plaintext)?;

        Ok(StoredItem {
            id: *id,
            item_type: ItemType::parse(&item_type)?,
            version,
            payload,
            created_at,
            updated_at,
        })
    }

    /// Rename an existing item without changing its type or secret material.
    pub fn rename_item(
        &mut self,
        vault: &VaultKey,
        id: &ItemId,
        name: &str,
    ) -> Result<StoredItem, StoreError> {
        let mut item = self.get_item(vault, id)?;
        item.payload.name = name.to_string();
        self.update_item(vault, id, &item.payload)?;
        self.get_item(vault, id)
    }

    /// Re-encrypt an item at the next version. Returns the new version.
    pub fn update_item(
        &mut self,
        vault: &VaultKey,
        id: &ItemId,
        payload: &ItemPayload,
    ) -> Result<u32, StoreError> {
        let tx = self.conn.transaction()?;

        let current: Option<i64> = tx
            .query_row(
                "SELECT version FROM items WHERE id = ?1",
                params![&id.0[..]],
                |row| row.get(0),
            )
            .optional()?;
        let current = current.ok_or(StoreError::NotFound)?;
        let current = u32::try_from(current).map_err(|_| StoreError::Corrupt("version"))?;
        let next = current.checked_add(1).ok_or(StoreError::Conflict)?;

        let plaintext = serde_json::to_vec(payload)?;
        let envelope = seal_item(vault, id.as_bytes(), next, &plaintext)?;
        let encoded = Envelope::Aead(envelope).encode();
        let now = now_rfc3339()?;

        let changed = tx.execute(
            "UPDATE items SET version = ?1, updated_at = ?2, blob = ?3
             WHERE id = ?4 AND version = ?5",
            params![
                i64::from(next),
                now,
                encoded.as_bytes(),
                &id.0[..],
                i64::from(current)
            ],
        )?;

        if changed == 0 {
            return Err(StoreError::Conflict);
        }

        tx.commit()?;
        Ok(next)
    }

    pub fn delete_item(&self, id: &ItemId) -> Result<(), StoreError> {
        let changed = self
            .conn
            .execute("DELETE FROM items WHERE id = ?1", params![&id.0[..]])?;
        if changed == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(())
    }

    /// List the clear index without decrypting anything.
    pub fn list_items(&self) -> Result<Vec<ItemSummary>, StoreError> {
        let mut statement = self.conn.prepare(
            "SELECT id, type, version, created_at, updated_at
             FROM items ORDER BY created_at, id",
        )?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
            ))
        })?;

        let mut items = Vec::new();
        for row in rows {
            let (id, item_type, version, created_at, updated_at) = row?;
            let id: [u8; 16] = id.try_into().map_err(|_| StoreError::Corrupt("item id"))?;
            let version = u32::try_from(version).map_err(|_| StoreError::Corrupt("version"))?;
            items.push(ItemSummary {
                id: ItemId::from_bytes(id),
                item_type: ItemType::parse(&item_type)?,
                version,
                created_at,
                updated_at,
            });
        }
        Ok(items)
    }

    /// Insert or replace an approved public host key. Host keys are not secret;
    /// replacing a key for the same host, port and algorithm is the explicit
    /// key-rotation path.
    #[allow(clippy::too_many_arguments)]
    pub fn upsert_host_key(
        &mut self,
        host: &str,
        port: u16,
        key_type: &str,
        public_key: &str,
        fingerprint: &str,
        asset_id: Option<&str>,
        source_proposal_id: Option<&str>,
    ) -> Result<HostKey, StoreError> {
        if host.trim().is_empty()
            || host.len() > 253
            || key_type.trim().is_empty()
            || key_type.len() > 64
            || public_key.trim().is_empty()
            || public_key.len() > 8192
            || fingerprint.trim().is_empty()
            || fingerprint.len() > 128
        {
            return Err(StoreError::Corrupt("host key"));
        }
        let now = now_rfc3339()?;
        let existing = self
            .host_keys_for(host, port)?
            .into_iter()
            .find(|key| key.key_type == key_type);
        let id = existing
            .as_ref()
            .map(|key| key.id.clone())
            .unwrap_or_else(|| ItemId::random().map(|id| id.to_hex()).unwrap_or_default());
        if id.is_empty() {
            return Err(StoreError::Core(Error::Randomness));
        }
        self.conn.execute(
            "INSERT INTO host_keys
             (id, host, port, key_type, public_key, fingerprint, asset_id,
              source_proposal_id, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?9)
             ON CONFLICT(host, port, key_type) DO UPDATE SET
                public_key = excluded.public_key,
                fingerprint = excluded.fingerprint,
                asset_id = COALESCE(excluded.asset_id, host_keys.asset_id),
                source_proposal_id = COALESCE(excluded.source_proposal_id, host_keys.source_proposal_id),
                updated_at = excluded.updated_at",
            params![
                id,
                host.trim(),
                port,
                key_type.trim(),
                public_key.trim(),
                fingerprint.trim(),
                asset_id,
                source_proposal_id,
                now
            ],
        )?;
        self.get_host_key(host, port, key_type)
    }

    pub fn get_host_key(
        &self,
        host: &str,
        port: u16,
        key_type: &str,
    ) -> Result<HostKey, StoreError> {
        let key = self
            .conn
            .query_row(
                "SELECT id, host, port, key_type, public_key, fingerprint, asset_id,
                        source_proposal_id, created_at, updated_at
                 FROM host_keys
                 WHERE host = ?1 AND port = ?2 AND key_type = ?3",
                params![host.trim(), port, key_type.trim()],
                host_key_from_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)?;
        Ok(key)
    }

    pub fn host_keys_for(&self, host: &str, port: u16) -> Result<Vec<HostKey>, StoreError> {
        let mut statement = self.conn.prepare(
            "SELECT id, host, port, key_type, public_key, fingerprint, asset_id,
                    source_proposal_id, created_at, updated_at
             FROM host_keys
             WHERE host = ?1 AND port = ?2
             ORDER BY key_type",
        )?;
        let rows = statement.query_map(params![host.trim(), port], host_key_from_row)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    pub fn list_host_keys(&self) -> Result<Vec<HostKey>, StoreError> {
        let mut statement = self.conn.prepare(
            "SELECT id, host, port, key_type, public_key, fingerprint, asset_id,
                    source_proposal_id, created_at, updated_at
             FROM host_keys
             ORDER BY host, port, key_type",
        )?;
        let rows = statement.query_map([], host_key_from_row)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    pub fn delete_host_key(&self, id: &str) -> Result<(), StoreError> {
        let changed = self
            .conn
            .execute("DELETE FROM host_keys WHERE id = ?1", params![id])?;
        if changed == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(())
    }

    /// Stage an encrypted change from an agent. The payload is sealed under the
    /// vault key and bound to the proposal id; a proposal never changes access
    /// until the Bearer approves it.
    pub fn create_proposal(
        &self,
        vault: &VaultKey,
        agent_id: &str,
        kind: &str,
        payload: &[u8],
    ) -> Result<Proposal, StoreError> {
        self.get_agent(agent_id)?;
        if kind.trim().is_empty() || kind.len() > 64 {
            return Err(StoreError::Corrupt("proposal kind"));
        }
        if payload.is_empty() {
            return Err(StoreError::Corrupt("proposal payload"));
        }
        let id = ItemId::random()?;
        let envelope = seal_item(vault, id.as_bytes(), 1, payload)?;
        let encoded = Envelope::Aead(envelope).encode();
        let now = now_rfc3339()?;
        self.conn.execute(
            "INSERT INTO proposals
             (id, agent_id, kind, status, created_at, updated_at, payload)
             VALUES (?1, ?2, ?3, 'pending', ?4, ?4, ?5)",
            params![id.to_hex(), agent_id, kind, now, encoded.as_bytes()],
        )?;
        self.get_proposal(vault, &id.to_hex())
    }

    /// List proposals, newest first. The caller scopes the list: an agent sees
    /// only its own proposals; the GUI sees all.
    pub fn list_proposals(
        &self,
        vault: &VaultKey,
        agent_id: Option<&str>,
        status: Option<ProposalStatus>,
    ) -> Result<Vec<Proposal>, StoreError> {
        let mut statement = self.conn.prepare(
            "SELECT id, agent_id, kind, status, created_at, updated_at,
                    decided_at, decided_by, applied_at, error, payload
             FROM proposals ORDER BY created_at DESC, id DESC",
        )?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, Option<String>>(6)?,
                row.get::<_, Option<String>>(7)?,
                row.get::<_, Option<String>>(8)?,
                row.get::<_, Option<String>>(9)?,
                row.get::<_, Vec<u8>>(10)?,
            ))
        })?;
        let mut proposals = Vec::new();
        for row in rows {
            let proposal = proposal_from_row(vault, row?)?;
            if agent_id.is_some_and(|wanted| proposal.agent_id != wanted) {
                continue;
            }
            if status.is_some_and(|wanted| proposal.status != wanted) {
                continue;
            }
            proposals.push(proposal);
        }
        Ok(proposals)
    }

    /// Count proposals in one lifecycle state. Status is clear metadata and the
    /// `proposals_status` index covers the query, so counting never decrypts a
    /// payload.
    pub fn count_proposals(&self, status: ProposalStatus) -> Result<u64, StoreError> {
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM proposals WHERE status = ?1",
            params![status.as_str()],
            |row| row.get(0),
        )?;
        Ok(count.max(0) as u64)
    }

    pub fn get_proposal(&self, vault: &VaultKey, id: &str) -> Result<Proposal, StoreError> {
        let row = self
            .conn
            .query_row(
                "SELECT id, agent_id, kind, status, created_at, updated_at,
                        decided_at, decided_by, applied_at, error, payload
                 FROM proposals WHERE id = ?1",
                params![id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, String>(5)?,
                        row.get::<_, Option<String>>(6)?,
                        row.get::<_, Option<String>>(7)?,
                        row.get::<_, Option<String>>(8)?,
                        row.get::<_, Option<String>>(9)?,
                        row.get::<_, Vec<u8>>(10)?,
                    ))
                },
            )
            .optional()?
            .ok_or(StoreError::NotFound)?;
        proposal_from_row(vault, row)
    }

    /// Withdraw a pending proposal. Only its owning agent may withdraw it.
    pub fn withdraw_proposal(
        &self,
        vault: &VaultKey,
        id: &str,
        agent_id: &str,
    ) -> Result<Proposal, StoreError> {
        let now = now_rfc3339()?;
        let changed = self.conn.execute(
            "UPDATE proposals SET status = 'withdrawn', updated_at = ?1
             WHERE id = ?2 AND agent_id = ?3 AND status = 'pending'",
            params![now, id, agent_id],
        )?;
        if changed == 0 {
            return Err(StoreError::NotFound);
        }
        self.get_proposal(vault, id)
    }

    /// Record the Bearer's decision. Approval does not apply the change; the
    /// daemon applies it and then calls `mark_proposal_applied`.
    pub fn decide_proposal(
        &self,
        vault: &VaultKey,
        id: &str,
        status: ProposalStatus,
        decided_by: &str,
    ) -> Result<Proposal, StoreError> {
        if !matches!(status, ProposalStatus::Approved | ProposalStatus::Rejected) {
            return Err(StoreError::Corrupt("proposal decision"));
        }
        let now = now_rfc3339()?;
        let changed = self.conn.execute(
            "UPDATE proposals SET status = ?1, updated_at = ?2, decided_at = ?2,
                    decided_by = ?3 WHERE id = ?4 AND status = 'pending'",
            params![status.as_str(), now, decided_by, id],
        )?;
        if changed == 0 {
            return Err(StoreError::NotFound);
        }
        self.get_proposal(vault, id)
    }

    pub fn mark_proposal_applied(&self, id: &str) -> Result<(), StoreError> {
        let now = now_rfc3339()?;
        let changed = self.conn.execute(
            "UPDATE proposals SET applied_at = ?1, updated_at = ?1, error = NULL
             WHERE id = ?2 AND status = 'approved'",
            params![now, id],
        )?;
        if changed == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(())
    }

    /// Replace a proposal's encrypted document in place. Used to scrub a
    /// secret after the proposal is applied, rejected or withdrawn.
    pub fn replace_proposal_payload(
        &self,
        vault: &VaultKey,
        id: &str,
        payload: &[u8],
    ) -> Result<(), StoreError> {
        let proposal_id = ItemId::from_hex(id).map_err(|_| StoreError::NotFound)?;
        let envelope = seal_item(vault, proposal_id.as_bytes(), 1, payload)?;
        let encoded = Envelope::Aead(envelope).encode();
        let now = now_rfc3339()?;
        let changed = self.conn.execute(
            "UPDATE proposals SET payload = ?1, updated_at = ?2 WHERE id = ?3",
            params![encoded.as_bytes(), now, id],
        )?;
        if changed == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(())
    }

    pub fn mark_proposal_failed(&self, id: &str, error: &str) -> Result<(), StoreError> {
        let now = now_rfc3339()?;
        self.conn.execute(
            "UPDATE proposals SET status = 'failed', updated_at = ?1, error = ?2
             WHERE id = ?3 AND status = 'approved'",
            params![now, error, id],
        )?;
        Ok(())
    }

    /// Mark a proposal deleted regardless of its status. The row and its
    /// encrypted payload stay for the GUI's Deleted section, but the proposal is
    /// no longer pending and deleting it never changes the credential or asset
    /// it may have proposed. A decided proposal keeps its original decision
    /// metadata and any applied change.
    pub fn delete_proposal(&self, id: &str) -> Result<(), StoreError> {
        let now = now_rfc3339()?;
        let changed = self.conn.execute(
            "UPDATE proposals SET status = 'deleted', updated_at = ?1 WHERE id = ?2",
            params![now, id],
        )?;
        if changed == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(())
    }

    /// Record a successful authenticated agent request. Last-seen is
    /// operational metadata; it never affects authorization.
    pub fn touch_agent_seen(&self, id: &str) -> Result<(), StoreError> {
        self.conn.execute(
            "UPDATE agents SET last_seen_at = ?1 WHERE id = ?2",
            params![now_rfc3339()?, id],
        )?;
        Ok(())
    }

    /// Enroll a new agent. Its private key is generated by the caller and only
    /// the verifying key is stored.
    pub fn create_agent(&self, name: &str, public_key: &str) -> Result<Agent, StoreError> {
        self.create_agent_with_kem(name, public_key, None)
    }

    /// Enroll a new agent with an optional ML-KEM-768 encapsulation key. The
    /// private KEM key never leaves the agent.
    pub fn create_agent_with_kem(
        &self,
        name: &str,
        public_key: &str,
        kem_public_key: Option<&str>,
    ) -> Result<Agent, StoreError> {
        if !crate::agent::valid_public_key_hex(public_key) {
            return Err(StoreError::InvalidAgentKey);
        }
        if let Some(kem) = kem_public_key
            && !crate::kem::valid_public_key_hex(kem)
        {
            return Err(StoreError::InvalidAgentKey);
        }
        let name = name.trim();
        if name.is_empty() || name.len() > 128 {
            return Err(StoreError::Corrupt("agent name"));
        }
        let id = random_id_hex()?;
        let now = now_rfc3339()?;
        self.conn.execute(
            "INSERT INTO agents
             (id, name, public_key, kem_public_key, access_mode, unlock_mode, status, created_at, revoked_at)
             VALUES (?1, ?2, ?3, ?4, 'inherit', 'inherit', 'active', ?5, NULL)",
            params![id, name, public_key, kem_public_key, now],
        )?;
        Ok(Agent {
            id,
            name: name.to_owned(),
            public_key: public_key.to_owned(),
            kem_public_key: kem_public_key.map(str::to_owned),
            access_mode: AgentAccessMode::Inherit,
            unlock_mode: AgentUnlockMode::Inherit,
            status: AgentStatus::Active,
            created_at: now,
            last_seen_at: None,
            revoked_at: None,
        })
    }

    pub fn list_agents(&self) -> Result<Vec<Agent>, StoreError> {
        let mut statement = self.conn.prepare(
            "SELECT id, name, public_key, kem_public_key, access_mode, unlock_mode, status, created_at, last_seen_at, revoked_at
             FROM agents ORDER BY created_at, id",
        )?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, Option<String>>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, String>(6)?,
                row.get::<_, String>(7)?,
                row.get::<_, Option<String>>(8)?,
                row.get::<_, Option<String>>(9)?,
            ))
        })?;
        let mut agents = Vec::new();
        for row in rows {
            let (
                id,
                name,
                public_key,
                kem_public_key,
                access_mode,
                unlock_mode,
                status,
                created_at,
                last_seen_at,
                revoked_at,
            ) = row?;
            agents.push(Agent {
                id,
                name,
                public_key,
                kem_public_key,
                access_mode: AgentAccessMode::parse(&access_mode)
                    .map_err(|_| StoreError::Corrupt("agent access mode"))?,
                unlock_mode: AgentUnlockMode::parse(&unlock_mode)
                    .map_err(|_| StoreError::Corrupt("agent unlock mode"))?,
                status: AgentStatus::parse(&status)
                    .map_err(|_| StoreError::Corrupt("agent status"))?,
                created_at,
                last_seen_at,
                revoked_at,
            });
        }
        Ok(agents)
    }

    pub fn get_agent(&self, id: &str) -> Result<Agent, StoreError> {
        let row: Option<AgentRow> = self
            .conn
            .query_row(
                "SELECT id, name, public_key, kem_public_key, access_mode, unlock_mode, status, created_at, last_seen_at, revoked_at
                 FROM agents WHERE id = ?1",
                params![id],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                        row.get(6)?,
                        row.get(7)?,
                        row.get(8)?,
                        row.get(9)?,
                    ))
                },
            )
            .optional()?;
        let (
            id,
            name,
            public_key,
            kem_public_key,
            access_mode,
            unlock_mode,
            status,
            created_at,
            last_seen_at,
            revoked_at,
        ) = row.ok_or(StoreError::NotFound)?;
        Ok(Agent {
            id,
            name,
            public_key,
            kem_public_key,
            access_mode: AgentAccessMode::parse(&access_mode)
                .map_err(|_| StoreError::Corrupt("agent access mode"))?,
            unlock_mode: AgentUnlockMode::parse(&unlock_mode)
                .map_err(|_| StoreError::Corrupt("agent unlock mode"))?,
            status: AgentStatus::parse(&status).map_err(|_| StoreError::Corrupt("agent status"))?,
            created_at,
            last_seen_at,
            revoked_at,
        })
    }

    /// Create a pending enrollment with a short-lived GUI verification code.
    #[allow(clippy::too_many_arguments)]
    pub fn create_agent_enrollment(
        &self,
        name: &str,
        public_key: &str,
        kem_public_key: &str,
        nonce: &str,
        code: &str,
        csr_pem: Option<&str>,
        ttl_seconds: i64,
    ) -> Result<AgentEnrollment, StoreError> {
        if !crate::agent::valid_public_key_hex(public_key)
            || !crate::kem::valid_public_key_hex(kem_public_key)
        {
            return Err(StoreError::InvalidAgentKey);
        }
        let name = name.trim();
        if name.is_empty() || name.len() > 128 {
            return Err(StoreError::Corrupt("agent name"));
        }
        let id = random_id_hex()?;
        let now = now_rfc3339()?;
        let expires_at =
            format_rfc3339(OffsetDateTime::now_utc() + time::Duration::seconds(ttl_seconds))?;
        self.conn.execute(
            "INSERT INTO agent_enrollments
             (id, name, public_key, kem_public_key, nonce, code, csr_pem, status, agent_id, created_at, expires_at, decided_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'pending', NULL, ?8, ?9, NULL)",
            params![id, name, public_key, kem_public_key, nonce, code, csr_pem, now, expires_at],
        )?;
        self.get_agent_enrollment(&id)
    }

    pub fn list_agent_enrollments(&self) -> Result<Vec<AgentEnrollment>, StoreError> {
        let mut statement = self.conn.prepare(
            "SELECT id, name, public_key, kem_public_key, code, csr_pem, status, agent_id, created_at, expires_at
             FROM agent_enrollments ORDER BY created_at DESC, id",
        )?;
        let rows = statement.query_map([], |row| {
            Ok(AgentEnrollment {
                id: row.get(0)?,
                name: row.get(1)?,
                public_key: row.get(2)?,
                kem_public_key: row.get(3)?,
                code: row.get(4)?,
                csr_pem: row.get(5)?,
                status: row.get(6)?,
                agent_id: row.get(7)?,
                created_at: row.get(8)?,
                expires_at: row.get(9)?,
            })
        })?;
        let mut enrollments = Vec::new();
        for row in rows {
            enrollments.push(row?);
        }
        Ok(enrollments)
    }

    pub fn get_agent_enrollment(&self, id: &str) -> Result<AgentEnrollment, StoreError> {
        self.conn
            .query_row(
                "SELECT id, name, public_key, kem_public_key, code, csr_pem, status, agent_id, created_at, expires_at
                 FROM agent_enrollments WHERE id = ?1",
                params![id],
                |row| {
                    Ok(AgentEnrollment {
                        id: row.get(0)?,
                        name: row.get(1)?,
                        public_key: row.get(2)?,
                        kem_public_key: row.get(3)?,
                        code: row.get(4)?,
                        csr_pem: row.get(5)?,
                        status: row.get(6)?,
                        agent_id: row.get(7)?,
                        created_at: row.get(8)?,
                        expires_at: row.get(9)?,
                    })
                },
            )
            .optional()?
            .ok_or(StoreError::NotFound)
    }

    /// Approve a pending enrollment and create the agent. Group membership is
    /// added here but policies still require an explicit apply.
    pub fn approve_agent_enrollment(
        &self,
        id: &str,
        group_ids: &[String],
    ) -> Result<Agent, StoreError> {
        let enrollment = self.get_agent_enrollment(id)?;
        if enrollment.status != "pending" {
            return Err(StoreError::Conflict);
        }
        if enrollment.expires_at <= now_rfc3339()? {
            self.conn.execute(
                "UPDATE agent_enrollments SET status = 'expired', decided_at = ?1 WHERE id = ?2",
                params![now_rfc3339()?, id],
            )?;
            return Err(StoreError::NotFound);
        }
        for group_id in group_ids {
            self.get_group(group_id)?;
        }
        let agent = self.create_agent_with_kem(
            &enrollment.name,
            &enrollment.public_key,
            Some(&enrollment.kem_public_key),
        )?;
        for group_id in group_ids {
            self.conn.execute(
                "INSERT OR IGNORE INTO group_agents (group_id, agent_id) VALUES (?1, ?2)",
                params![group_id, agent.id],
            )?;
        }
        self.conn.execute(
            "UPDATE agent_enrollments SET status = 'approved', agent_id = ?1, decided_at = ?2 WHERE id = ?3",
            params![agent.id, now_rfc3339()?, id],
        )?;
        Ok(agent)
    }

    pub fn deny_agent_enrollment(&self, id: &str) -> Result<(), StoreError> {
        let changed = self.conn.execute(
            "UPDATE agent_enrollments SET status = 'denied', decided_at = ?1
             WHERE id = ?2 AND status = 'pending'",
            params![now_rfc3339()?, id],
        )?;
        if changed == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(())
    }

    /// Update an existing agent's ML-KEM-768 encapsulation key after a signed
    /// agent request. Used to upgrade agents enrolled before KEM support.
    pub fn set_agent_kem_public_key(
        &self,
        id: &str,
        kem_public_key: &str,
    ) -> Result<Agent, StoreError> {
        if !crate::kem::valid_public_key_hex(kem_public_key) {
            return Err(StoreError::InvalidAgentKey);
        }
        let changed = self.conn.execute(
            "UPDATE agents SET kem_public_key = ?1 WHERE id = ?2",
            params![kem_public_key, id],
        )?;
        if changed == 0 {
            return Err(StoreError::NotFound);
        }
        self.get_agent(id)
    }

    /// Store the certificate issued to an agent. A renewal replaces the old
    /// certificate for the same agent.
    pub fn set_agent_certificate(
        &self,
        agent_id: &str,
        cert_pem: &str,
        serial: &str,
        expires_at: &str,
    ) -> Result<(), StoreError> {
        self.conn.execute(
            "INSERT INTO agent_certificates (agent_id, cert_pem, serial, issued_at, expires_at, revoked_at)
             VALUES (?1, ?2, ?3, ?4, ?5, NULL)
             ON CONFLICT(agent_id) DO UPDATE SET
                cert_pem = excluded.cert_pem,
                serial = excluded.serial,
                issued_at = excluded.issued_at,
                expires_at = excluded.expires_at,
                revoked_at = NULL",
            params![agent_id, cert_pem, serial, now_rfc3339()?, expires_at],
        )?;
        Ok(())
    }

    pub fn get_agent_certificate(
        &self,
        agent_id: &str,
    ) -> Result<Option<AgentCertificateRecord>, StoreError> {
        Ok(self
            .conn
            .query_row(
                "SELECT agent_id, cert_pem, serial, issued_at, expires_at, revoked_at
                 FROM agent_certificates WHERE agent_id = ?1",
                params![agent_id],
                |row| {
                    Ok(AgentCertificateRecord {
                        agent_id: row.get(0)?,
                        cert_pem: row.get(1)?,
                        serial: row.get(2)?,
                        issued_at: row.get(3)?,
                        expires_at: row.get(4)?,
                        revoked_at: row.get(5)?,
                    })
                },
            )
            .optional()?)
    }

    pub fn revoke_agent(&self, id: &str) -> Result<(), StoreError> {
        let now = now_rfc3339()?;
        self.conn.execute(
            "UPDATE agent_certificates SET revoked_at = ?1
             WHERE agent_id = ?2 AND revoked_at IS NULL",
            params![now, id],
        )?;
        let changed = self.conn.execute(
            "UPDATE agents SET status = 'revoked', revoked_at = ?1
             WHERE id = ?2 AND status IN ('active', 'disabled')",
            params![now, id],
        )?;
        if changed == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(())
    }

    /// Toggle an agent between active and disabled without destroying its
    /// identity. A revoked agent cannot be re-enabled.
    pub fn set_agent_enabled(&self, id: &str, enabled: bool) -> Result<Agent, StoreError> {
        let status = if enabled { "active" } else { "disabled" };
        let changed = self.conn.execute(
            "UPDATE agents SET status = ?1
             WHERE id = ?2 AND status IN ('active', 'disabled')",
            params![status, id],
        )?;
        if changed == 0 {
            let agent = self.get_agent(id)?;
            if agent.status == AgentStatus::Revoked {
                return Err(StoreError::AgentRevoked);
            }
            return Err(StoreError::NotFound);
        }
        self.get_agent(id)
    }

    /// Set the agent-level disclosure and vault-unlock overrides. `Inherit`
    /// leaves the decision to the agent's groups.
    pub fn set_agent_access(
        &self,
        id: &str,
        access_mode: AgentAccessMode,
        unlock_mode: AgentUnlockMode,
    ) -> Result<Agent, StoreError> {
        let changed = self.conn.execute(
            "UPDATE agents SET access_mode = ?1, unlock_mode = ?2 WHERE id = ?3",
            params![access_mode.as_str(), unlock_mode.as_str(), id],
        )?;
        if changed == 0 {
            return Err(StoreError::NotFound);
        }
        self.get_agent(id)
    }

    /// Rename an agent without changing its identity or key material.
    pub fn rename_agent(&self, id: &str, name: &str) -> Result<Agent, StoreError> {
        let changed = self.conn.execute(
            "UPDATE agents SET name = ?1 WHERE id = ?2",
            params![name, id],
        )?;
        if changed == 0 {
            return Err(StoreError::NotFound);
        }
        self.get_agent(id)
    }

    /// Delete an agent and its policies/grants/memberships. Audit history stays
    /// in the log; this removes the live identity and its access rows.
    pub fn delete_agent(&self, id: &str) -> Result<(), StoreError> {
        let tx = self.conn.unchecked_transaction()?;
        let exists: Option<i64> = tx
            .query_row("SELECT 1 FROM agents WHERE id = ?1", params![id], |row| {
                row.get(0)
            })
            .optional()?;
        if exists.is_none() {
            return Err(StoreError::NotFound);
        }
        tx.execute("DELETE FROM grants WHERE agent_id = ?1", params![id])?;
        tx.execute("DELETE FROM policies WHERE agent_id = ?1", params![id])?;
        tx.execute("DELETE FROM group_agents WHERE agent_id = ?1", params![id])?;
        tx.execute("DELETE FROM agent_seasons WHERE agent_id = ?1", params![id])?;
        tx.execute("DELETE FROM agent_seeds WHERE agent_id = ?1", params![id])?;
        tx.execute("DELETE FROM agents WHERE id = ?1", params![id])?;
        tx.commit()?;
        Ok(())
    }

    pub fn set_agent_season(&self, season: &Season) -> Result<(), StoreError> {
        self.conn.execute(
            "INSERT INTO agent_seasons
                (agent_id, mode, days, start_minute, end_minute, timezone, expires_at, auto_delete_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(agent_id) DO UPDATE SET
                mode = excluded.mode,
                days = excluded.days,
                start_minute = excluded.start_minute,
                end_minute = excluded.end_minute,
                timezone = excluded.timezone,
                expires_at = excluded.expires_at,
                auto_delete_at = excluded.auto_delete_at,
                updated_at = excluded.updated_at",
            params![
                season.agent_id,
                season.mode.as_str(),
                season.days,
                season.start_minute,
                season.end_minute,
                season.timezone,
                season.expires_at,
                season.auto_delete_at,
                season.updated_at,
            ],
        )?;
        Ok(())
    }

    pub fn get_agent_season(&self, agent_id: &str) -> Result<Option<Season>, StoreError> {
        self.conn
            .query_row(
                "SELECT agent_id, mode, days, start_minute, end_minute, timezone,
                        expires_at, auto_delete_at, updated_at
                 FROM agent_seasons WHERE agent_id = ?1",
                params![agent_id],
                |row| {
                    let mode: String = row.get(1)?;
                    Ok(Season {
                        agent_id: row.get(0)?,
                        mode: SeasonMode::parse(&mode).map_err(|_| {
                            rusqlite::Error::InvalidColumnType(1, mode, rusqlite::types::Type::Text)
                        })?,
                        days: row.get::<_, i64>(2)? as u8,
                        start_minute: row.get::<_, i64>(3)? as u32,
                        end_minute: row.get::<_, i64>(4)? as u32,
                        timezone: row.get(5)?,
                        expires_at: row.get(6)?,
                        auto_delete_at: row.get(7)?,
                        updated_at: row.get(8)?,
                    })
                },
            )
            .optional()
            .map_err(StoreError::from)
    }

    pub fn list_agent_seasons(&self) -> Result<Vec<Season>, StoreError> {
        let mut statement = self.conn.prepare(
            "SELECT agent_id, mode, days, start_minute, end_minute, timezone,
                    expires_at, auto_delete_at, updated_at
             FROM agent_seasons ORDER BY updated_at DESC",
        )?;
        let rows = statement.query_map([], |row| {
            let mode: String = row.get(1)?;
            Ok(Season {
                agent_id: row.get(0)?,
                mode: SeasonMode::parse(&mode).map_err(|_| {
                    rusqlite::Error::InvalidColumnType(1, mode, rusqlite::types::Type::Text)
                })?,
                days: row.get::<_, i64>(2)? as u8,
                start_minute: row.get::<_, i64>(3)? as u32,
                end_minute: row.get::<_, i64>(4)? as u32,
                timezone: row.get(5)?,
                expires_at: row.get(6)?,
                auto_delete_at: row.get(7)?,
                updated_at: row.get(8)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    pub fn delete_agent_season(&self, agent_id: &str) -> Result<(), StoreError> {
        self.conn.execute(
            "DELETE FROM agent_seasons WHERE agent_id = ?1",
            params![agent_id],
        )?;
        Ok(())
    }

    pub fn set_group_season(&self, season: &GroupSeason) -> Result<(), StoreError> {
        self.conn.execute(
            "INSERT INTO group_seasons
                (group_id, mode, days, start_minute, end_minute, timezone, expires_at, auto_delete_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(group_id) DO UPDATE SET
                mode = excluded.mode,
                days = excluded.days,
                start_minute = excluded.start_minute,
                end_minute = excluded.end_minute,
                timezone = excluded.timezone,
                expires_at = excluded.expires_at,
                auto_delete_at = excluded.auto_delete_at,
                updated_at = excluded.updated_at",
            params![
                season.group_id,
                season.mode.as_str(),
                season.days,
                season.start_minute,
                season.end_minute,
                season.timezone,
                season.expires_at,
                season.auto_delete_at,
                season.updated_at,
            ],
        )?;
        Ok(())
    }

    pub fn get_group_season(&self, group_id: &str) -> Result<Option<GroupSeason>, StoreError> {
        self.conn
            .query_row(
                "SELECT group_id, mode, days, start_minute, end_minute, timezone,
                        expires_at, auto_delete_at, updated_at
                 FROM group_seasons WHERE group_id = ?1",
                params![group_id],
                |row| {
                    let mode: String = row.get(1)?;
                    Ok(GroupSeason {
                        group_id: row.get(0)?,
                        mode: SeasonMode::parse(&mode).map_err(|_| {
                            rusqlite::Error::InvalidColumnType(1, mode, rusqlite::types::Type::Text)
                        })?,
                        days: row.get::<_, i64>(2)? as u8,
                        start_minute: row.get::<_, i64>(3)? as u32,
                        end_minute: row.get::<_, i64>(4)? as u32,
                        timezone: row.get(5)?,
                        expires_at: row.get(6)?,
                        auto_delete_at: row.get(7)?,
                        updated_at: row.get(8)?,
                    })
                },
            )
            .optional()
            .map_err(StoreError::from)
    }

    pub fn list_group_seasons(&self) -> Result<Vec<GroupSeason>, StoreError> {
        let mut statement = self.conn.prepare(
            "SELECT group_id, mode, days, start_minute, end_minute, timezone,
                    expires_at, auto_delete_at, updated_at
             FROM group_seasons ORDER BY updated_at DESC",
        )?;
        let rows = statement.query_map([], |row| {
            let mode: String = row.get(1)?;
            Ok(GroupSeason {
                group_id: row.get(0)?,
                mode: SeasonMode::parse(&mode).map_err(|_| {
                    rusqlite::Error::InvalidColumnType(1, mode, rusqlite::types::Type::Text)
                })?,
                days: row.get::<_, i64>(2)? as u8,
                start_minute: row.get::<_, i64>(3)? as u32,
                end_minute: row.get::<_, i64>(4)? as u32,
                timezone: row.get(5)?,
                expires_at: row.get(6)?,
                auto_delete_at: row.get(7)?,
                updated_at: row.get(8)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    pub fn delete_group_season(&self, group_id: &str) -> Result<(), StoreError> {
        self.conn.execute(
            "DELETE FROM group_seasons WHERE group_id = ?1",
            params![group_id],
        )?;
        Ok(())
    }

    /// Whether at least one group path for this agent and credential is open.
    /// A credential that is not granted through any group is a direct grant and
    /// is not gated by group schedules.
    pub fn group_schedule_allows(
        &self,
        agent_id: &str,
        item_id: &ItemId,
    ) -> Result<bool, StoreError> {
        let mut statement = self.conn.prepare(
            "SELECT g.id
             FROM groups g
             JOIN group_effective_agents ga ON ga.group_id = g.id
             JOIN group_effective_items gi ON gi.group_id = g.id
             WHERE ga.agent_id = ?1 AND gi.item_id = ?2
             ORDER BY g.id",
        )?;
        let rows = statement.query_map(params![agent_id, &item_id.0[..]], |row| {
            row.get::<_, String>(0)
        })?;
        let mut any_group = false;
        for row in rows {
            any_group = true;
            let group_id = row?;
            if self
                .get_group_season(&group_id)?
                .is_none_or(|season| season.allows_now())
            {
                return Ok(true);
            }
        }
        Ok(!any_group)
    }

    /// Every credential an agent reaches through an access group, including
    /// credentials pulled in by a shared credential-group bucket. This is the
    /// live membership set; it does not require an `apply` pass.
    pub fn agent_group_item_ids(&self, agent_id: &str) -> Result<Vec<ItemId>, StoreError> {
        let mut statement = self.conn.prepare(
            "SELECT DISTINCT gi.item_id
             FROM group_effective_agents ga
             JOIN group_effective_items gi ON gi.group_id = ga.group_id
             WHERE ga.agent_id = ?1
             ORDER BY gi.item_id",
        )?;
        let rows = statement.query_map(params![agent_id], |row| row.get::<_, Vec<u8>>(0))?;
        let mut ids = Vec::new();
        for row in rows {
            let raw = row?;
            let bytes: [u8; 16] = raw
                .as_slice()
                .try_into()
                .map_err(|_| StoreError::Corrupt("item id"))?;
            ids.push(ItemId::from_bytes(bytes));
        }
        Ok(ids)
    }

    pub fn agent_group_item_allowed(
        &self,
        agent_id: &str,
        item_id: &ItemId,
    ) -> Result<bool, StoreError> {
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*)
             FROM group_effective_agents ga
             JOIN group_effective_items gi ON gi.group_id = ga.group_id
             WHERE ga.agent_id = ?1 AND gi.item_id = ?2",
            params![agent_id, &item_id.0[..]],
            |row| row.get(0),
        )?;
        Ok(count > 0)
    }

    pub fn group_allows_now(&self, group_id: &str) -> Result<bool, StoreError> {
        Ok(self
            .get_group_season(group_id)?
            .is_none_or(|season| season.allows_now()))
    }

    pub fn agents_due_for_deletion(&self, now: &str) -> Result<Vec<String>, StoreError> {
        let mut statement = self.conn.prepare(
            "SELECT s.agent_id FROM agent_seasons s
             JOIN agents a ON a.id = s.agent_id
             WHERE s.auto_delete_at IS NOT NULL
               AND s.auto_delete_at <= ?1
               AND a.status != 'revoked'",
        )?;
        let rows = statement.query_map(params![now], |row| row.get(0))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    pub fn groups_due_for_deletion(&self, now: &str) -> Result<Vec<String>, StoreError> {
        let mut statement = self.conn.prepare(
            "SELECT group_id FROM group_seasons
             WHERE auto_delete_at IS NOT NULL AND auto_delete_at <= ?1",
        )?;
        let rows = statement.query_map(params![now], |row| row.get(0))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Hold a vault-generated agent seed, encrypted under the vault key, until
    /// the agent claims it with the returned one-time token. The seed is never
    /// stored in clear.
    pub fn store_agent_seed(
        &self,
        vault: &VaultKey,
        agent_id: &str,
        seed_hex: &str,
    ) -> Result<(String, String), StoreError> {
        let mut token_bytes = [0u8; 32];
        getrandom::fill(&mut token_bytes).map_err(|_| StoreError::Core(Error::Randomness))?;
        let token = hex::encode(token_bytes);
        let token_hash = seed_token_hash(&token);
        let now = now_rfc3339()?;
        let expires = format_rfc3339(OffsetDateTime::now_utc() + time::Duration::hours(24))?;
        let aad = agent_seed_aad(agent_id);
        let envelope = seal_secret(vault, &aad, seed_hex.as_bytes())?;
        let encoded = Envelope::Aead(envelope).encode();
        self.conn.execute(
            "INSERT INTO agent_seeds (agent_id, blob, token_hash, created_at, expires_at, claimed_at)
             VALUES (?1, ?2, ?3, ?4, ?5, NULL)
             ON CONFLICT(agent_id) DO UPDATE SET
                blob = excluded.blob,
                token_hash = excluded.token_hash,
                created_at = excluded.created_at,
                expires_at = excluded.expires_at,
                claimed_at = NULL",
            params![agent_id, encoded.as_bytes(), token_hash, now, expires],
        )?;
        Ok((token, expires))
    }

    /// Consume a one-time seed claim token. Returns the agent id and the seed
    /// exactly once; a second call fails because the encrypted blob is cleared.
    pub fn claim_agent_seed(
        &self,
        vault: &VaultKey,
        token: &str,
    ) -> Result<(String, String), StoreError> {
        let token_hash = seed_token_hash(token);
        let now = now_rfc3339()?;
        let row: Option<(String, Option<Vec<u8>>)> = self
            .conn
            .query_row(
                "SELECT agent_id, blob FROM agent_seeds
                 WHERE token_hash = ?1 AND claimed_at IS NULL AND expires_at > ?2",
                params![token_hash, now],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let (agent_id, blob) = row.ok_or(StoreError::NotFound)?;
        let blob = blob.ok_or(StoreError::NotFound)?;
        let encoded = std::str::from_utf8(&blob).map_err(|_| StoreError::Corrupt("agent seed"))?;
        let envelope = Envelope::parse(encoded)?;
        let Envelope::Aead(envelope) = envelope else {
            return Err(StoreError::Corrupt("agent seed envelope"));
        };
        let aad = agent_seed_aad(&agent_id);
        let plaintext = open_secret(vault, &aad, &envelope)?;
        let seed = String::from_utf8(plaintext).map_err(|_| StoreError::Corrupt("agent seed"))?;
        self.conn.execute(
            "UPDATE agent_seeds SET blob = NULL, claimed_at = ?1 WHERE token_hash = ?2",
            params![now, seed_token_hash(token)],
        )?;
        Ok((agent_id, seed))
    }

    pub fn agent_seed_status(&self, agent_id: &str) -> Result<String, StoreError> {
        let row: Option<(Option<Vec<u8>>, Option<String>, String)> = self
            .conn
            .query_row(
                "SELECT blob, claimed_at, expires_at FROM agent_seeds WHERE agent_id = ?1",
                params![agent_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        let Some((blob, claimed_at, expires_at)) = row else {
            return Ok("none".into());
        };
        if claimed_at.is_some() {
            return Ok("claimed".into());
        }
        if blob.is_some() && expires_at > now_rfc3339()? {
            Ok("pending".into())
        } else {
            Ok("expired".into())
        }
    }

    /// Create a target asset. Hosts are exact destinations, networks are CIDR
    /// scopes and URLs are HTTP origins with an optional path prefix.
    pub fn create_asset(
        &self,
        name: &str,
        kind: AssetKind,
        address: &str,
        port: u16,
        notes: Option<&str>,
    ) -> Result<Asset, StoreError> {
        self.create_asset_with_private(name, kind, address, port, notes, false)
    }

    pub fn create_asset_with_private(
        &self,
        name: &str,
        kind: AssetKind,
        address: &str,
        port: u16,
        notes: Option<&str>,
        allow_private: bool,
    ) -> Result<Asset, StoreError> {
        let (address, port) = normalize_asset(&kind, address, port)?;
        let name = valid_asset_name(name)?;
        let notes = notes.map(str::trim).filter(|notes| !notes.is_empty());
        let id = random_id_hex()?;
        let now = now_rfc3339()?;
        self.conn
            .execute(
                "INSERT INTO assets (id, name, kind, address, port, allow_private, notes, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?8)",
                params![
                    id,
                    name,
                    kind.as_str(),
                    address,
                    i64::from(port),
                    i64::from(allow_private),
                    notes,
                    now
                ],
            )
            .map_err(asset_error)?;
        self.get_asset(&id)
    }

    pub fn update_asset(
        &self,
        id: &str,
        name: &str,
        kind: AssetKind,
        address: &str,
        port: u16,
        notes: Option<&str>,
    ) -> Result<Asset, StoreError> {
        let current = self.get_asset(id)?;
        self.update_asset_with_private(id, name, kind, address, port, notes, current.allow_private)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn update_asset_with_private(
        &self,
        id: &str,
        name: &str,
        kind: AssetKind,
        address: &str,
        port: u16,
        notes: Option<&str>,
        allow_private: bool,
    ) -> Result<Asset, StoreError> {
        let (address, port) = normalize_asset(&kind, address, port)?;
        let name = valid_asset_name(name)?;
        let notes = notes.map(str::trim).filter(|notes| !notes.is_empty());
        let now = now_rfc3339()?;
        let changed = self
            .conn
            .execute(
                "UPDATE assets SET name = ?1, kind = ?2, address = ?3, port = ?4,
                 notes = ?5, allow_private = ?6, updated_at = ?7 WHERE id = ?8",
                params![
                    name,
                    kind.as_str(),
                    address,
                    i64::from(port),
                    notes,
                    i64::from(allow_private),
                    now,
                    id
                ],
            )
            .map_err(asset_error)?;
        if changed == 0 {
            return Err(StoreError::NotFound);
        }
        self.get_asset(id)
    }

    pub fn list_assets(&self) -> Result<Vec<Asset>, StoreError> {
        let mut statement = self.conn.prepare(
            "SELECT id, name, kind, address, port, allow_private, notes, created_at, updated_at
             FROM assets ORDER BY kind, name COLLATE NOCASE, id",
        )?;
        let rows = statement.query_map([], asset_from_row)?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    pub fn get_asset(&self, id: &str) -> Result<Asset, StoreError> {
        self.conn
            .query_row(
                "SELECT id, name, kind, address, port, allow_private, notes, created_at, updated_at
                 FROM assets WHERE id = ?1",
                params![id],
                asset_from_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
    }

    pub fn delete_asset(&self, id: &str) -> Result<(), StoreError> {
        let changed = self
            .conn
            .execute("DELETE FROM assets WHERE id = ?1", params![id])?;
        if changed == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(())
    }

    pub fn create_asset_group(
        &self,
        name: &str,
        description: Option<&str>,
        asset_ids: &[String],
    ) -> Result<AssetGroup, StoreError> {
        let name = valid_asset_group_name(name)?;
        let description = description.map(str::trim).filter(|text| !text.is_empty());
        for asset_id in asset_ids {
            self.get_asset(asset_id)?;
        }
        let id = random_id_hex()?;
        let now = now_rfc3339()?;
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "INSERT INTO asset_groups (id, name, description, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?4)",
            params![id, name, description, now],
        )
        .map_err(asset_error)?;
        for asset_id in asset_ids {
            tx.execute(
                "INSERT OR IGNORE INTO asset_group_assets (asset_group_id, asset_id)
                 VALUES (?1, ?2)",
                params![id, asset_id],
            )?;
        }
        tx.commit()?;
        self.get_asset_group(&id)
    }

    pub fn update_asset_group(
        &self,
        id: &str,
        name: &str,
        description: Option<&str>,
        asset_ids: &[String],
    ) -> Result<AssetGroup, StoreError> {
        let name = valid_asset_group_name(name)?;
        let description = description.map(str::trim).filter(|text| !text.is_empty());
        for asset_id in asset_ids {
            self.get_asset(asset_id)?;
        }
        let now = now_rfc3339()?;
        let tx = self.conn.unchecked_transaction()?;
        let changed = tx
            .execute(
                "UPDATE asset_groups SET name = ?1, description = ?2, updated_at = ?3
                 WHERE id = ?4",
                params![name, description, now, id],
            )
            .map_err(asset_error)?;
        if changed == 0 {
            return Err(StoreError::NotFound);
        }
        tx.execute(
            "DELETE FROM asset_group_assets WHERE asset_group_id = ?1",
            params![id],
        )?;
        for asset_id in asset_ids {
            tx.execute(
                "INSERT OR IGNORE INTO asset_group_assets (asset_group_id, asset_id)
                 VALUES (?1, ?2)",
                params![id, asset_id],
            )?;
        }
        tx.commit()?;
        self.get_asset_group(id)
    }

    pub fn list_asset_groups(&self) -> Result<Vec<AssetGroup>, StoreError> {
        let mut statement = self.conn.prepare(
            "SELECT id, name, description, created_at, updated_at
             FROM asset_groups ORDER BY name COLLATE NOCASE, id",
        )?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Option<String>>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
            ))
        })?;
        let mut groups = Vec::new();
        for row in rows {
            let (id, name, description, created_at, updated_at) = row?;
            groups.push(AssetGroup {
                asset_ids: self.asset_group_asset_ids(&id)?,
                id,
                name,
                description,
                created_at,
                updated_at,
            });
        }
        Ok(groups)
    }

    pub fn get_asset_group(&self, id: &str) -> Result<AssetGroup, StoreError> {
        let row: Option<(String, String, Option<String>, String, String)> = self
            .conn
            .query_row(
                "SELECT id, name, description, created_at, updated_at
                 FROM asset_groups WHERE id = ?1",
                params![id],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .optional()?;
        let (id, name, description, created_at, updated_at) = row.ok_or(StoreError::NotFound)?;
        Ok(AssetGroup {
            asset_ids: self.asset_group_asset_ids(&id)?,
            id,
            name,
            description,
            created_at,
            updated_at,
        })
    }

    pub fn delete_asset_group(&self, id: &str) -> Result<(), StoreError> {
        let changed = self
            .conn
            .execute("DELETE FROM asset_groups WHERE id = ?1", params![id])?;
        if changed == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(())
    }

    pub fn create_credential_group(
        &self,
        name: &str,
        description: Option<&str>,
        item_ids: &[String],
    ) -> Result<CredentialGroup, StoreError> {
        let name = valid_credential_group_name(name)?;
        let description = description.map(str::trim).filter(|text| !text.is_empty());
        for item_id in item_ids {
            self.require_item_hex(item_id)?;
        }
        let id = random_id_hex()?;
        let now = now_rfc3339()?;
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "INSERT INTO credential_groups (id, name, description, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?4)",
            params![id, name, description, now],
        )
        .map_err(credential_group_error)?;
        for item_id in item_ids {
            let item_id = ItemId::from_hex(item_id).map_err(|_| StoreError::NotFound)?;
            tx.execute(
                "INSERT OR IGNORE INTO credential_group_items (credential_group_id, item_id)
                 VALUES (?1, ?2)",
                params![id, &item_id.0[..]],
            )?;
        }
        tx.commit()?;
        self.align_groups_for_credential_group(&id)?;
        self.get_credential_group(&id)
    }

    pub fn update_credential_group(
        &self,
        id: &str,
        name: &str,
        description: Option<&str>,
        item_ids: &[String],
    ) -> Result<CredentialGroup, StoreError> {
        let name = valid_credential_group_name(name)?;
        let description = description.map(str::trim).filter(|text| !text.is_empty());
        for item_id in item_ids {
            self.require_item_hex(item_id)?;
        }
        let now = now_rfc3339()?;
        let tx = self.conn.unchecked_transaction()?;
        let changed = tx
            .execute(
                "UPDATE credential_groups SET name = ?1, description = ?2, updated_at = ?3
                 WHERE id = ?4",
                params![name, description, now, id],
            )
            .map_err(credential_group_error)?;
        if changed == 0 {
            return Err(StoreError::NotFound);
        }
        tx.execute(
            "DELETE FROM credential_group_items WHERE credential_group_id = ?1",
            params![id],
        )?;
        for item_id in item_ids {
            let item_id = ItemId::from_hex(item_id).map_err(|_| StoreError::NotFound)?;
            tx.execute(
                "INSERT OR IGNORE INTO credential_group_items (credential_group_id, item_id)
                 VALUES (?1, ?2)",
                params![id, &item_id.0[..]],
            )?;
        }
        tx.commit()?;
        self.align_groups_for_credential_group(id)?;
        self.get_credential_group(id)
    }

    /// A credential group is an upstream bucket for every access group that
    /// shares one of its credentials, plus any explicit group link. New
    /// members must be aligned to those environments' targets immediately.
    fn align_groups_for_credential_group(&self, id: &str) -> Result<(), StoreError> {
        let mut statement = self.conn.prepare(
            "SELECT group_id FROM group_items gi
             JOIN credential_group_items cgi ON cgi.item_id = gi.item_id
             WHERE cgi.credential_group_id = ?1
             UNION
             SELECT group_id FROM group_credential_groups WHERE credential_group_id = ?1",
        )?;
        let rows = statement.query_map(params![id], |row| row.get::<_, String>(0))?;
        let group_ids = rows.collect::<Result<Vec<_>, _>>()?;
        drop(statement);
        for group_id in group_ids {
            self.align_group_credentials_to_targets(&group_id)?;
        }
        Ok(())
    }

    pub fn list_credential_groups(&self) -> Result<Vec<CredentialGroup>, StoreError> {
        let mut statement = self.conn.prepare(
            "SELECT id, name, description, created_at, updated_at
             FROM credential_groups ORDER BY name COLLATE NOCASE, id",
        )?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Option<String>>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
            ))
        })?;
        let mut groups = Vec::new();
        for row in rows {
            let (id, name, description, created_at, updated_at) = row?;
            groups.push(CredentialGroup {
                item_ids: self.credential_group_item_ids(&id)?,
                id,
                name,
                description,
                created_at,
                updated_at,
            });
        }
        Ok(groups)
    }

    pub fn get_credential_group(&self, id: &str) -> Result<CredentialGroup, StoreError> {
        let row: Option<(String, String, Option<String>, String, String)> = self
            .conn
            .query_row(
                "SELECT id, name, description, created_at, updated_at
                 FROM credential_groups WHERE id = ?1",
                params![id],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .optional()?;
        let (id, name, description, created_at, updated_at) = row.ok_or(StoreError::NotFound)?;
        Ok(CredentialGroup {
            item_ids: self.credential_group_item_ids(&id)?,
            id,
            name,
            description,
            created_at,
            updated_at,
        })
    }

    pub fn delete_credential_group(&self, id: &str) -> Result<(), StoreError> {
        let changed = self
            .conn
            .execute("DELETE FROM credential_groups WHERE id = ?1", params![id])?;
        if changed == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(())
    }

    fn credential_group_item_ids(&self, id: &str) -> Result<Vec<String>, StoreError> {
        let mut statement = self.conn.prepare(
            "SELECT lower(hex(item_id)) FROM credential_group_items
             WHERE credential_group_id = ?1 ORDER BY item_id",
        )?;
        let rows = statement.query_map(params![id], |row| row.get::<_, String>(0))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    fn require_item_hex(&self, id: &str) -> Result<(), StoreError> {
        let item_id = ItemId::from_hex(id).map_err(|_| StoreError::NotFound)?;
        let exists: Option<i64> = self
            .conn
            .query_row(
                "SELECT 1 FROM items WHERE id = ?1",
                params![&item_id.0[..]],
                |row| row.get(0),
            )
            .optional()?;
        if exists.is_none() {
            return Err(StoreError::NotFound);
        }
        Ok(())
    }

    pub fn asset_group_asset_ids(&self, id: &str) -> Result<Vec<String>, StoreError> {
        let mut statement = self.conn.prepare(
            "SELECT asset_id FROM asset_group_assets WHERE asset_group_id = ?1 ORDER BY asset_id",
        )?;
        let rows = statement.query_map(params![id], |row| row.get(0))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Replace the assets and asset groups a credential can authenticate to.
    pub fn set_credential_assets(
        &self,
        item_id: &ItemId,
        asset_ids: &[String],
        asset_group_ids: &[String],
    ) -> Result<(), StoreError> {
        let exists: Option<i64> = self
            .conn
            .query_row(
                "SELECT 1 FROM items WHERE id = ?1",
                params![&item_id.0[..]],
                |row| row.get(0),
            )
            .optional()?;
        if exists.is_none() {
            return Err(StoreError::NotFound);
        }
        for asset_id in asset_ids {
            self.get_asset(asset_id)?;
        }
        for group_id in asset_group_ids {
            self.get_asset_group(group_id)?;
        }
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "DELETE FROM credential_assets WHERE item_id = ?1",
            params![&item_id.0[..]],
        )?;
        tx.execute(
            "DELETE FROM credential_asset_groups WHERE item_id = ?1",
            params![&item_id.0[..]],
        )?;
        for asset_id in asset_ids {
            tx.execute(
                "INSERT OR IGNORE INTO credential_assets (item_id, asset_id)
                 VALUES (?1, ?2)",
                params![&item_id.0[..], asset_id],
            )?;
        }
        for group_id in asset_group_ids {
            tx.execute(
                "INSERT OR IGNORE INTO credential_asset_groups (item_id, asset_group_id)
                 VALUES (?1, ?2)",
                params![&item_id.0[..], group_id],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn credential_asset_links(
        &self,
        item_id: &ItemId,
    ) -> Result<(Vec<String>, Vec<String>), StoreError> {
        let mut assets = self.conn.prepare(
            "SELECT asset_id FROM credential_assets WHERE item_id = ?1 ORDER BY asset_id",
        )?;
        let asset_rows = assets.query_map(params![&item_id.0[..]], |row| row.get(0))?;
        let asset_ids = asset_rows.collect::<Result<Vec<_>, _>>()?;
        let mut groups = self.conn.prepare(
            "SELECT asset_group_id FROM credential_asset_groups
             WHERE item_id = ?1 ORDER BY asset_group_id",
        )?;
        let group_rows = groups.query_map(params![&item_id.0[..]], |row| row.get(0))?;
        let group_ids = group_rows.collect::<Result<Vec<_>, _>>()?;
        Ok((asset_ids, group_ids))
    }

    pub fn item_has_asset_alignment(&self, item_id: &ItemId) -> Result<bool, StoreError> {
        let exists: Option<i64> = self
            .conn
            .query_row(
                "SELECT 1 FROM credential_assets WHERE item_id = ?1
                 UNION ALL
                 SELECT 1 FROM credential_asset_groups WHERE item_id = ?1 LIMIT 1",
                params![&item_id.0[..]],
                |row| row.get(0),
            )
            .optional()?;
        Ok(exists.is_some())
    }

    /// Whether a credential is aligned to an asset, directly or through an
    /// asset group.
    pub fn credential_can_use_asset(
        &self,
        item_id: &ItemId,
        asset_id: &str,
    ) -> Result<bool, StoreError> {
        let exists: Option<i64> = self
            .conn
            .query_row(
                "SELECT 1 FROM credential_assets WHERE item_id = ?1 AND asset_id = ?2
                 UNION ALL
                 SELECT 1 FROM credential_asset_groups cag
                 JOIN asset_group_assets aga ON aga.asset_group_id = cag.asset_group_id
                 WHERE cag.item_id = ?1 AND aga.asset_id = ?2
                 LIMIT 1",
                params![&item_id.0[..], asset_id],
                |row| row.get(0),
            )
            .optional()?;
        Ok(exists.is_some())
    }

    /// The effective target permission: the credential is aligned to the asset,
    /// and one environment contains the agent, the credential and the asset
    /// (directly or through an asset group).
    pub fn access_asset_allows(
        &self,
        agent_id: &str,
        item_id: &ItemId,
        asset_id: &str,
    ) -> Result<bool, StoreError> {
        let aligned = self.credential_can_use_asset(item_id, asset_id)?;
        let exists: Option<i64> = self
            .conn
            .query_row(
                "SELECT 1 FROM groups g
                 JOIN group_effective_agents ga ON ga.group_id = g.id AND ga.agent_id = ?1
                 JOIN group_effective_items gi ON gi.group_id = g.id AND gi.item_id = ?2
                 WHERE EXISTS (
                     SELECT 1 FROM group_closure gc
                     JOIN group_assets ga2 ON ga2.group_id = gc.member_group_id
                     WHERE gc.group_id = g.id AND ga2.asset_id = ?3
                      AND NOT EXISTS (
                          SELECT 1 FROM graft_exclusions exclusion
                          WHERE exclusion.group_id = g.id
                            AND exclusion.kind = 'asset' AND exclusion.entity_id = ga2.asset_id
                      )
                     UNION ALL
                     SELECT 1 FROM group_closure gc
                     JOIN group_asset_groups gag ON gag.group_id = gc.member_group_id
                     JOIN asset_group_assets aga ON aga.asset_group_id = gag.asset_group_id
                     WHERE gc.group_id = g.id AND aga.asset_id = ?3
                      AND NOT EXISTS (
                          SELECT 1 FROM graft_exclusions exclusion
                          WHERE exclusion.group_id = g.id
                            AND (
                                (exclusion.kind = 'assetgroup' AND exclusion.entity_id = gag.asset_group_id)
                                OR (exclusion.kind = 'asset' AND exclusion.entity_id = aga.asset_id)
                            )
                      )
                 )
                 AND (
                     ?4 = 1
                     OR EXISTS (
                         SELECT 1 FROM graft_scopes gs
                         WHERE gs.group_id IN (
                             SELECT member_group_id FROM group_closure WHERE group_id = g.id
                         ) AND gs.item_id = ?2
                           AND (
                               (gs.target_kind = 'asset' AND gs.target_id = ?3)
                               OR (
                                   gs.target_kind = 'assetgroup'
                                   AND gs.target_id IN (
                                       SELECT asset_group_id FROM asset_group_assets
                                       WHERE asset_id = ?3
                                   )
                               )
                           )
                     )
                     OR EXISTS (
                         SELECT 1 FROM graft_agent_scopes gas
                         WHERE gas.group_id IN (
                             SELECT member_group_id FROM group_closure WHERE group_id = g.id
                         ) AND gas.item_id = ?2 AND gas.agent_id = ?1
                           AND (
                               (gas.target_kind = 'asset' AND gas.target_id = ?3)
                               OR (
                                   gas.target_kind = 'assetgroup'
                                   AND gas.target_id IN (
                                       SELECT asset_group_id FROM asset_group_assets
                                       WHERE asset_id = ?3
                                   )
                               )
                           )
                     )
                     OR EXISTS (
                         SELECT 1 FROM graft_agent_group_scopes gags
                         JOIN agent_group_agents aga
                           ON aga.agent_group_id = gags.agent_group_id AND aga.agent_id = ?1
                         WHERE gags.group_id IN (
                             SELECT member_group_id FROM group_closure WHERE group_id = g.id
                         ) AND gags.item_id = ?2
                           AND (
                               (gags.target_kind = 'asset' AND gags.target_id = ?3)
                               OR (
                                   gags.target_kind = 'assetgroup'
                                   AND gags.target_id IN (
                                       SELECT asset_group_id FROM asset_group_assets
                                       WHERE asset_id = ?3
                                   )
                               )
                           )
                     )
                 ) LIMIT 1",
                params![agent_id, &item_id.0[..], asset_id, aligned as i64],
                |row| row.get(0),
            )
            .optional()?;
        Ok(exists.is_some())
    }

    pub fn assets_for_agent_item(
        &self,
        agent_id: &str,
        item_id: &ItemId,
    ) -> Result<Vec<Asset>, StoreError> {
        let assets = self.list_assets()?;
        let mut visible = Vec::new();
        for asset in assets {
            if self.access_asset_allows(agent_id, item_id, &asset.id)? {
                visible.push(asset);
            }
        }
        Ok(visible)
    }

    pub fn set_group_assets(
        &self,
        group_id: &str,
        asset_ids: &[String],
        asset_group_ids: &[String],
    ) -> Result<(), StoreError> {
        self.get_group(group_id)?;
        for asset_id in asset_ids {
            self.get_asset(asset_id)?;
        }
        for group_id in asset_group_ids {
            self.get_asset_group(group_id)?;
        }
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "DELETE FROM group_assets WHERE group_id = ?1",
            params![group_id],
        )?;
        tx.execute(
            "DELETE FROM group_asset_groups WHERE group_id = ?1",
            params![group_id],
        )?;
        for asset_id in asset_ids {
            tx.execute(
                "INSERT OR IGNORE INTO group_assets (group_id, asset_id) VALUES (?1, ?2)",
                params![group_id, asset_id],
            )?;
        }
        for asset_group_id in asset_group_ids {
            tx.execute(
                "INSERT OR IGNORE INTO group_asset_groups (group_id, asset_group_id)
                 VALUES (?1, ?2)",
                params![group_id, asset_group_id],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Make targets effective for the credentials in an environment without
    /// cross-joining every credential to every target. A credential keeps its
    /// existing direct asset alignment; a credential without one inherits the
    /// alignment of its credential-group siblings. Asset groups are derived
    /// from the assets a credential is actually aligned to, so a GitHub
    /// credential is not also placed in the Home asset group.
    pub fn align_group_credentials_to_targets(&self, group_id: &str) -> Result<usize, StoreError> {
        self.get_group(group_id)?;
        let items = self.group_item_ids(group_id)?;
        let tx = self.conn.unchecked_transaction()?;
        let mut changed = 0usize;
        for item_hex in &items {
            let item = ItemId::from_hex(item_hex).map_err(|_| StoreError::NotFound)?;
            let mut direct_assets: Vec<String> = {
                let mut statement = tx.prepare(
                    "SELECT asset_id FROM credential_assets WHERE item_id = ?1 ORDER BY asset_id",
                )?;
                let rows = statement.query_map(params![&item.0[..]], |row| row.get(0))?;
                rows.collect::<Result<Vec<_>, _>>()?
            };
            let mut direct_groups: Vec<String> = {
                let mut statement = tx.prepare(
                    "SELECT asset_group_id FROM credential_asset_groups
                     WHERE item_id = ?1 ORDER BY asset_group_id",
                )?;
                let rows = statement.query_map(params![&item.0[..]], |row| row.get(0))?;
                rows.collect::<Result<Vec<_>, _>>()?
            };

            if direct_assets.is_empty() && direct_groups.is_empty() {
                // Inherit from credential-group siblings, restricted to targets
                // that are in this environment's scope.
                let inherited_assets: Vec<String> = {
                    let mut statement = tx.prepare(
                        "SELECT DISTINCT ca.asset_id
                         FROM credential_group_items me
                         JOIN credential_group_items sibling
                           ON sibling.credential_group_id = me.credential_group_id
                          AND sibling.item_id <> me.item_id
                         JOIN credential_assets ca ON ca.item_id = sibling.item_id
                         WHERE me.item_id = ?1
                           AND (ca.asset_id IN (SELECT asset_id FROM group_assets WHERE group_id = ?2)
                             OR ca.asset_id IN (
                                SELECT aga.asset_id FROM group_asset_groups gag
                                JOIN asset_group_assets aga ON aga.asset_group_id = gag.asset_group_id
                                WHERE gag.group_id = ?2))
                         ORDER BY ca.asset_id",
                    )?;
                    let rows =
                        statement.query_map(params![&item.0[..], group_id], |row| row.get(0))?;
                    rows.collect::<Result<Vec<_>, _>>()?
                };
                let inherited_groups: Vec<String> = {
                    let mut statement = tx.prepare(
                        "SELECT DISTINCT cag.asset_group_id
                         FROM credential_group_items me
                         JOIN credential_group_items sibling
                           ON sibling.credential_group_id = me.credential_group_id
                          AND sibling.item_id <> me.item_id
                         JOIN credential_asset_groups cag ON cag.item_id = sibling.item_id
                         WHERE me.item_id = ?1
                           AND cag.asset_group_id IN (
                                SELECT asset_group_id FROM group_asset_groups WHERE group_id = ?2)
                         ORDER BY cag.asset_group_id",
                    )?;
                    let rows =
                        statement.query_map(params![&item.0[..], group_id], |row| row.get(0))?;
                    rows.collect::<Result<Vec<_>, _>>()?
                };
                for asset_id in &inherited_assets {
                    changed += tx.execute(
                        "INSERT OR IGNORE INTO credential_assets (item_id, asset_id) VALUES (?1, ?2)",
                        params![&item.0[..], asset_id],
                    )?;
                }
                for asset_group_id in &inherited_groups {
                    changed += tx.execute(
                        "INSERT OR IGNORE INTO credential_asset_groups (item_id, asset_group_id)
                         VALUES (?1, ?2)",
                        params![&item.0[..], asset_group_id],
                    )?;
                }
                if inherited_assets.is_empty() && inherited_groups.is_empty() {
                    // No folder siblings to inherit from: fall back to the
                    // environment's own targets.
                    let group_assets = self.group_asset_ids(group_id)?;
                    let group_groups = self.group_asset_group_ids(group_id)?;
                    for asset_id in &group_assets {
                        changed += tx.execute(
                            "INSERT OR IGNORE INTO credential_assets (item_id, asset_id)
                             VALUES (?1, ?2)",
                            params![&item.0[..], asset_id],
                        )?;
                    }
                    for asset_group_id in &group_groups {
                        changed += tx.execute(
                            "INSERT OR IGNORE INTO credential_asset_groups (item_id, asset_group_id)
                             VALUES (?1, ?2)",
                            params![&item.0[..], asset_group_id],
                        )?;
                    }
                    direct_assets = group_assets;
                    direct_groups = group_groups;
                } else {
                    direct_assets = inherited_assets;
                    direct_groups = inherited_groups;
                }
            }

            if !direct_assets.is_empty() {
                // Asset groups follow the credential's real assets, not every
                // asset group that happens to sit in the environment.
                let intended: Vec<String> = {
                    let mut statement = tx.prepare(
                        "SELECT DISTINCT gag.asset_group_id
                         FROM group_asset_groups gag
                         JOIN asset_group_assets aga ON aga.asset_group_id = gag.asset_group_id
                         WHERE gag.group_id = ?1 AND aga.asset_id IN (
                            SELECT asset_id FROM credential_assets WHERE item_id = ?2)
                         ORDER BY gag.asset_group_id",
                    )?;
                    let rows =
                        statement.query_map(params![group_id, &item.0[..]], |row| row.get(0))?;
                    rows.collect::<Result<Vec<_>, _>>()?
                };
                // Rebuild this credential's asset-group rows inside the
                // environment from the assets it actually reaches.
                let scope_groups = self.group_asset_group_ids(group_id)?;
                if !intended.is_empty() {
                    for asset_group_id in &direct_groups {
                        if scope_groups.contains(asset_group_id)
                            && !intended.contains(asset_group_id)
                        {
                            changed += tx.execute(
                                "DELETE FROM credential_asset_groups
                                 WHERE item_id = ?1 AND asset_group_id = ?2",
                                params![&item.0[..], asset_group_id],
                            )?;
                        }
                    }
                }
                for asset_group_id in &intended {
                    if !direct_groups.contains(asset_group_id) {
                        changed += tx.execute(
                            "INSERT OR IGNORE INTO credential_asset_groups (item_id, asset_group_id)
                             VALUES (?1, ?2)",
                            params![&item.0[..], asset_group_id],
                        )?;
                    }
                }
            }
        }
        tx.commit()?;
        Ok(changed)
    }

    pub fn group_asset_ids(&self, id: &str) -> Result<Vec<String>, StoreError> {
        let mut statement = self.conn.prepare(
            "SELECT DISTINCT ga.asset_id
             FROM group_closure closure
             JOIN group_assets ga ON ga.group_id = closure.member_group_id
             WHERE closure.group_id = ?1
               AND NOT EXISTS (
                   SELECT 1 FROM graft_exclusions exclusion
                   WHERE exclusion.group_id = closure.group_id
                     AND exclusion.kind = 'asset' AND exclusion.entity_id = ga.asset_id
               )
             ORDER BY ga.asset_id",
        )?;
        let rows = statement.query_map(params![id], |row| row.get(0))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    pub fn group_effective_asset_ids(&self, id: &str) -> Result<Vec<String>, StoreError> {
        let mut statement = self.conn.prepare(
            "SELECT DISTINCT asset_id FROM group_effective_assets
             WHERE group_id = ?1 ORDER BY asset_id",
        )?;
        let rows = statement.query_map(params![id], |row| row.get(0))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    pub fn group_asset_group_ids(&self, id: &str) -> Result<Vec<String>, StoreError> {
        let mut statement = self.conn.prepare(
            "SELECT DISTINCT gag.asset_group_id
             FROM group_closure closure
             JOIN group_asset_groups gag ON gag.group_id = closure.member_group_id
             WHERE closure.group_id = ?1
               AND NOT EXISTS (
                   SELECT 1 FROM graft_exclusions exclusion
                   WHERE exclusion.group_id = closure.group_id
                     AND exclusion.kind = 'assetgroup' AND exclusion.entity_id = gag.asset_group_id
               )
             ORDER BY gag.asset_group_id",
        )?;
        let rows = statement.query_map(params![id], |row| row.get(0))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    pub fn group_credential_group_ids(&self, id: &str) -> Result<Vec<String>, StoreError> {
        let mut statement = self.conn.prepare(
            "SELECT credential_group_id FROM group_credential_groups
             WHERE group_id = ?1
               AND NOT EXISTS (
                   SELECT 1 FROM graft_exclusions exclusion
                   WHERE exclusion.group_id = group_credential_groups.group_id
                     AND exclusion.kind = 'credentialgroup'
                     AND exclusion.entity_id = group_credential_groups.credential_group_id
               )
             ORDER BY credential_group_id",
        )?;
        let rows = statement.query_map(params![id], |row| row.get(0))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Create a named credential/agent group. Membership is a bundle, not a
    /// grant; callers must apply it separately to create policies.
    // The argument list mirrors the stored group columns; splitting it into a
    // builder would make the transactional call sites harder to audit.
    #[allow(clippy::too_many_arguments)]
    pub fn create_group(
        &self,
        name: &str,
        high_risk: bool,
        can_unlock: bool,
        access_mode: GroupAccessMode,
        item_ids: &[ItemId],
        credential_group_ids: &[String],
        agent_ids: &[String],
        asset_ids: &[String],
        asset_group_ids: &[String],
    ) -> Result<Group, StoreError> {
        self.create_group_with_agent_groups(
            name,
            high_risk,
            can_unlock,
            access_mode,
            item_ids,
            credential_group_ids,
            agent_ids,
            &[],
            asset_ids,
            asset_group_ids,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_group_with_agent_groups(
        &self,
        name: &str,
        high_risk: bool,
        can_unlock: bool,
        access_mode: GroupAccessMode,
        item_ids: &[ItemId],
        credential_group_ids: &[String],
        agent_ids: &[String],
        agent_group_ids: &[String],
        asset_ids: &[String],
        asset_group_ids: &[String],
    ) -> Result<Group, StoreError> {
        let name = valid_group_name(name)?;
        for item_id in item_ids {
            let exists: Option<i64> = self
                .conn
                .query_row(
                    "SELECT 1 FROM items WHERE id = ?1",
                    params![&item_id.0[..]],
                    |row| row.get(0),
                )
                .optional()?;
            if exists.is_none() {
                return Err(StoreError::NotFound);
            }
        }
        for credential_group_id in credential_group_ids {
            self.get_credential_group(credential_group_id)?;
        }
        for agent_id in agent_ids {
            self.get_agent(agent_id)?;
        }
        for agent_group_id in agent_group_ids {
            self.get_agent_group(agent_group_id)?;
        }
        for asset_id in asset_ids {
            self.get_asset(asset_id)?;
        }
        for asset_group_id in asset_group_ids {
            self.get_asset_group(asset_group_id)?;
        }

        let id = random_id_hex()?;
        let now = now_rfc3339()?;
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "INSERT INTO groups (id, name, high_risk, can_unlock, access_mode, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)",
            params![
                id,
                name,
                i64::from(high_risk),
                i64::from(can_unlock),
                access_mode.as_str(),
                now
            ],
        )
        .map_err(group_error)?;
        for item_id in item_ids {
            tx.execute(
                "INSERT OR IGNORE INTO group_items (group_id, item_id) VALUES (?1, ?2)",
                params![id, &item_id.0[..]],
            )?;
        }
        for credential_group_id in credential_group_ids {
            tx.execute(
                "INSERT OR IGNORE INTO group_credential_groups (group_id, credential_group_id)
                 VALUES (?1, ?2)",
                params![id, credential_group_id],
            )?;
        }
        for agent_id in agent_ids {
            tx.execute(
                "INSERT OR IGNORE INTO group_agents (group_id, agent_id) VALUES (?1, ?2)",
                params![id, agent_id],
            )?;
        }
        for agent_group_id in agent_group_ids {
            tx.execute(
                "INSERT OR IGNORE INTO group_agent_groups (group_id, agent_group_id)
                 VALUES (?1, ?2)",
                params![id, agent_group_id],
            )?;
        }
        for asset_id in asset_ids {
            tx.execute(
                "INSERT OR IGNORE INTO group_assets (group_id, asset_id) VALUES (?1, ?2)",
                params![id, asset_id],
            )?;
        }
        for asset_group_id in asset_group_ids {
            tx.execute(
                "INSERT OR IGNORE INTO group_asset_groups (group_id, asset_group_id)
                 VALUES (?1, ?2)",
                params![id, asset_group_id],
            )?;
        }
        tx.commit()?;

        self.get_group(&id)
    }

    /// Replace a group's name, risk flag and membership. Applying the group is
    /// still a separate action; editing never grants access by itself.
    #[allow(clippy::too_many_arguments)]
    pub fn update_group(
        &self,
        id: &str,
        name: &str,
        high_risk: bool,
        access_mode: GroupAccessMode,
        item_ids: &[ItemId],
        credential_group_ids: &[String],
        agent_ids: &[String],
        asset_ids: &[String],
        asset_group_ids: &[String],
    ) -> Result<Group, StoreError> {
        let agent_group_ids = self.group_agent_group_ids(id)?;
        self.update_group_with_agent_groups(
            id,
            name,
            high_risk,
            access_mode,
            item_ids,
            credential_group_ids,
            agent_ids,
            &agent_group_ids,
            asset_ids,
            asset_group_ids,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn update_group_with_agent_groups(
        &self,
        id: &str,
        name: &str,
        high_risk: bool,
        access_mode: GroupAccessMode,
        item_ids: &[ItemId],
        credential_group_ids: &[String],
        agent_ids: &[String],
        agent_group_ids: &[String],
        asset_ids: &[String],
        asset_group_ids: &[String],
    ) -> Result<Group, StoreError> {
        let name = valid_group_name(name)?;
        for item_id in item_ids {
            let exists: Option<i64> = self
                .conn
                .query_row(
                    "SELECT 1 FROM items WHERE id = ?1",
                    params![&item_id.0[..]],
                    |row| row.get(0),
                )
                .optional()?;
            if exists.is_none() {
                return Err(StoreError::NotFound);
            }
        }
        for credential_group_id in credential_group_ids {
            self.get_credential_group(credential_group_id)?;
        }
        for agent_id in agent_ids {
            self.get_agent(agent_id)?;
        }
        for agent_group_id in agent_group_ids {
            self.get_agent_group(agent_group_id)?;
        }
        for asset_id in asset_ids {
            self.get_asset(asset_id)?;
        }
        for asset_group_id in asset_group_ids {
            self.get_asset_group(asset_group_id)?;
        }

        let now = now_rfc3339()?;
        let tx = self.conn.unchecked_transaction()?;
        let changed = tx
            .execute(
                "UPDATE groups SET name = ?1, high_risk = ?2, access_mode = ?3, updated_at = ?4 WHERE id = ?5",
                params![
                    name,
                    i64::from(high_risk),
                    access_mode.as_str(),
                    now,
                    id
                ],
            )
            .map_err(group_error)?;
        if changed == 0 {
            return Err(StoreError::NotFound);
        }
        tx.execute("DELETE FROM group_items WHERE group_id = ?1", params![id])?;
        tx.execute(
            "DELETE FROM group_credential_groups WHERE group_id = ?1",
            params![id],
        )?;
        tx.execute("DELETE FROM group_agents WHERE group_id = ?1", params![id])?;
        tx.execute(
            "DELETE FROM group_agent_groups WHERE group_id = ?1",
            params![id],
        )?;
        tx.execute("DELETE FROM group_assets WHERE group_id = ?1", params![id])?;
        tx.execute(
            "DELETE FROM group_asset_groups WHERE group_id = ?1",
            params![id],
        )?;
        for item_id in item_ids {
            tx.execute(
                "INSERT OR IGNORE INTO group_items (group_id, item_id) VALUES (?1, ?2)",
                params![id, &item_id.0[..]],
            )?;
        }
        for credential_group_id in credential_group_ids {
            tx.execute(
                "INSERT OR IGNORE INTO group_credential_groups (group_id, credential_group_id)
                 VALUES (?1, ?2)",
                params![id, credential_group_id],
            )?;
        }
        for agent_id in agent_ids {
            tx.execute(
                "INSERT OR IGNORE INTO group_agents (group_id, agent_id) VALUES (?1, ?2)",
                params![id, agent_id],
            )?;
        }
        for agent_group_id in agent_group_ids {
            tx.execute(
                "INSERT OR IGNORE INTO group_agent_groups (group_id, agent_group_id)
                 VALUES (?1, ?2)",
                params![id, agent_group_id],
            )?;
        }
        for asset_id in asset_ids {
            tx.execute(
                "INSERT OR IGNORE INTO group_assets (group_id, asset_id) VALUES (?1, ?2)",
                params![id, asset_id],
            )?;
        }
        for asset_group_id in asset_group_ids {
            tx.execute(
                "INSERT OR IGNORE INTO group_asset_groups (group_id, asset_group_id)
                 VALUES (?1, ?2)",
                params![id, asset_group_id],
            )?;
        }
        tx.commit()?;

        self.get_group(id)
    }

    fn asset_aligned_item_ids(&self, asset_id: &str) -> Result<Vec<ItemId>, StoreError> {
        let mut statement = self.conn.prepare(
            "SELECT DISTINCT lower(hex(item_id)) FROM credential_assets WHERE asset_id = ?1
             UNION
             SELECT DISTINCT lower(hex(cag.item_id))
             FROM credential_asset_groups cag
             JOIN asset_group_assets aga ON aga.asset_group_id = cag.asset_group_id
             WHERE aga.asset_id = ?1
             ORDER BY 1",
        )?;
        let rows = statement.query_map(params![asset_id], |row| row.get::<_, String>(0))?;
        let mut ids = Vec::new();
        for row in rows {
            if let Ok(id) = ItemId::from_hex(&row?) {
                ids.push(id);
            }
        }
        Ok(ids)
    }

    fn asset_group_aligned_item_ids(
        &self,
        asset_group_id: &str,
    ) -> Result<Vec<ItemId>, StoreError> {
        let mut statement = self.conn.prepare(
            "SELECT DISTINCT lower(hex(ca.item_id))
             FROM credential_assets ca
             JOIN asset_group_assets aga ON aga.asset_id = ca.asset_id
             WHERE aga.asset_group_id = ?1
             UNION
             SELECT DISTINCT lower(hex(item_id))
             FROM credential_asset_groups WHERE asset_group_id = ?1
             ORDER BY 1",
        )?;
        let rows = statement.query_map(params![asset_group_id], |row| row.get::<_, String>(0))?;
        let mut ids = Vec::new();
        for row in rows {
            if let Ok(id) = ItemId::from_hex(&row?) {
                ids.push(id);
            }
        }
        Ok(ids)
    }

    pub fn add_graft_scope(
        &self,
        group_id: &str,
        item_id: &ItemId,
        target_kind: &str,
        target_id: &str,
        agent_id: Option<&str>,
        agent_group_id: Option<&str>,
    ) -> Result<(), StoreError> {
        self.get_group(group_id)?;
        let exists: Option<i64> = self
            .conn
            .query_row(
                "SELECT 1 FROM items WHERE id = ?1",
                params![&item_id.0[..]],
                |row| row.get(0),
            )
            .optional()?;
        if exists.is_none() {
            return Err(StoreError::NotFound);
        }
        match target_kind {
            "asset" => {
                self.get_asset(target_id)?;
            }
            "assetgroup" => {
                self.get_asset_group(target_id)?;
            }
            _ => return Err(StoreError::NotFound),
        }
        if let Some(agent_id) = agent_id {
            self.get_agent(agent_id)?;
            self.conn.execute(
                "INSERT OR REPLACE INTO graft_agent_scopes
                 (group_id, item_id, agent_id, target_kind, target_id, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    group_id,
                    &item_id.0[..],
                    agent_id,
                    target_kind,
                    target_id,
                    now_rfc3339()?
                ],
            )?;
            return Ok(());
        }
        if let Some(agent_group_id) = agent_group_id {
            self.get_agent_group(agent_group_id)?;
            self.conn.execute(
                "INSERT OR REPLACE INTO graft_agent_group_scopes
                 (group_id, item_id, agent_group_id, target_kind, target_id, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    group_id,
                    &item_id.0[..],
                    agent_group_id,
                    target_kind,
                    target_id,
                    now_rfc3339()?
                ],
            )?;
            return Ok(());
        }
        self.conn.execute(
            "INSERT OR REPLACE INTO graft_scopes
             (group_id, item_id, target_kind, target_id, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                group_id,
                &item_id.0[..],
                target_kind,
                target_id,
                now_rfc3339()?
            ],
        )?;
        Ok(())
    }

    /// Hide one inventory entity from this policy without changing its
    /// inventory membership. This is how an inherited agent, credential,
    /// credential group, asset, or asset group can be removed when its parent
    /// group link belongs to another policy.
    pub fn exclude_graft_member(
        &self,
        group_id: &str,
        kind: &str,
        entity_id: &str,
    ) -> Result<u32, StoreError> {
        let group = self.get_group(group_id)?;
        let entity_id = entity_id.to_ascii_lowercase();
        match kind {
            "agent" => {
                self.get_agent(&entity_id)?;
            }
            "agentgroup" => {
                self.get_agent_group(&entity_id)?;
            }
            "credential" => {
                ItemId::from_hex(&entity_id).map_err(|_| StoreError::NotFound)?;
            }
            "credentialgroup" => {
                self.get_credential_group(&entity_id)?;
            }
            "asset" => {
                self.get_asset(&entity_id)?;
            }
            "assetgroup" => {
                self.get_asset_group(&entity_id)?;
            }
            _ => return Err(StoreError::NotFound),
        }
        self.conn.execute(
            "INSERT OR IGNORE INTO graft_exclusions (group_id, kind, entity_id, created_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![group_id, kind, entity_id, now_rfc3339()?],
        )?;
        let affected_agents = group.agent_ids;
        let affected_items: Vec<ItemId> = group
            .item_ids
            .iter()
            .filter_map(|hex| ItemId::from_hex(hex).ok())
            .collect();
        let mut revoked = 0u32;
        for agent_id in &affected_agents {
            for item in &affected_items {
                if self.agent_group_item_allowed(agent_id, item)? {
                    continue;
                }
                revoked += self.conn.execute(
                    "DELETE FROM policies
                     WHERE agent_id = ?1 AND item_id = ?2 AND mode = 'grant'",
                    params![agent_id, &item.0[..]],
                )? as u32;
            }
        }
        Ok(revoked)
    }

    /// Clear a policy-local exclusion. Used when the item is put back into the
    /// same Graft from the inventory.
    pub fn clear_graft_exclusion(
        &self,
        group_id: &str,
        kind: &str,
        entity_id: &str,
    ) -> Result<bool, StoreError> {
        let changed = self.conn.execute(
            "DELETE FROM graft_exclusions
             WHERE group_id = ?1 AND kind = ?2 AND entity_id = ?3",
            params![group_id, kind, entity_id.to_ascii_lowercase()],
        )?;
        Ok(changed > 0)
    }

    /// Remove one direct reference from an access group without touching the
    /// inventory object. This is the only removal Graft performs: the object
    /// stays in inventory and can be added to another policy at any time.
    /// Group-derived grant rows are revoked when no other group path remains.
    pub fn unlink_group_member(
        &self,
        group_id: &str,
        kind: &str,
        entity_id: &str,
    ) -> Result<(bool, u32), StoreError> {
        let group = self.get_group(group_id)?;
        match kind {
            "credential" => {
                if let Ok(item) = ItemId::from_hex(entity_id) {
                    self.conn.execute(
                        "DELETE FROM graft_scopes WHERE group_id = ?1 AND item_id = ?2",
                        params![group_id, &item.0[..]],
                    )?;
                    self.conn.execute(
                        "DELETE FROM graft_agent_scopes WHERE group_id = ?1 AND item_id = ?2",
                        params![group_id, &item.0[..]],
                    )?;
                    self.conn.execute(
                        "DELETE FROM graft_agent_group_scopes WHERE group_id = ?1 AND item_id = ?2",
                        params![group_id, &item.0[..]],
                    )?;
                }
            }
            "credentialgroup" => {
                self.conn.execute(
                    "DELETE FROM graft_scopes
                     WHERE group_id = ?1 AND item_id IN (
                       SELECT item_id FROM credential_group_items WHERE credential_group_id = ?2
                     )",
                    params![group_id, entity_id],
                )?;
                self.conn.execute(
                    "DELETE FROM graft_agent_scopes
                     WHERE group_id = ?1 AND item_id IN (
                       SELECT item_id FROM credential_group_items WHERE credential_group_id = ?2
                     )",
                    params![group_id, entity_id],
                )?;
                self.conn.execute(
                    "DELETE FROM graft_agent_group_scopes
                     WHERE group_id = ?1 AND item_id IN (
                       SELECT item_id FROM credential_group_items WHERE credential_group_id = ?2
                     )",
                    params![group_id, entity_id],
                )?;
            }
            "asset" => {
                self.conn.execute(
                    "DELETE FROM graft_scopes
                     WHERE group_id = ?1 AND target_kind = 'asset' AND target_id = ?2",
                    params![group_id, entity_id],
                )?;
                self.conn.execute(
                    "DELETE FROM graft_agent_scopes
                     WHERE group_id = ?1 AND target_kind = 'asset' AND target_id = ?2",
                    params![group_id, entity_id],
                )?;
                self.conn.execute(
                    "DELETE FROM graft_agent_group_scopes
                     WHERE group_id = ?1 AND target_kind = 'asset' AND target_id = ?2",
                    params![group_id, entity_id],
                )?;
            }
            "assetgroup" => {
                self.conn.execute(
                    "DELETE FROM graft_scopes
                     WHERE group_id = ?1 AND target_kind = 'assetgroup' AND target_id = ?2",
                    params![group_id, entity_id],
                )?;
                self.conn.execute(
                    "DELETE FROM graft_agent_scopes
                     WHERE group_id = ?1 AND target_kind = 'assetgroup' AND target_id = ?2",
                    params![group_id, entity_id],
                )?;
                self.conn.execute(
                    "DELETE FROM graft_agent_group_scopes
                     WHERE group_id = ?1 AND target_kind = 'assetgroup' AND target_id = ?2",
                    params![group_id, entity_id],
                )?;
            }
            "agent" => {
                self.conn.execute(
                    "DELETE FROM graft_agent_scopes WHERE group_id = ?1 AND agent_id = ?2",
                    params![group_id, entity_id],
                )?;
            }
            "agentgroup" => {
                self.conn.execute(
                    "DELETE FROM graft_agent_group_scopes
                     WHERE group_id = ?1 AND agent_group_id = ?2",
                    params![group_id, entity_id],
                )?;
            }
            _ => {}
        }
        let (affected_agents, affected_items): (Vec<String>, Vec<ItemId>) = match kind {
            "agent" => (
                vec![entity_id.to_string()],
                self.group_item_ids(group_id)?
                    .iter()
                    .filter_map(|hex| ItemId::from_hex(hex).ok())
                    .collect(),
            ),
            "credential" => (
                group.agent_ids.clone(),
                vec![ItemId::from_hex(entity_id).map_err(|_| StoreError::NotFound)?],
            ),
            "credentialgroup" => (
                group.agent_ids.clone(),
                self.get_credential_group(entity_id)?
                    .item_ids
                    .iter()
                    .filter_map(|hex| ItemId::from_hex(hex).ok())
                    .collect(),
            ),
            "asset" => (
                group.agent_ids.clone(),
                self.asset_aligned_item_ids(entity_id)?,
            ),
            "assetgroup" => (
                group.agent_ids.clone(),
                self.asset_group_aligned_item_ids(entity_id)?,
            ),
            "agentgroup" => (
                self.get_agent_group(entity_id)?.agent_ids,
                self.group_item_ids(group_id)?
                    .iter()
                    .filter_map(|hex| ItemId::from_hex(hex).ok())
                    .collect(),
            ),
            _ => return Err(StoreError::NotFound),
        };
        let changed = match kind {
            "agent" => self.conn.execute(
                "DELETE FROM group_agents WHERE group_id = ?1 AND agent_id = ?2",
                params![group_id, entity_id],
            )?,
            "asset" => {
                let mut direct = 0;
                for item in &affected_items {
                    direct += self.conn.execute(
                        "DELETE FROM group_items WHERE group_id = ?1 AND item_id = ?2",
                        params![group_id, &item.0[..]],
                    )?;
                }
                let asset = self.conn.execute(
                    "DELETE FROM group_assets WHERE group_id = ?1 AND asset_id = ?2",
                    params![group_id, entity_id],
                )?;
                direct + asset
            }
            "assetgroup" => {
                let mut direct = 0;
                for item in &affected_items {
                    direct += self.conn.execute(
                        "DELETE FROM group_items WHERE group_id = ?1 AND item_id = ?2",
                        params![group_id, &item.0[..]],
                    )?;
                }
                let assets = self.conn.execute(
                    "DELETE FROM group_assets
                     WHERE group_id = ?1 AND asset_id IN (
                       SELECT asset_id FROM asset_group_assets WHERE asset_group_id = ?2
                     )",
                    params![group_id, entity_id],
                )?;
                let link = self.conn.execute(
                    "DELETE FROM group_asset_groups
                     WHERE group_id = ?1 AND asset_group_id = ?2",
                    params![group_id, entity_id],
                )?;
                direct + assets + link
            }
            "agentgroup" => {
                let direct = self.conn.execute(
                    "DELETE FROM group_agents
                     WHERE group_id = ?1 AND agent_id IN (
                       SELECT agent_id FROM agent_group_agents WHERE agent_group_id = ?2
                     )",
                    params![group_id, entity_id],
                )?;
                let link = self.conn.execute(
                    "DELETE FROM group_agent_groups
                     WHERE group_id = ?1 AND agent_group_id = ?2",
                    params![group_id, entity_id],
                )?;
                direct + link
            }
            "credentialgroup" => {
                let direct = self.conn.execute(
                    "DELETE FROM group_items
                     WHERE group_id = ?1 AND item_id IN (
                       SELECT item_id FROM credential_group_items WHERE credential_group_id = ?2
                     )",
                    params![group_id, entity_id],
                )?;
                let link = self.conn.execute(
                    "DELETE FROM group_credential_groups
                     WHERE group_id = ?1 AND credential_group_id = ?2",
                    params![group_id, entity_id],
                )?;
                direct + link
            }
            "credential" => {
                let item = ItemId::from_hex(entity_id).map_err(|_| StoreError::NotFound)?;
                self.conn.execute(
                    "DELETE FROM group_items WHERE group_id = ?1 AND item_id = ?2",
                    params![group_id, &item.0[..]],
                )?
            }
            _ => return Err(StoreError::NotFound),
        };
        let mut revoked = 0u32;
        for agent_id in &affected_agents {
            for item in &affected_items {
                if self.agent_group_item_allowed(agent_id, item)? {
                    continue;
                }
                revoked += self.conn.execute(
                    "DELETE FROM policies
                     WHERE agent_id = ?1 AND item_id = ?2 AND mode = 'grant'",
                    params![agent_id, &item.0[..]],
                )? as u32;
            }
        }
        Ok((changed > 0, revoked))
    }

    pub fn create_agent_group(
        &self,
        name: &str,
        description: Option<&str>,
        agent_ids: &[String],
        can_unlock: bool,
    ) -> Result<AgentGroup, StoreError> {
        let name = valid_group_name(name)?;
        for agent_id in agent_ids {
            self.get_agent(agent_id)?;
        }
        let id = random_id_hex()?;
        let now = now_rfc3339()?;
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "INSERT INTO agent_groups (id, name, description, can_unlock, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?5)",
            params![id, name, description, can_unlock, now],
        )
        .map_err(group_error)?;
        for agent_id in agent_ids {
            tx.execute(
                "INSERT OR IGNORE INTO agent_group_agents (agent_group_id, agent_id)
                 VALUES (?1, ?2)",
                params![id, agent_id],
            )?;
        }
        tx.commit()?;
        self.get_agent_group(&id)
    }

    pub fn list_agent_groups(&self) -> Result<Vec<AgentGroup>, StoreError> {
        let mut statement = self
            .conn
            .prepare("SELECT id FROM agent_groups ORDER BY name COLLATE NOCASE, id")?;
        let ids: Vec<String> = statement
            .query_map([], |row| row.get(0))?
            .collect::<Result<Vec<_>, _>>()?;
        ids.iter().map(|id| self.get_agent_group(id)).collect()
    }

    pub fn get_agent_group(&self, id: &str) -> Result<AgentGroup, StoreError> {
        let row: Option<(String, String, Option<String>, bool, String, String)> = self
            .conn
            .query_row(
                "SELECT id, name, description, can_unlock, created_at, updated_at
                 FROM agent_groups WHERE id = ?1",
                params![id],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                    ))
                },
            )
            .optional()?;
        let (id, name, description, can_unlock, created_at, updated_at) =
            row.ok_or(StoreError::NotFound)?;
        Ok(AgentGroup {
            agent_ids: self.agent_group_agent_ids(&id)?,
            id,
            name,
            description,
            can_unlock,
            created_at,
            updated_at,
        })
    }

    pub fn add_agent_to_agent_group(&self, id: &str, agent_id: &str) -> Result<(), StoreError> {
        self.get_agent_group(id)?;
        self.get_agent(agent_id)?;
        self.conn.execute(
            "INSERT OR IGNORE INTO agent_group_agents (agent_group_id, agent_id)
             VALUES (?1, ?2)",
            params![id, agent_id],
        )?;
        Ok(())
    }

    pub fn update_agent_group(
        &self,
        id: &str,
        name: &str,
        description: Option<&str>,
        agent_ids: &[String],
    ) -> Result<AgentGroup, StoreError> {
        let name = valid_group_name(name)?;
        for agent_id in agent_ids {
            self.get_agent(agent_id)?;
        }
        let previous_agents = self.agent_group_agent_ids(id)?;
        let item_ids = self.agent_group_effective_item_ids(id)?;
        let now = now_rfc3339()?;
        let tx = self.conn.unchecked_transaction()?;
        let changed = tx
            .execute(
                "UPDATE agent_groups SET name = ?1, description = ?2, updated_at = ?3
                 WHERE id = ?4",
                params![name, description, now, id],
            )
            .map_err(group_error)?;
        if changed == 0 {
            return Err(StoreError::NotFound);
        }
        tx.execute(
            "DELETE FROM agent_group_agents WHERE agent_group_id = ?1",
            params![id],
        )?;
        for agent_id in agent_ids {
            tx.execute(
                "INSERT OR IGNORE INTO agent_group_agents (agent_group_id, agent_id)
                 VALUES (?1, ?2)",
                params![id, agent_id],
            )?;
        }
        tx.commit()?;
        let removed: Vec<String> = previous_agents
            .into_iter()
            .filter(|agent_id| !agent_ids.contains(agent_id))
            .collect();
        if !removed.is_empty() {
            self.revoke_orphaned_agent_grants(&removed, &item_ids)?;
        }
        self.get_agent_group(id)
    }

    pub fn delete_agent_group(&self, id: &str) -> Result<(), StoreError> {
        let agents = self.agent_group_agent_ids(id)?;
        let item_ids = self.agent_group_effective_item_ids(id)?;
        let changed = self
            .conn
            .execute("DELETE FROM agent_groups WHERE id = ?1", params![id])?;
        if changed == 0 {
            return Err(StoreError::NotFound);
        }
        self.revoke_orphaned_agent_grants(&agents, &item_ids)?;
        Ok(())
    }

    /// Item ids a Graft receives through this agent group. Used to bound
    /// revocation when a member leaves or the group is deleted.
    fn agent_group_effective_item_ids(&self, id: &str) -> Result<Vec<Vec<u8>>, StoreError> {
        let mut statement = self.conn.prepare(
            "SELECT DISTINCT gei.item_id
             FROM group_agent_groups gag
             JOIN group_effective_items gei ON gei.group_id = gag.group_id
             WHERE gag.agent_group_id = ?1
             ORDER BY gei.item_id",
        )?;
        let rows = statement.query_map(params![id], |row| row.get::<_, Vec<u8>>(0))?;
        let mut ids = Vec::new();
        for row in rows {
            ids.push(row?);
        }
        Ok(ids)
    }

    /// Delete grants that no group path covers any more. `set_policy` rows and
    /// applied rows are indistinguishable, so callers pass the exact agent/item
    /// pairs the edited agent group contributed.
    fn revoke_orphaned_agent_grants(
        &self,
        agent_ids: &[String],
        item_ids: &[Vec<u8>],
    ) -> Result<u32, StoreError> {
        let mut revoked = 0;
        for agent_id in agent_ids {
            for item_id in item_ids {
                revoked += self.conn.execute(
                    "DELETE FROM policies
                     WHERE agent_id = ?1 AND item_id = ?2 AND mode = 'grant'
                       AND NOT EXISTS (
                         SELECT 1
                         FROM group_effective_agents gea
                         JOIN group_effective_items gei ON gei.group_id = gea.group_id
                         WHERE gea.agent_id = policies.agent_id
                           AND gei.item_id = policies.item_id
                       )",
                    params![agent_id, item_id],
                )? as u32;
            }
        }
        Ok(revoked)
    }

    fn agent_group_agent_ids(&self, id: &str) -> Result<Vec<String>, StoreError> {
        let mut statement = self.conn.prepare(
            "SELECT agent_id FROM agent_group_agents WHERE agent_group_id = ?1
             ORDER BY agent_id",
        )?;
        let rows = statement.query_map(params![id], |row| row.get::<_, String>(0))?;
        let mut ids = Vec::new();
        for row in rows {
            ids.push(row?);
        }
        Ok(ids)
    }

    pub fn list_groups(&self) -> Result<Vec<Group>, StoreError> {
        let mut statement = self.conn.prepare(
            "SELECT id, name, high_risk, can_unlock, access_mode, created_at, updated_at
             FROM groups ORDER BY name COLLATE NOCASE, id",
        )?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, String>(6)?,
            ))
        })?;
        let mut groups = Vec::new();
        for row in rows {
            let (id, name, high_risk, can_unlock, access_mode, created_at, updated_at) = row?;
            groups.push(Group {
                item_ids: self.group_item_ids(&id)?,
                direct_item_ids: self.group_direct_item_ids(&id)?,
                credential_group_ids: self.group_credential_group_ids(&id)?,
                agent_ids: self.group_agent_ids(&id)?,
                direct_agent_ids: self.group_direct_agent_ids(&id)?,
                agent_group_ids: self.group_agent_group_ids(&id)?,
                group_ref_ids: self.group_ref_ids(&id)?,
                asset_ids: self.group_effective_asset_ids(&id)?,
                direct_asset_ids: self.group_asset_ids(&id)?,
                asset_group_ids: self.group_asset_group_ids(&id)?,
                exclusions: self.group_exclusions(&id)?,
                id,
                name,
                high_risk: high_risk != 0,
                can_unlock: can_unlock != 0,
                access_mode: GroupAccessMode::parse(&access_mode)?,
                created_at,
                updated_at,
            });
        }
        Ok(groups)
    }

    pub fn get_group(&self, id: &str) -> Result<Group, StoreError> {
        let row: Option<(String, String, i64, i64, String, String, String)> = self
            .conn
            .query_row(
                "SELECT id, name, high_risk, can_unlock, access_mode, created_at, updated_at
                 FROM groups WHERE id = ?1",
                params![id],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                        row.get(6)?,
                    ))
                },
            )
            .optional()?;
        let (id, name, high_risk, can_unlock, access_mode, created_at, updated_at) =
            row.ok_or(StoreError::NotFound)?;
        Ok(Group {
            item_ids: self.group_item_ids(&id)?,
            direct_item_ids: self.group_direct_item_ids(&id)?,
            credential_group_ids: self.group_credential_group_ids(&id)?,
            agent_ids: self.group_agent_ids(&id)?,
            direct_agent_ids: self.group_direct_agent_ids(&id)?,
            agent_group_ids: self.group_agent_group_ids(&id)?,
            group_ref_ids: self.group_ref_ids(&id)?,
            asset_ids: self.group_effective_asset_ids(&id)?,
            direct_asset_ids: self.group_asset_ids(&id)?,
            asset_group_ids: self.group_asset_group_ids(&id)?,
            exclusions: self.group_exclusions(&id)?,
            id,
            name,
            high_risk: high_risk != 0,
            can_unlock: can_unlock != 0,
            access_mode: GroupAccessMode::parse(&access_mode)?,
            created_at,
            updated_at,
        })
    }

    pub fn list_graft_layouts(&self) -> Result<Vec<GroupLayoutEntry>, StoreError> {
        let mut statement = self.conn.prepare(
            "SELECT group_id, node_kind, node_id, parent_kind, parent_id, position
             FROM graft_layout ORDER BY group_id, position, node_kind, node_id",
        )?;
        let rows = statement.query_map([], |row| {
            Ok(GroupLayoutEntry {
                group_id: row.get(0)?,
                node_kind: row.get(1)?,
                node_id: row.get(2)?,
                parent_kind: row.get(3)?,
                parent_id: row.get(4)?,
                position: row.get(5)?,
            })
        })?;
        let mut entries = Vec::new();
        for row in rows {
            entries.push(row?);
        }
        Ok(entries)
    }

    pub fn get_graft_layout(&self, group_id: &str) -> Result<Vec<GroupLayoutEntry>, StoreError> {
        self.get_group(group_id)?;
        let mut statement = self.conn.prepare(
            "SELECT group_id, node_kind, node_id, parent_kind, parent_id, position
             FROM graft_layout WHERE group_id = ?1 ORDER BY position, node_kind, node_id",
        )?;
        let rows = statement.query_map(params![group_id], |row| {
            Ok(GroupLayoutEntry {
                group_id: row.get(0)?,
                node_kind: row.get(1)?,
                node_id: row.get(2)?,
                parent_kind: row.get(3)?,
                parent_id: row.get(4)?,
                position: row.get(5)?,
            })
        })?;
        let mut entries = Vec::new();
        for row in rows {
            entries.push(row?);
        }
        Ok(entries)
    }

    pub fn set_graft_layout(
        &self,
        group_id: &str,
        entries: &[GroupLayoutInput],
    ) -> Result<(), StoreError> {
        self.get_group(group_id)?;
        let transaction = self.conn.unchecked_transaction()?;
        transaction.execute(
            "DELETE FROM graft_layout WHERE group_id = ?1",
            params![group_id],
        )?;
        let now = now_rfc3339()?;
        for entry in entries {
            transaction.execute(
                "INSERT OR REPLACE INTO graft_layout
                 (group_id, node_kind, node_id, parent_kind, parent_id, position, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    group_id,
                    entry.node_kind,
                    entry.node_id,
                    entry.parent_kind,
                    entry.parent_id,
                    entry.position,
                    now
                ],
            )?;
        }
        transaction.commit()?;
        Ok(())
    }

    pub fn list_graft_orders(&self) -> Result<Vec<(String, serde_json::Value)>, StoreError> {
        let mut statement = self
            .conn
            .prepare("SELECT group_id, order_json FROM graft_order ORDER BY group_id")?;
        let rows = statement.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        let mut orders = Vec::new();
        for row in rows {
            let (group_id, order_json) = row?;
            orders.push((group_id, serde_json::from_str(&order_json)?));
        }
        Ok(orders)
    }

    pub fn set_graft_order(
        &self,
        group_id: &str,
        order: &serde_json::Value,
    ) -> Result<(), StoreError> {
        self.get_group(group_id)?;
        self.conn.execute(
            "INSERT OR REPLACE INTO graft_order (group_id, order_json, updated_at)
             VALUES (?1, ?2, ?3)",
            params![group_id, serde_json::to_string(order)?, now_rfc3339()?],
        )?;
        Ok(())
    }

    pub fn delete_group(&self, id: &str) -> Result<(), StoreError> {
        let group = self.get_group(id)?;
        let agent_ids = group.agent_ids.clone();
        let item_ids: Vec<ItemId> = group
            .item_ids
            .iter()
            .filter_map(|hex| ItemId::from_hex(hex).ok())
            .collect();
        let changed = self
            .conn
            .execute("DELETE FROM groups WHERE id = ?1", params![id])?;
        if changed == 0 {
            return Err(StoreError::NotFound);
        }
        for agent_id in &agent_ids {
            for item in &item_ids {
                if self.agent_group_item_allowed(agent_id, item)? {
                    continue;
                }
                self.conn.execute(
                    "DELETE FROM policies
                     WHERE agent_id = ?1 AND item_id = ?2 AND mode = 'grant'",
                    params![agent_id, &item.0[..]],
                )?;
            }
        }
        Ok(())
    }

    /// Enable or disable agent unlock for a group and issue ML-KEM-768 wraps
    /// to every active member that has a KEM public key. The group key is
    /// sealed under the vault key; only its per-agent wraps are usable while
    /// the vault is locked.
    pub fn set_group_unlock(
        &self,
        vault: &VaultKey,
        group_id: &str,
        enabled: bool,
    ) -> Result<u32, StoreError> {
        let group = self.get_group(group_id)?;
        if !enabled {
            self.conn.execute(
                "DELETE FROM group_unlock_keys WHERE group_id = ?1",
                params![group_id],
            )?;
            self.conn.execute(
                "DELETE FROM group_unlock_vault WHERE group_id = ?1",
                params![group_id],
            )?;
            self.conn.execute(
                "DELETE FROM group_agent_wraps WHERE group_id = ?1",
                params![group_id],
            )?;
            self.conn.execute(
                "UPDATE groups SET can_unlock = 0, updated_at = ?1 WHERE id = ?2",
                params![now_rfc3339()?, group_id],
            )?;
            return Ok(0);
        }

        let key_aad = format!("lotus-bearer:group-unlock-key:v1:{group_id}");
        let existing: Option<(Vec<u8>, Vec<u8>)> = self
            .conn
            .query_row(
                "SELECT key_nonce, key_cipher FROM group_unlock_keys WHERE group_id = ?1",
                params![group_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let group_key: [u8; aead::KEY_LEN] = if let Some((nonce, ciphertext)) = existing {
            let nonce: [u8; aead::NONCE_LEN] = nonce
                .try_into()
                .map_err(|_| StoreError::Corrupt("group key nonce"))?;
            let plaintext = open_secret(
                vault,
                key_aad.as_bytes(),
                &crate::envelope::AeadEnvelope { nonce, ciphertext },
            )
            .map_err(StoreError::Core)?;
            plaintext
                .try_into()
                .map_err(|_| StoreError::Corrupt("group key length"))?
        } else {
            let mut key = [0u8; aead::KEY_LEN];
            getrandom::fill(&mut key).map_err(|_| StoreError::Core(Error::Randomness))?;
            let sealed = seal_secret(vault, key_aad.as_bytes(), &key).map_err(StoreError::Core)?;
            self.conn.execute(
                "INSERT INTO group_unlock_keys (group_id, key_nonce, key_cipher, created_at)
                 VALUES (?1, ?2, ?3, ?4)",
                params![
                    group_id,
                    sealed.nonce.as_slice(),
                    sealed.ciphertext,
                    now_rfc3339()?
                ],
            )?;
            key
        };

        let mut nonce = [0u8; aead::NONCE_LEN];
        getrandom::fill(&mut nonce).map_err(|_| StoreError::Core(Error::Randomness))?;
        let vault_aad = format!("lotus-bearer:group-unlock-vault:v1:{group_id}");
        let vault_cipher = aead::seal(&group_key, &nonce, vault_aad.as_bytes(), vault.expose())
            .map_err(StoreError::Core)?;
        self.conn.execute(
            "INSERT OR REPLACE INTO group_unlock_vault (group_id, nonce, ciphertext, created_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![group_id, nonce.as_slice(), vault_cipher, now_rfc3339()?],
        )?;

        self.conn.execute(
            "DELETE FROM group_agent_wraps WHERE group_id = ?1",
            params![group_id],
        )?;
        let mut wrapped = 0u32;
        for agent_id in &group.agent_ids {
            let agent = self.get_agent(agent_id)?;
            if agent.status != AgentStatus::Active {
                continue;
            }
            let Some(kem_public_key) = agent.kem_public_key.as_deref() else {
                continue;
            };
            let (kem_ciphertext, shared) =
                kem::encapsulate(kem_public_key).map_err(StoreError::Core)?;
            let mut wrap_nonce = [0u8; aead::NONCE_LEN];
            getrandom::fill(&mut wrap_nonce).map_err(|_| StoreError::Core(Error::Randomness))?;
            let wrap_aad = format!("lotus-bearer:group-agent-wrap:v1:{group_id}:{agent_id}");
            let ciphertext = aead::seal(&shared[..], &wrap_nonce, wrap_aad.as_bytes(), &group_key)
                .map_err(StoreError::Core)?;
            self.conn.execute(
                "INSERT INTO group_agent_wraps
                 (group_id, agent_id, kem_ciphertext, nonce, ciphertext, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    group_id,
                    agent_id,
                    hex::decode(kem_ciphertext)
                        .map_err(|_| StoreError::Corrupt("kem ciphertext"))?,
                    wrap_nonce.as_slice(),
                    ciphertext,
                    now_rfc3339()?
                ],
            )?;
            wrapped += 1;
        }
        self.conn.execute(
            "UPDATE groups SET can_unlock = 1, updated_at = ?1 WHERE id = ?2",
            params![now_rfc3339()?, group_id],
        )?;
        Ok(wrapped)
    }

    /// Enable or disable vault unlock for an inventory agent group and issue
    /// ML-KEM-768 wraps to every active member that has a KEM public key. The
    /// group key is sealed under the vault key; only its per-agent wraps are
    /// usable while the vault is locked.
    pub fn set_agent_group_unlock(
        &self,
        vault: &VaultKey,
        agent_group_id: &str,
        enabled: bool,
    ) -> Result<u32, StoreError> {
        if !enabled {
            self.clear_agent_group_unlock(agent_group_id)?;
            return Ok(0);
        }
        let group = self.get_agent_group(agent_group_id)?;
        let key_aad = format!("lotus-bearer:agent-group-unlock-key:v1:{agent_group_id}");
        let existing: Option<(Vec<u8>, Vec<u8>)> = self
            .conn
            .query_row(
                "SELECT key_nonce, key_cipher FROM agent_group_unlock_keys
                 WHERE agent_group_id = ?1",
                params![agent_group_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let group_key: [u8; aead::KEY_LEN] = if let Some((nonce, ciphertext)) = existing {
            let nonce: [u8; aead::NONCE_LEN] = nonce
                .try_into()
                .map_err(|_| StoreError::Corrupt("agent group key nonce"))?;
            let plaintext = open_secret(
                vault,
                key_aad.as_bytes(),
                &crate::envelope::AeadEnvelope { nonce, ciphertext },
            )
            .map_err(StoreError::Core)?;
            plaintext
                .try_into()
                .map_err(|_| StoreError::Corrupt("agent group key length"))?
        } else {
            let mut key = [0u8; aead::KEY_LEN];
            getrandom::fill(&mut key).map_err(|_| StoreError::Core(Error::Randomness))?;
            let sealed = seal_secret(vault, key_aad.as_bytes(), &key).map_err(StoreError::Core)?;
            self.conn.execute(
                "INSERT INTO agent_group_unlock_keys
                 (agent_group_id, key_nonce, key_cipher, created_at)
                 VALUES (?1, ?2, ?3, ?4)",
                params![
                    agent_group_id,
                    sealed.nonce.as_slice(),
                    sealed.ciphertext,
                    now_rfc3339()?
                ],
            )?;
            key
        };

        let mut nonce = [0u8; aead::NONCE_LEN];
        getrandom::fill(&mut nonce).map_err(|_| StoreError::Core(Error::Randomness))?;
        let vault_aad = format!("lotus-bearer:agent-group-unlock-vault:v1:{agent_group_id}");
        let vault_cipher = aead::seal(&group_key, &nonce, vault_aad.as_bytes(), vault.expose())
            .map_err(StoreError::Core)?;
        self.conn.execute(
            "INSERT OR REPLACE INTO agent_group_unlock_vault
             (agent_group_id, nonce, ciphertext, created_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                agent_group_id,
                nonce.as_slice(),
                vault_cipher,
                now_rfc3339()?
            ],
        )?;

        self.conn.execute(
            "DELETE FROM agent_group_unlock_wraps WHERE agent_group_id = ?1",
            params![agent_group_id],
        )?;
        let mut wrapped = 0u32;
        for agent_id in &group.agent_ids {
            let agent = self.get_agent(agent_id)?;
            if agent.status != AgentStatus::Active {
                continue;
            }
            let Some(kem_public_key) = agent.kem_public_key.as_deref() else {
                continue;
            };
            let (kem_ciphertext, shared) =
                kem::encapsulate(kem_public_key).map_err(StoreError::Core)?;
            let mut wrap_nonce = [0u8; aead::NONCE_LEN];
            getrandom::fill(&mut wrap_nonce).map_err(|_| StoreError::Core(Error::Randomness))?;
            let wrap_aad =
                format!("lotus-bearer:agent-group-agent-wrap:v1:{agent_group_id}:{agent_id}");
            let ciphertext = aead::seal(&shared[..], &wrap_nonce, wrap_aad.as_bytes(), &group_key)
                .map_err(StoreError::Core)?;
            self.conn.execute(
                "INSERT INTO agent_group_unlock_wraps
                 (agent_group_id, agent_id, kem_ciphertext, nonce, ciphertext, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    agent_group_id,
                    agent_id,
                    hex::decode(kem_ciphertext)
                        .map_err(|_| StoreError::Corrupt("kem ciphertext"))?,
                    wrap_nonce.as_slice(),
                    ciphertext,
                    now_rfc3339()?
                ],
            )?;
            wrapped += 1;
        }
        self.conn.execute(
            "UPDATE agent_groups SET can_unlock = 1, updated_at = ?1 WHERE id = ?2",
            params![now_rfc3339()?, agent_group_id],
        )?;
        Ok(wrapped)
    }

    /// Clear an agent group's unlock key, vault wrap, member wraps and flag.
    pub fn clear_agent_group_unlock(&self, agent_group_id: &str) -> Result<(), StoreError> {
        self.conn.execute(
            "DELETE FROM agent_group_unlock_keys WHERE agent_group_id = ?1",
            params![agent_group_id],
        )?;
        self.conn.execute(
            "DELETE FROM agent_group_unlock_vault WHERE agent_group_id = ?1",
            params![agent_group_id],
        )?;
        self.conn.execute(
            "DELETE FROM agent_group_unlock_wraps WHERE agent_group_id = ?1",
            params![agent_group_id],
        )?;
        self.conn.execute(
            "UPDATE agent_groups SET can_unlock = 0, updated_at = ?1 WHERE id = ?2",
            params![now_rfc3339()?, agent_group_id],
        )?;
        Ok(())
    }

    /// Remove the direct agent unlock key, vault wrap and ML-KEM wrap. The
    /// group wraps are separate and are not touched.
    pub fn clear_agent_unlock(&self, agent_id: &str) -> Result<(), StoreError> {
        self.conn.execute(
            "DELETE FROM agent_unlock_keys WHERE agent_id = ?1",
            params![agent_id],
        )?;
        self.conn.execute(
            "DELETE FROM agent_unlock_vault WHERE agent_id = ?1",
            params![agent_id],
        )?;
        self.conn.execute(
            "DELETE FROM agent_unlock_wraps WHERE agent_id = ?1",
            params![agent_id],
        )?;
        Ok(())
    }

    /// Enable or disable direct agent unlock and issue one ML-KEM-768 wrap for
    /// this agent. This is the per-agent analogue of `set_group_unlock`: the
    /// agent key is sealed under the vault key, the vault key is sealed under
    /// the agent key, and the agent key is wrapped to the agent's KEM key.
    pub fn set_agent_unlock(
        &self,
        vault: &VaultKey,
        agent_id: &str,
        enabled: bool,
    ) -> Result<bool, StoreError> {
        if !enabled {
            self.clear_agent_unlock(agent_id)?;
            return Ok(false);
        }

        let agent = self.get_agent(agent_id)?;
        if agent.status != AgentStatus::Active {
            return Err(StoreError::Conflict);
        }
        let Some(kem_public_key) = agent.kem_public_key.as_deref() else {
            return Err(StoreError::Conflict);
        };

        let key_aad = format!("lotus-bearer:agent-unlock-key:v1:{agent_id}");
        let existing: Option<(Vec<u8>, Vec<u8>)> = self
            .conn
            .query_row(
                "SELECT key_nonce, key_cipher FROM agent_unlock_keys WHERE agent_id = ?1",
                params![agent_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let agent_key: [u8; aead::KEY_LEN] = if let Some((nonce, ciphertext)) = existing {
            let nonce: [u8; aead::NONCE_LEN] = nonce
                .try_into()
                .map_err(|_| StoreError::Corrupt("agent unlock key nonce"))?;
            let plaintext = open_secret(
                vault,
                key_aad.as_bytes(),
                &crate::envelope::AeadEnvelope { nonce, ciphertext },
            )
            .map_err(StoreError::Core)?;
            plaintext
                .try_into()
                .map_err(|_| StoreError::Corrupt("agent unlock key length"))?
        } else {
            let mut key = [0u8; aead::KEY_LEN];
            getrandom::fill(&mut key).map_err(|_| StoreError::Core(Error::Randomness))?;
            let sealed = seal_secret(vault, key_aad.as_bytes(), &key).map_err(StoreError::Core)?;
            self.conn.execute(
                "INSERT INTO agent_unlock_keys (agent_id, key_nonce, key_cipher, created_at)
                 VALUES (?1, ?2, ?3, ?4)",
                params![
                    agent_id,
                    sealed.nonce.as_slice(),
                    sealed.ciphertext,
                    now_rfc3339()?
                ],
            )?;
            key
        };

        let mut vault_nonce = [0u8; aead::NONCE_LEN];
        getrandom::fill(&mut vault_nonce).map_err(|_| StoreError::Core(Error::Randomness))?;
        let vault_aad = format!("lotus-bearer:agent-unlock-vault:v1:{agent_id}");
        let vault_cipher = aead::seal(
            &agent_key,
            &vault_nonce,
            vault_aad.as_bytes(),
            vault.expose(),
        )
        .map_err(StoreError::Core)?;
        self.conn.execute(
            "INSERT OR REPLACE INTO agent_unlock_vault (agent_id, nonce, ciphertext, created_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                agent_id,
                vault_nonce.as_slice(),
                vault_cipher,
                now_rfc3339()?
            ],
        )?;

        let (kem_ciphertext, shared) =
            kem::encapsulate(kem_public_key).map_err(StoreError::Core)?;
        let mut wrap_nonce = [0u8; aead::NONCE_LEN];
        getrandom::fill(&mut wrap_nonce).map_err(|_| StoreError::Core(Error::Randomness))?;
        let wrap_aad = format!("lotus-bearer:agent-unlock-wrap:v1:{agent_id}");
        let ciphertext = aead::seal(&shared[..], &wrap_nonce, wrap_aad.as_bytes(), &agent_key)
            .map_err(StoreError::Core)?;
        self.conn.execute(
            "INSERT OR REPLACE INTO agent_unlock_wraps
             (agent_id, kem_ciphertext, nonce, ciphertext, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                agent_id,
                hex::decode(kem_ciphertext)
                    .map_err(|_| StoreError::Corrupt("agent kem ciphertext"))?,
                wrap_nonce.as_slice(),
                ciphertext,
                now_rfc3339()?
            ],
        )?;
        Ok(true)
    }

    pub fn agent_direct_unlock_wrap(
        &self,
        agent_id: &str,
    ) -> Result<Option<AgentDirectUnlockWrap>, StoreError> {
        self.conn
            .query_row(
                "SELECT kem_ciphertext, nonce, ciphertext FROM agent_unlock_wraps
                 WHERE agent_id = ?1",
                params![agent_id],
                |row| {
                    Ok(AgentDirectUnlockWrap {
                        kem_ciphertext: row.get(0)?,
                        nonce: row.get(1)?,
                        ciphertext: row.get(2)?,
                    })
                },
            )
            .optional()
            .map_err(StoreError::from)
    }

    pub fn open_agent_vault(
        &self,
        agent_id: &str,
        agent_key: &[u8],
    ) -> Result<VaultKey, StoreError> {
        let (nonce, ciphertext): (Vec<u8>, Vec<u8>) = self
            .conn
            .query_row(
                "SELECT nonce, ciphertext FROM agent_unlock_vault WHERE agent_id = ?1",
                params![agent_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?
            .ok_or(StoreError::NotFound)?;
        let nonce: [u8; aead::NONCE_LEN] = nonce
            .try_into()
            .map_err(|_| StoreError::Corrupt("agent vault nonce"))?;
        let aad = format!("lotus-bearer:agent-unlock-vault:v1:{agent_id}");
        let plaintext =
            aead::open(agent_key, &nonce, aad.as_bytes(), &ciphertext).map_err(StoreError::Core)?;
        VaultKey::from_slice(&plaintext).map_err(StoreError::Core)
    }

    pub fn list_agent_unlock_wraps(
        &self,
        agent_id: &str,
    ) -> Result<Vec<AgentUnlockWrap>, StoreError> {
        let mut statement = self.conn.prepare(
            "SELECT g.id, g.name, w.kem_ciphertext, w.nonce, w.ciphertext
             FROM group_agent_wraps w
             JOIN groups g ON g.id = w.group_id
             JOIN group_effective_agents gea
               ON gea.group_id = w.group_id AND gea.agent_id = w.agent_id
             WHERE w.agent_id = ?1 AND g.can_unlock = 1
             ORDER BY g.name COLLATE NOCASE, g.id",
        )?;
        let rows = statement.query_map(params![agent_id], |row| {
            Ok(AgentUnlockWrap {
                group_id: row.get(0)?,
                group_name: row.get(1)?,
                kem_ciphertext: row.get(2)?,
                nonce: row.get(3)?,
                ciphertext: row.get(4)?,
            })
        })?;
        let mut wraps = Vec::new();
        for row in rows {
            wraps.push(row?);
        }
        Ok(wraps)
    }

    pub fn list_agent_group_unlock_wraps(
        &self,
        agent_id: &str,
    ) -> Result<Vec<AgentUnlockWrap>, StoreError> {
        let mut statement = self.conn.prepare(
            "SELECT ag.id, ag.name, w.kem_ciphertext, w.nonce, w.ciphertext
             FROM agent_group_unlock_wraps w
             JOIN agent_groups ag ON ag.id = w.agent_group_id
             JOIN agent_group_agents aga
               ON aga.agent_group_id = w.agent_group_id AND aga.agent_id = w.agent_id
             WHERE w.agent_id = ?1 AND ag.can_unlock = 1
             ORDER BY ag.name COLLATE NOCASE, ag.id",
        )?;
        let rows = statement.query_map(params![agent_id], |row| {
            Ok(AgentUnlockWrap {
                group_id: row.get(0)?,
                group_name: row.get(1)?,
                kem_ciphertext: row.get(2)?,
                nonce: row.get(3)?,
                ciphertext: row.get(4)?,
            })
        })?;
        let mut wraps = Vec::new();
        for row in rows {
            wraps.push(row?);
        }
        Ok(wraps)
    }

    pub fn open_group_vault(
        &self,
        group_id: &str,
        group_key: &[u8],
    ) -> Result<VaultKey, StoreError> {
        let (nonce, ciphertext): (Vec<u8>, Vec<u8>) = self
            .conn
            .query_row(
                "SELECT nonce, ciphertext FROM group_unlock_vault WHERE group_id = ?1",
                params![group_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?
            .ok_or(StoreError::NotFound)?;
        let nonce: [u8; aead::NONCE_LEN] = nonce
            .try_into()
            .map_err(|_| StoreError::Corrupt("group vault nonce"))?;
        let aad = format!("lotus-bearer:group-unlock-vault:v1:{group_id}");
        let plaintext =
            aead::open(group_key, &nonce, aad.as_bytes(), &ciphertext).map_err(StoreError::Core)?;
        VaultKey::from_slice(&plaintext).map_err(StoreError::Core)
    }

    pub fn open_agent_group_vault(
        &self,
        agent_group_id: &str,
        group_key: &[u8],
    ) -> Result<VaultKey, StoreError> {
        let (nonce, ciphertext): (Vec<u8>, Vec<u8>) = self
            .conn
            .query_row(
                "SELECT nonce, ciphertext FROM agent_group_unlock_vault
                 WHERE agent_group_id = ?1",
                params![agent_group_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?
            .ok_or(StoreError::NotFound)?;
        let nonce: [u8; aead::NONCE_LEN] = nonce
            .try_into()
            .map_err(|_| StoreError::Corrupt("agent group vault nonce"))?;
        let aad = format!("lotus-bearer:agent-group-unlock-vault:v1:{agent_group_id}");
        let plaintext =
            aead::open(group_key, &nonce, aad.as_bytes(), &ciphertext).map_err(StoreError::Core)?;
        VaultKey::from_slice(&plaintext).map_err(StoreError::Core)
    }

    fn group_direct_item_ids(&self, id: &str) -> Result<Vec<String>, StoreError> {
        let mut statement = self.conn.prepare(
            "SELECT DISTINCT lower(hex(gi.item_id))
             FROM group_items gi
             WHERE gi.group_id = ?1
               AND NOT EXISTS (
                   SELECT 1 FROM graft_exclusions exclusion
                   WHERE exclusion.group_id = ?1
                     AND exclusion.kind = 'credential'
                     AND exclusion.entity_id = lower(hex(gi.item_id))
               )
             ORDER BY gi.item_id",
        )?;
        let rows = statement.query_map(params![id], |row| row.get::<_, String>(0))?;
        let mut ids = Vec::new();
        for row in rows {
            ids.push(row?);
        }
        Ok(ids)
    }

    fn group_item_ids(&self, id: &str) -> Result<Vec<String>, StoreError> {
        let mut statement = self.conn.prepare(
            "SELECT lower(hex(item_id)) FROM group_effective_items WHERE group_id = ?1 ORDER BY item_id",
        )?;
        let rows = statement.query_map(params![id], |row| row.get::<_, String>(0))?;
        let mut ids = Vec::new();
        for row in rows {
            ids.push(row?);
        }
        Ok(ids)
    }

    fn group_agent_ids(&self, id: &str) -> Result<Vec<String>, StoreError> {
        let mut statement = self.conn.prepare(
            "SELECT agent_id FROM group_effective_agents WHERE group_id = ?1 ORDER BY agent_id",
        )?;
        let rows = statement.query_map(params![id], |row| row.get::<_, String>(0))?;
        let mut ids = Vec::new();
        for row in rows {
            ids.push(row?);
        }
        Ok(ids)
    }

    fn group_direct_agent_ids(&self, id: &str) -> Result<Vec<String>, StoreError> {
        let mut statement = self
            .conn
            .prepare("SELECT agent_id FROM group_agents WHERE group_id = ?1 ORDER BY agent_id")?;
        let rows = statement.query_map(params![id], |row| row.get::<_, String>(0))?;
        let mut ids = Vec::new();
        for row in rows {
            ids.push(row?);
        }
        Ok(ids)
    }

    fn group_agent_group_ids(&self, id: &str) -> Result<Vec<String>, StoreError> {
        let mut statement = self.conn.prepare(
            "SELECT agent_group_id FROM group_agent_groups
             WHERE group_id = ?1
               AND NOT EXISTS (
                   SELECT 1 FROM graft_exclusions exclusion
                   WHERE exclusion.group_id = group_agent_groups.group_id
                     AND exclusion.kind = 'agentgroup'
                     AND exclusion.entity_id = group_agent_groups.agent_group_id
               )
             ORDER BY agent_group_id",
        )?;
        let rows = statement.query_map(params![id], |row| row.get::<_, String>(0))?;
        let mut ids = Vec::new();
        for row in rows {
            ids.push(row?);
        }
        Ok(ids)
    }

    pub fn group_ref_ids(&self, id: &str) -> Result<Vec<String>, StoreError> {
        let mut statement = self.conn.prepare(
            "SELECT child_group_id FROM group_refs WHERE parent_group_id = ?1
             ORDER BY child_group_id",
        )?;
        let rows = statement.query_map(params![id], |row| row.get::<_, String>(0))?;
        let mut ids = Vec::new();
        for row in rows {
            ids.push(row?);
        }
        Ok(ids)
    }

    pub fn group_exclusions(&self, id: &str) -> Result<Vec<GraftExclusion>, StoreError> {
        let mut statement = self.conn.prepare(
            "SELECT kind, entity_id FROM graft_exclusions
             WHERE group_id = ?1 ORDER BY kind, entity_id",
        )?;
        let rows = statement.query_map(params![id], |row| {
            Ok(GraftExclusion {
                kind: row.get(0)?,
                entity_id: row.get(1)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    pub fn add_group_ref(
        &self,
        parent_group_id: &str,
        child_group_id: &str,
    ) -> Result<(), StoreError> {
        self.get_group(parent_group_id)?;
        self.get_group(child_group_id)?;
        if parent_group_id == child_group_id {
            return Err(StoreError::Conflict);
        }
        let cycle: Option<i64> = self
            .conn
            .query_row(
                "WITH RECURSIVE reach(id) AS (
                    SELECT child_group_id FROM group_refs WHERE parent_group_id = ?1
                    UNION
                    SELECT group_refs.child_group_id
                    FROM group_refs JOIN reach ON group_refs.parent_group_id = reach.id
                 )
                 SELECT 1 FROM reach WHERE id = ?2 LIMIT 1",
                params![child_group_id, parent_group_id],
                |row| row.get(0),
            )
            .optional()?;
        if cycle.is_some() {
            return Err(StoreError::Conflict);
        }
        self.conn.execute(
            "INSERT OR IGNORE INTO group_refs (parent_group_id, child_group_id, created_at)
             VALUES (?1, ?2, ?3)",
            params![parent_group_id, child_group_id, now_rfc3339()?],
        )?;
        Ok(())
    }

    pub fn remove_group_ref(
        &self,
        parent_group_id: &str,
        child_group_id: &str,
    ) -> Result<(bool, u32), StoreError> {
        let parent = self.get_group(parent_group_id)?;
        let affected_agents = parent.agent_ids;
        let affected_items: Vec<ItemId> = parent
            .item_ids
            .iter()
            .filter_map(|hex| ItemId::from_hex(hex).ok())
            .collect();
        let changed = self.conn.execute(
            "DELETE FROM group_refs WHERE parent_group_id = ?1 AND child_group_id = ?2",
            params![parent_group_id, child_group_id],
        )?;
        let mut revoked = 0u32;
        if changed > 0 {
            for agent_id in &affected_agents {
                for item in &affected_items {
                    if self.agent_group_item_allowed(agent_id, item)? {
                        continue;
                    }
                    revoked += self.conn.execute(
                        "DELETE FROM policies
                         WHERE agent_id = ?1 AND item_id = ?2 AND mode = 'grant'",
                        params![agent_id, &item.0[..]],
                    )? as u32;
                }
            }
        }
        Ok((changed > 0, revoked))
    }

    /// Set or replace one agent/item policy. The mode is duplicated in the
    /// clear index and in the encrypted body; reads reject a mismatch.
    #[allow(clippy::too_many_arguments)]
    pub fn set_policy(
        &self,
        vault: &VaultKey,
        agent_id: &str,
        item_id: &ItemId,
        mode: GrantMode,
        high_risk: bool,
        proxy: Option<crate::agent::ProxyPolicy>,
    ) -> Result<Policy, StoreError> {
        let agent = self.get_agent(agent_id)?;
        if agent.status != AgentStatus::Active {
            return Err(StoreError::AgentRevoked);
        }
        let item_exists: Option<i64> = self
            .conn
            .query_row(
                "SELECT 1 FROM items WHERE id = ?1",
                params![&item_id.0[..]],
                |row| row.get(0),
            )
            .optional()?;
        if item_exists.is_none() {
            return Err(StoreError::NotFound);
        }

        let existing: Option<(String, i64)> = self
            .conn
            .query_row(
                "SELECT id, version FROM policies WHERE agent_id = ?1 AND item_id = ?2",
                params![agent_id, &item_id.0[..]],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let (id, version) = match existing {
            Some((id, version)) => {
                let version =
                    u32::try_from(version).map_err(|_| StoreError::Corrupt("policy version"))?;
                (id, version.saturating_add(1))
            }
            None => (random_id_hex()?, 1),
        };

        let body = PolicyBody {
            mode,
            high_risk,
            proxy: proxy.clone(),
        };
        let plaintext = serde_json::to_vec(&body)?;
        let envelope = seal_secret(vault, POLICY_AAD, &plaintext)?;
        let encoded = Envelope::Aead(envelope).encode();
        let now = now_rfc3339()?;

        self.conn.execute(
            "INSERT INTO policies
                (id, agent_id, item_id, mode, high_risk, version, created_at, updated_at, blob)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7, ?8)
             ON CONFLICT(agent_id, item_id) DO UPDATE SET
                mode = excluded.mode,
                high_risk = excluded.high_risk,
                version = excluded.version,
                updated_at = excluded.updated_at,
                blob = excluded.blob",
            params![
                id,
                agent_id,
                &item_id.0[..],
                mode.as_str(),
                i64::from(high_risk),
                i64::from(version),
                now,
                encoded.as_bytes()
            ],
        )?;

        Ok(Policy {
            id,
            agent_id: agent_id.to_owned(),
            item_id: item_id.to_hex(),
            mode,
            high_risk,
            version,
            proxy,
        })
    }

    /// True when the credential reaches the agent through an access group.
    /// A policy row created by `apply_group` looks identical to a direct
    /// grant, so deleting the row would silently remove group access.
    pub fn item_inherited_by_agent_group(
        &self,
        agent_id: &str,
        item_id: &ItemId,
    ) -> Result<bool, StoreError> {
        let found: i64 = self.conn.query_row(
            "SELECT EXISTS(
                 SELECT 1
                 FROM group_effective_agents ga
                 JOIN group_effective_items gi ON gi.group_id = ga.group_id
                 WHERE ga.agent_id = ?1 AND gi.item_id = ?2
             )",
            params![agent_id, &item_id.0[..]],
            |row| row.get(0),
        )?;
        Ok(found != 0)
    }

    /// Remove a direct grant policy. Group-applied policies look identical in
    /// this table, so callers must only offer credentials that are not already
    /// inherited through a group.
    pub fn delete_policy(&self, agent_id: &str, item_id: &ItemId) -> Result<usize, StoreError> {
        let changed = self.conn.execute(
            "DELETE FROM policies WHERE agent_id = ?1 AND item_id = ?2 AND mode = 'grant'",
            params![agent_id, &item_id.0[..]],
        )?;
        Ok(changed)
    }

    pub fn list_policies(&self, vault: &VaultKey) -> Result<Vec<Policy>, StoreError> {
        let mut statement = self.conn.prepare(
            "SELECT id, agent_id, item_id, mode, high_risk, version, blob
             FROM policies ORDER BY agent_id, item_id",
        )?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Vec<u8>>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, i64>(4)?,
                row.get::<_, i64>(5)?,
                row.get::<_, Vec<u8>>(6)?,
            ))
        })?;
        let mut policies = Vec::new();
        for row in rows {
            let (id, agent_id, item_id, mode, high_risk, version, blob) = row?;
            policies.push(policy_from_row(
                vault, id, agent_id, item_id, mode, high_risk, version, blob,
            )?);
        }
        Ok(policies)
    }

    #[allow(clippy::type_complexity)]
    pub fn policy_for(
        &self,
        vault: &VaultKey,
        agent_id: &str,
        item_id: &ItemId,
    ) -> Result<Option<Policy>, StoreError> {
        let row: Option<(String, String, Vec<u8>, String, i64, i64, Vec<u8>)> = self
            .conn
            .query_row(
                "SELECT id, agent_id, item_id, mode, high_risk, version, blob
                 FROM policies WHERE agent_id = ?1 AND item_id = ?2",
                params![agent_id, &item_id.0[..]],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                        row.get(6)?,
                    ))
                },
            )
            .optional()?;
        match row {
            Some((id, agent_id, item_id, mode, high_risk, version, blob)) => Ok(Some(
                policy_from_row(vault, id, agent_id, item_id, mode, high_risk, version, blob)?,
            )),
            None => Ok(None),
        }
    }

    pub fn create_grant(&self, grant: &Grant) -> Result<(), StoreError> {
        let signature =
            hex::decode(&grant.signature).map_err(|_| StoreError::Corrupt("grant signature"))?;
        let item_id = ItemId::from_hex(&grant.item_id)?;
        self.conn.execute(
            "INSERT INTO grants
                (id, agent_id, item_id, mode, ttl_s, uses_left, issued_at, expires_at,
                 status, request_id, signature)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                grant.id,
                grant.agent_id,
                &item_id.0[..],
                grant.mode.as_str(),
                i64::try_from(grant.ttl_s).map_err(|_| StoreError::Corrupt("grant ttl"))?,
                i64::from(grant.uses_left),
                grant.issued_at,
                grant.expires_at,
                grant.status.as_str(),
                grant.request_id,
                signature
            ],
        )?;
        Ok(())
    }

    pub fn list_grants(&self) -> Result<Vec<Grant>, StoreError> {
        let mut statement = self.conn.prepare(
            "SELECT id, agent_id, item_id, mode, ttl_s, uses_left, issued_at,
                    expires_at, status, request_id, signature
             FROM grants ORDER BY issued_at DESC, id",
        )?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Vec<u8>>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, i64>(4)?,
                row.get::<_, i64>(5)?,
                row.get::<_, String>(6)?,
                row.get::<_, String>(7)?,
                row.get::<_, String>(8)?,
                row.get::<_, String>(9)?,
                row.get::<_, Vec<u8>>(10)?,
            ))
        })?;
        let mut grants = Vec::new();
        for row in rows {
            grants.push(grant_from_row(row?)?);
        }
        Ok(grants)
    }

    pub fn get_grant(&self, id: &str) -> Result<Grant, StoreError> {
        let row = self
            .conn
            .query_row(
                "SELECT id, agent_id, item_id, mode, ttl_s, uses_left, issued_at,
                        expires_at, status, request_id, signature
                 FROM grants WHERE id = ?1",
                params![id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, Vec<u8>>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, i64>(4)?,
                        row.get::<_, i64>(5)?,
                        row.get::<_, String>(6)?,
                        row.get::<_, String>(7)?,
                        row.get::<_, String>(8)?,
                        row.get::<_, String>(9)?,
                        row.get::<_, Vec<u8>>(10)?,
                    ))
                },
            )
            .optional()?
            .ok_or(StoreError::NotFound)?;
        grant_from_row(row)
    }

    pub fn set_grant_status(&self, id: &str, status: GrantStatus) -> Result<(), StoreError> {
        let changed = self.conn.execute(
            "UPDATE grants SET status = ?1 WHERE id = ?2",
            params![status.as_str(), id],
        )?;
        if changed == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(())
    }

    /// Consume one use of a grant for a brokered SSH or proxy call. Expired or
    /// inactive grants are refused and marked expired without returning a secret.
    pub fn consume_grant(&mut self, id: &str, now: &str) -> Result<Grant, StoreError> {
        let mut grant = self.get_grant(id)?;
        if grant.status != GrantStatus::Active {
            return Err(StoreError::GrantUnavailable);
        }
        if grant.uses_left == 0 {
            self.set_grant_status(id, GrantStatus::Spent)?;
            return Err(StoreError::GrantUnavailable);
        }
        let expires = OffsetDateTime::parse(&grant.expires_at, &Rfc3339)
            .map_err(|_| StoreError::Corrupt("grant expiry"))?;
        let now =
            OffsetDateTime::parse(now, &Rfc3339).map_err(|_| StoreError::Corrupt("timestamp"))?;
        if now >= expires {
            self.set_grant_status(id, GrantStatus::Expired)?;
            return Err(StoreError::GrantUnavailable);
        }

        let tx = self.conn.transaction()?;
        let changed = tx.execute(
            "UPDATE grants
             SET uses_left = uses_left - 1,
                 status = CASE WHEN uses_left - 1 <= 0 THEN 'spent' ELSE status END
             WHERE id = ?1 AND status = 'active' AND uses_left > 0",
            params![id],
        )?;
        if changed == 0 {
            return Err(StoreError::GrantUnavailable);
        }
        tx.commit()?;

        grant.uses_left -= 1;
        if grant.uses_left == 0 {
            grant.status = GrantStatus::Spent;
        }
        Ok(grant)
    }

    pub fn expire_grant(&self, id: &str, now: &str) -> Result<(), StoreError> {
        self.conn.execute(
            "UPDATE grants SET status = 'expired'
             WHERE id = ?1 AND status IN ('pending', 'active') AND expires_at <= ?2",
            params![id, now],
        )?;
        Ok(())
    }

    pub fn count(&self) -> Result<usize, StoreError> {
        let count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM items", [], |row| row.get(0))?;
        Ok(count as usize)
    }

    /// Run SQLite's integrity check.
    pub fn integrity_check(&self) -> Result<bool, StoreError> {
        let result: String = self
            .conn
            .query_row("PRAGMA integrity_check", [], |row| row.get(0))?;
        Ok(result == "ok")
    }

    /// Fold the WAL back into the main database file.
    pub fn checkpoint(&self) -> Result<(), StoreError> {
        self.conn
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
fn policy_from_row(
    vault: &VaultKey,
    id: String,
    agent_id: String,
    item_id: Vec<u8>,
    mode: String,
    high_risk: i64,
    version: i64,
    blob: Vec<u8>,
) -> Result<Policy, StoreError> {
    let clear_mode = GrantMode::parse(&mode).map_err(|_| StoreError::Corrupt("policy mode"))?;
    let text = std::str::from_utf8(&blob).map_err(|_| StoreError::Corrupt("policy blob"))?;
    let envelope = Envelope::parse(text)?;
    let envelope = match envelope {
        Envelope::Aead(envelope) => envelope,
        _ => return Err(StoreError::Corrupt("wrong policy envelope")),
    };
    let plaintext = open_secret(vault, POLICY_AAD, &envelope)?;
    let body: PolicyBody = serde_json::from_slice(&plaintext)?;
    let clear_high_risk = high_risk != 0;
    if body.mode != clear_mode || body.high_risk != clear_high_risk {
        return Err(StoreError::Corrupt("policy mode mismatch"));
    }
    let item_id: [u8; 16] = item_id
        .try_into()
        .map_err(|_| StoreError::Corrupt("item id"))?;
    let version = u32::try_from(version).map_err(|_| StoreError::Corrupt("policy version"))?;
    Ok(Policy {
        id,
        agent_id,
        item_id: hex::encode(item_id),
        mode: clear_mode,
        high_risk: clear_high_risk,
        version,
        proxy: body.proxy,
    })
}

#[allow(clippy::type_complexity)]
fn grant_from_row(
    row: (
        String,
        String,
        Vec<u8>,
        String,
        i64,
        i64,
        String,
        String,
        String,
        String,
        Vec<u8>,
    ),
) -> Result<Grant, StoreError> {
    let (
        id,
        agent_id,
        item_id,
        mode,
        ttl_s,
        uses_left,
        issued_at,
        expires_at,
        status,
        request_id,
        signature,
    ) = row;
    let item_id: [u8; 16] = item_id
        .try_into()
        .map_err(|_| StoreError::Corrupt("item id"))?;
    Ok(Grant {
        id,
        agent_id,
        item_id: hex::encode(item_id),
        mode: GrantMode::parse(&mode).map_err(|_| StoreError::Corrupt("grant mode"))?,
        ttl_s: u64::try_from(ttl_s).map_err(|_| StoreError::Corrupt("grant ttl"))?,
        uses_left: u32::try_from(uses_left).map_err(|_| StoreError::Corrupt("grant uses"))?,
        issued_at,
        expires_at,
        status: GrantStatus::parse(&status).map_err(|_| StoreError::Corrupt("grant status"))?,
        request_id,
        signature: hex::encode(signature),
    })
}

fn valid_group_name(name: &str) -> Result<&str, StoreError> {
    let name = name.trim();
    if name.is_empty() || name.len() > 128 {
        return Err(StoreError::Corrupt("group name"));
    }
    Ok(name)
}

fn group_error(error: rusqlite::Error) -> StoreError {
    if let rusqlite::Error::SqliteFailure(inner, _) = &error
        && inner.code == rusqlite::ErrorCode::ConstraintViolation
    {
        return StoreError::GroupExists;
    }
    StoreError::Sqlite(error)
}

fn seed_token_hash(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

fn agent_seed_aad(agent_id: &str) -> Vec<u8> {
    [AGENT_SEED_AAD, agent_id.as_bytes()].concat()
}

fn format_rfc3339(value: OffsetDateTime) -> Result<String, StoreError> {
    value
        .replace_nanosecond(0)
        .map_err(|_| StoreError::Corrupt("timestamp"))?
        .format(&Rfc3339)
        .map_err(|_| StoreError::Corrupt("timestamp"))
}

fn random_id_hex() -> Result<String, StoreError> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| StoreError::Core(Error::Randomness))?;
    Ok(hex::encode(bytes))
}

fn valid_asset_name(value: &str) -> Result<String, StoreError> {
    let value = value.trim();
    if value.is_empty() || value.len() > 128 || value.chars().any(char::is_control) {
        return Err(StoreError::InvalidAsset("name"));
    }
    Ok(value.to_owned())
}

fn valid_asset_group_name(value: &str) -> Result<String, StoreError> {
    let value = value.trim();
    if value.is_empty() || value.len() > 128 || value.chars().any(char::is_control) {
        return Err(StoreError::InvalidAsset("group name"));
    }
    Ok(value.to_owned())
}

fn valid_credential_group_name(value: &str) -> Result<String, StoreError> {
    let value = value.trim();
    if value.is_empty() || value.len() > 128 || value.chars().any(char::is_control) {
        return Err(StoreError::InvalidCredentialGroup("name"));
    }
    Ok(value.to_owned())
}

fn credential_group_error(error: rusqlite::Error) -> StoreError {
    if let rusqlite::Error::SqliteFailure(inner, _) = &error
        && inner.code == rusqlite::ErrorCode::ConstraintViolation
    {
        return StoreError::CredentialGroupExists;
    }
    StoreError::Sqlite(error)
}

fn normalize_asset(
    kind: &AssetKind,
    address: &str,
    port: u16,
) -> Result<(String, u16), StoreError> {
    let address = address.trim();
    match kind {
        AssetKind::Host => {
            let address = address.to_ascii_lowercase();
            if address.is_empty() || address.len() > 253 || !valid_asset_host(&address) {
                return Err(StoreError::InvalidAsset("host address"));
            }
            let port = if port == 0 { 22 } else { port };
            Ok((address, port))
        }
        AssetKind::Network => {
            let network: IpNet = if address.contains('/') {
                address
                    .parse()
                    .map_err(|_| StoreError::InvalidAsset("network CIDR"))?
            } else {
                let ip: IpAddr = address
                    .parse()
                    .map_err(|_| StoreError::InvalidAsset("network CIDR"))?;
                let prefix = if ip.is_ipv4() { 32 } else { 128 };
                format!("{ip}/{prefix}")
                    .parse()
                    .map_err(|_| StoreError::InvalidAsset("network CIDR"))?
            };
            Ok((network.to_string(), 0))
        }
        AssetKind::Domain => {
            let address = address.trim().trim_end_matches('.').to_ascii_lowercase();
            let wildcard = address.starts_with("*.");
            let base = if wildcard { &address[2..] } else { &address };
            if base.is_empty() || base.parse::<IpAddr>().is_ok() || !valid_asset_host(base) {
                return Err(StoreError::InvalidAsset("domain"));
            }
            let address = if wildcard {
                format!("*.{base}")
            } else {
                base.to_owned()
            };
            Ok((address, 0))
        }
        AssetKind::Url => {
            let url = Url::parse(address).map_err(|_| StoreError::InvalidAsset("URL address"))?;
            if !matches!(url.scheme(), "http" | "https")
                || !url.username().is_empty()
                || url.password().is_some()
            {
                return Err(StoreError::InvalidAsset("URL address"));
            }
            Ok((url.to_string(), 0))
        }
    }
}

fn valid_asset_host(value: &str) -> bool {
    if value.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    if value.starts_with('-') || value.ends_with('-') || value.contains("..") {
        return false;
    }
    value.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    })
}

fn asset_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Asset> {
    let kind_raw: String = row.get(2)?;
    let kind = match kind_raw.as_str() {
        "host" => AssetKind::Host,
        "network" => AssetKind::Network,
        "domain" => AssetKind::Domain,
        "url" => AssetKind::Url,
        _ => return Err(rusqlite::Error::InvalidColumnType(2, kind_raw, Type::Text)),
    };
    let port: i64 = row.get(4)?;
    let port = u16::try_from(port)
        .map_err(|_| rusqlite::Error::InvalidColumnType(4, "port".into(), Type::Integer))?;
    Ok(Asset {
        id: row.get(0)?,
        name: row.get(1)?,
        kind,
        address: row.get(3)?,
        port,
        allow_private: row.get::<_, i64>(5)? != 0,
        notes: row.get(6)?,
        created_at: row.get(7)?,
        updated_at: row.get(8)?,
    })
}

fn asset_error(error: rusqlite::Error) -> StoreError {
    if let rusqlite::Error::SqliteFailure(code, _) = &error
        && code.code == rusqlite::ErrorCode::ConstraintViolation
    {
        return StoreError::AssetExists;
    }
    StoreError::Sqlite(error)
}

fn ensure_v21_columns(conn: &Connection) -> Result<(), StoreError> {
    if !column_exists(conn, "agent_groups", "can_unlock")? {
        conn.execute(
            "ALTER TABLE agent_groups ADD COLUMN can_unlock INTEGER NOT NULL DEFAULT 0",
            [],
        )?;
    }
    Ok(())
}

fn ensure_v16_columns(conn: &Connection) -> Result<(), StoreError> {
    if !column_exists(conn, "agent_enrollments", "csr_pem")? {
        conn.execute("ALTER TABLE agent_enrollments ADD COLUMN csr_pem TEXT", [])?;
    }
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS agent_certificates (
            agent_id   TEXT PRIMARY KEY REFERENCES agents(id) ON DELETE CASCADE,
            cert_pem   TEXT NOT NULL,
            serial     TEXT NOT NULL,
            issued_at  TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            revoked_at TEXT
        ) STRICT;",
    )?;
    Ok(())
}

fn migrate_v19_agent_groups(conn: &Connection) -> Result<(), StoreError> {
    // Before schema 19, `groups` was both the Agents-page group and the Graft.
    // Materialize one inventory agent group per legacy group with direct agents,
    // link the Graft to it, then make the group the single source of membership.
    conn.execute_batch(
        "INSERT OR IGNORE INTO agent_groups (id, name, description, created_at, updated_at)
         SELECT lower(hex(randomblob(16))), g.name, NULL, g.created_at, g.updated_at
         FROM groups g
         WHERE EXISTS (SELECT 1 FROM group_agents ga WHERE ga.group_id = g.id)
           AND NOT EXISTS (SELECT 1 FROM group_agent_groups gag WHERE gag.group_id = g.id);

         INSERT OR IGNORE INTO group_agent_groups (group_id, agent_group_id)
         SELECT g.id, ag.id
         FROM groups g
         JOIN agent_groups ag ON ag.name = g.name
         WHERE EXISTS (SELECT 1 FROM group_agents ga WHERE ga.group_id = g.id);

         INSERT OR IGNORE INTO agent_group_agents (agent_group_id, agent_id)
         SELECT gag.agent_group_id, ga.agent_id
         FROM group_agent_groups gag
         JOIN group_agents ga ON ga.group_id = gag.group_id;

         DELETE FROM group_agents
         WHERE group_id IN (SELECT group_id FROM group_agent_groups);",
    )?;
    Ok(())
}

fn ensure_v15_columns(conn: &Connection) -> Result<(), StoreError> {
    if !column_exists(conn, "assets", "allow_private")? {
        conn.execute(
            "ALTER TABLE assets ADD COLUMN allow_private INTEGER NOT NULL DEFAULT 0",
            [],
        )?;
        // Preserve existing domain/host behavior: assets created before the
        // flag existed may intentionally point at RFC1918 or ULA space.
        conn.execute("UPDATE assets SET allow_private = 1", [])?;
    }
    Ok(())
}

fn ensure_v14_columns(conn: &Connection) -> Result<(), StoreError> {
    if !column_exists(conn, "agents", "last_seen_at")? {
        conn.execute("ALTER TABLE agents ADD COLUMN last_seen_at TEXT", [])?;
    }
    Ok(())
}

fn ensure_v7_columns(conn: &Connection) -> Result<(), StoreError> {
    if !column_exists(conn, "agents", "access_mode")? {
        conn.execute(
            "ALTER TABLE agents ADD COLUMN access_mode TEXT NOT NULL DEFAULT 'inherit'",
            [],
        )?;
    }
    if !column_exists(conn, "agents", "unlock_mode")? {
        conn.execute(
            "ALTER TABLE agents ADD COLUMN unlock_mode TEXT NOT NULL DEFAULT 'inherit'",
            [],
        )?;
    }
    if !column_exists(conn, "groups", "access_mode")? {
        conn.execute(
            "ALTER TABLE groups ADD COLUMN access_mode TEXT NOT NULL DEFAULT 'inherit'",
            [],
        )?;
    }
    Ok(())
}

fn column_exists(conn: &Connection, table: &str, column: &str) -> Result<bool, StoreError> {
    let mut statement = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let rows = statement.query_map([], |row| row.get::<_, String>(1))?;
    for name in rows {
        if name? == column {
            return Ok(true);
        }
    }
    Ok(false)
}

fn meta_get(conn: &Connection, key: &str) -> Result<Option<Vec<u8>>, StoreError> {
    Ok(conn
        .query_row(
            "SELECT value FROM meta WHERE key = ?1",
            params![key],
            |row| row.get(0),
        )
        .optional()?)
}

fn meta_insert(conn: &Connection, key: &str, value: &[u8]) -> Result<(), StoreError> {
    conn.execute(
        "INSERT INTO meta (key, value) VALUES (?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![key, value],
    )?;
    Ok(())
}

fn now_rfc3339() -> Result<String, StoreError> {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .map_err(|_| StoreError::Corrupt("timestamp"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unlinking_a_group_member_leaves_the_inventory_object() {
        let (store, vault) = initialized();
        let item = store
            .insert_item(&vault, ItemType::Password, &payload())
            .expect("item");
        let signing = crate::AgentKey::generate();
        let agent = store
            .create_agent("unlink-agent", &signing.verifying_key_hex())
            .expect("agent");
        let group = store
            .create_group(
                "Unlink",
                false,
                false,
                GroupAccessMode::Inherit,
                &[item],
                &[],
                std::slice::from_ref(&agent.id),
                &[],
                &[],
            )
            .expect("group");

        assert!(
            store
                .set_policy(&vault, &agent.id, &item, GrantMode::Grant, false, None)
                .is_ok()
        );
        assert!(
            store
                .policy_for(&vault, &agent.id, &item)
                .expect("policy")
                .is_some()
        );

        let (removed, revoked) = store
            .unlink_group_member(&group.id, "credential", &item.to_hex())
            .expect("unlink credential");
        assert!(removed);
        assert_eq!(revoked, 1);
        assert!(
            store
                .policy_for(&vault, &agent.id, &item)
                .expect("policy")
                .is_none()
        );
        assert!(
            store
                .unlink_group_member(&group.id, "agent", &agent.id)
                .expect("unlink agent")
                .0
        );

        let after = store.get_group(&group.id).expect("group");
        assert!(after.agent_ids.is_empty());
        assert!(after.item_ids.is_empty());
        // The policy references are gone; the inventory records are untouched.
        assert!(store.get_agent(&agent.id).is_ok());
        assert!(store.get_item(&vault, &item).is_ok());
        assert!(
            !store
                .unlink_group_member(&group.id, "agent", &agent.id)
                .expect("second unlink")
                .0
        );
    }

    #[test]
    fn graft_agent_group_reference_is_live() {
        let (store, _vault) = initialized();
        let first_key = crate::AgentKey::generate();
        let first = store
            .create_agent("group-first", &first_key.verifying_key_hex())
            .expect("first agent");
        let second_key = crate::AgentKey::generate();
        let second = store
            .create_agent("group-second", &second_key.verifying_key_hex())
            .expect("second agent");
        let inventory = store
            .create_agent_group("Ops", None, std::slice::from_ref(&first.id), false)
            .expect("agent group");
        let graft = store
            .create_group_with_agent_groups(
                "Graft",
                false,
                false,
                GroupAccessMode::Inherit,
                &[],
                &[],
                &[],
                std::slice::from_ref(&inventory.id),
                &[],
                &[],
            )
            .expect("graft");
        assert_eq!(graft.agent_ids, vec![first.id.clone()]);
        assert_eq!(graft.direct_agent_ids, Vec::<String>::new());
        assert_eq!(graft.agent_group_ids, vec![inventory.id.clone()]);

        store
            .update_agent_group(
                &inventory.id,
                "Ops",
                None,
                &[first.id.clone(), second.id.clone()],
            )
            .expect("update agent group");
        let refreshed = store.get_group(&graft.id).expect("graft");
        assert!(refreshed.agent_ids.contains(&second.id));
        assert!(refreshed.direct_agent_ids.is_empty());
    }

    #[test]
    fn removing_an_agent_group_member_revokes_orphaned_grants() {
        let (store, vault) = initialized();
        let first_key = crate::AgentKey::generate();
        let first = store
            .create_agent("revoke-first", &first_key.verifying_key_hex())
            .expect("first agent");
        let second_key = crate::AgentKey::generate();
        let second = store
            .create_agent("revoke-second", &second_key.verifying_key_hex())
            .expect("second agent");
        let item = store
            .insert_item(&vault, ItemType::Password, &payload())
            .expect("item");
        let inventory = store
            .create_agent_group("Ops", None, &[first.id.clone(), second.id.clone()], false)
            .expect("agent group");
        store
            .create_group_with_agent_groups(
                "Graft",
                false,
                false,
                GroupAccessMode::Inherit,
                std::slice::from_ref(&item),
                &[],
                &[],
                std::slice::from_ref(&inventory.id),
                &[],
                &[],
            )
            .expect("graft");
        store
            .set_policy(&vault, &first.id, &item, GrantMode::Grant, false, None)
            .expect("first policy");
        store
            .set_policy(&vault, &second.id, &item, GrantMode::Grant, false, None)
            .expect("second policy");
        assert_eq!(store.list_policies(&vault).expect("policies").len(), 2);

        store
            .update_agent_group(&inventory.id, "Ops", None, std::slice::from_ref(&first.id))
            .expect("remove second from group");
        let policies = store.list_policies(&vault).expect("policies");
        assert_eq!(policies.len(), 1);
        assert_eq!(policies[0].agent_id, first.id);

        store
            .delete_agent_group(&inventory.id)
            .expect("delete group");
        assert!(store.list_policies(&vault).expect("policies").is_empty());
        assert!(store.get_item(&vault, &item).is_ok());
    }

    #[test]
    fn unlinking_a_group_reference_removes_its_members_from_the_policy() {
        let (store, vault) = initialized();
        let item = store
            .insert_item(&vault, ItemType::Password, &payload())
            .expect("item");
        let signing = crate::AgentKey::generate();
        let agent = store
            .create_agent("cascade-agent", &signing.verifying_key_hex())
            .expect("agent");
        let folder = store
            .create_credential_group("Folder", None, &[item.to_hex()])
            .expect("credential group");
        let group = store
            .create_group(
                "Cascade",
                false,
                false,
                GroupAccessMode::Inherit,
                std::slice::from_ref(&item),
                std::slice::from_ref(&folder.id),
                std::slice::from_ref(&agent.id),
                &[],
                &[],
            )
            .expect("group");
        assert_eq!(group.item_ids, vec![item.to_hex()]);
        store
            .set_policy(&vault, &agent.id, &item, GrantMode::Grant, false, None)
            .expect("policy");

        let (removed, revoked) = store
            .unlink_group_member(&group.id, "credentialgroup", &folder.id)
            .expect("unlink credential group");
        assert!(removed);
        assert_eq!(revoked, 1);
        let refreshed = store.get_group(&group.id).expect("group after unlink");
        assert!(refreshed.item_ids.is_empty());
        assert!(refreshed.credential_group_ids.is_empty());
        assert!(store.get_item(&vault, &item).is_ok());
        assert!(store.list_policies(&vault).expect("policies").is_empty());
    }

    #[test]
    fn deleting_a_policy_revokes_its_grants() {
        let (store, vault) = initialized();
        let item = store
            .insert_item(&vault, ItemType::Password, &payload())
            .expect("item");
        let signing = crate::AgentKey::generate();
        let agent = store
            .create_agent("policy-agent", &signing.verifying_key_hex())
            .expect("agent");
        let group = store
            .create_group(
                "Policy",
                false,
                false,
                GroupAccessMode::Inherit,
                std::slice::from_ref(&item),
                &[],
                std::slice::from_ref(&agent.id),
                &[],
                &[],
            )
            .expect("group");
        store
            .set_policy(&vault, &agent.id, &item, GrantMode::Grant, false, None)
            .expect("policy");
        assert_eq!(store.list_policies(&vault).expect("policies").len(), 1);

        store.delete_group(&group.id).expect("delete policy");
        assert!(store.list_policies(&vault).expect("policies").is_empty());
    }

    #[test]
    fn unlinking_an_asset_group_removes_its_aligned_credentials_from_the_policy() {
        let (store, vault) = initialized();
        let item = store
            .insert_item(&vault, ItemType::Password, &payload())
            .expect("item");
        let asset = store
            .create_asset("web", AssetKind::Host, "web.example", 22, None)
            .expect("asset");
        let signing = crate::AgentKey::generate();
        let agent = store
            .create_agent("asset-cascade-agent", &signing.verifying_key_hex())
            .expect("agent");
        let asset_group = store
            .create_asset_group("Web tier", None, std::slice::from_ref(&asset.id))
            .expect("asset group");
        store
            .set_credential_assets(&item, &[], std::slice::from_ref(&asset_group.id))
            .expect("alignment");
        let group = store
            .create_group(
                "Asset cascade",
                false,
                false,
                GroupAccessMode::Inherit,
                std::slice::from_ref(&item),
                &[],
                std::slice::from_ref(&agent.id),
                &[],
                std::slice::from_ref(&asset_group.id),
            )
            .expect("group");
        store
            .set_policy(&vault, &agent.id, &item, GrantMode::Grant, false, None)
            .expect("policy");

        let (removed, revoked) = store
            .unlink_group_member(&group.id, "assetgroup", &asset_group.id)
            .expect("unlink asset group");
        assert!(removed);
        assert_eq!(revoked, 1);
        let refreshed = store.get_group(&group.id).expect("group after unlink");
        assert!(refreshed.item_ids.is_empty());
        assert!(refreshed.asset_group_ids.is_empty());
        assert!(refreshed.asset_ids.is_empty());
        assert!(store.list_policies(&vault).expect("policies").is_empty());
        assert!(store.get_item(&vault, &item).is_ok());
        assert!(store.get_asset(&asset.id).is_ok());
    }

    #[test]
    fn graft_scope_grants_one_target_without_inventory_alignment() {
        let (store, vault) = initialized();
        let item = store
            .insert_item(&vault, ItemType::Password, &payload())
            .expect("item");
        let asset = store
            .create_asset("scoped", AssetKind::Host, "scoped.example", 22, None)
            .expect("asset");
        let signing = crate::AgentKey::generate();
        let agent = store
            .create_agent("scope-agent", &signing.verifying_key_hex())
            .expect("agent");
        let group = store
            .create_group(
                "Scoped policy",
                false,
                false,
                GroupAccessMode::Inherit,
                std::slice::from_ref(&item),
                &[],
                std::slice::from_ref(&agent.id),
                std::slice::from_ref(&asset.id),
                &[],
            )
            .expect("group");
        assert!(
            !store
                .access_asset_allows(&agent.id, &item, &asset.id)
                .expect("before scope")
        );
        store
            .add_graft_scope(&group.id, &item, "asset", &asset.id, None, None)
            .expect("scope");
        assert!(
            !store
                .credential_can_use_asset(&item, &asset.id)
                .expect("inventory alignment stays untouched")
        );
        assert!(
            store
                .access_asset_allows(&agent.id, &item, &asset.id)
                .expect("after scope")
        );
        let (removed, _) = store
            .unlink_group_member(&group.id, "asset", &asset.id)
            .expect("unlink asset");
        assert!(removed);
        assert!(
            !store
                .access_asset_allows(&agent.id, &item, &asset.id)
                .expect("after unlink")
        );
    }

    #[test]
    fn graft_agent_scope_grants_only_that_agent() {
        let (store, vault) = initialized();
        let item = store
            .insert_item(&vault, ItemType::Password, &payload())
            .expect("item");
        let asset = store
            .create_asset(
                "agent-scoped",
                AssetKind::Host,
                "agent-scoped.example",
                22,
                None,
            )
            .expect("asset");
        let first = crate::AgentKey::generate();
        let second = crate::AgentKey::generate();
        let first = store
            .create_agent("scope-first", &first.verifying_key_hex())
            .expect("first agent");
        let second = store
            .create_agent("scope-second", &second.verifying_key_hex())
            .expect("second agent");
        let group = store
            .create_group(
                "Agent scoped policy",
                false,
                false,
                GroupAccessMode::Inherit,
                std::slice::from_ref(&item),
                &[],
                &[first.id.clone(), second.id.clone()],
                std::slice::from_ref(&asset.id),
                &[],
            )
            .expect("group");
        store
            .add_graft_scope(&group.id, &item, "asset", &asset.id, Some(&first.id), None)
            .expect("agent scope");
        assert!(
            store
                .access_asset_allows(&first.id, &item, &asset.id)
                .expect("first agent")
        );
        assert!(
            !store
                .access_asset_allows(&second.id, &item, &asset.id)
                .expect("second agent")
        );
        store
            .add_graft_scope(&group.id, &item, "asset", &asset.id, None, None)
            .expect("global scope");
        assert!(
            store
                .access_asset_allows(&second.id, &item, &asset.id)
                .expect("second agent after global scope")
        );
    }

    #[test]
    fn graft_layout_round_trips() {
        let (store, _vault) = initialized();
        let group = store
            .create_group(
                "Layout policy",
                false,
                false,
                GroupAccessMode::Inherit,
                &[],
                &[],
                &[],
                &[],
                &[],
            )
            .expect("group");
        let entries = vec![GroupLayoutInput {
            node_kind: "credential".into(),
            node_id: "0123456789abcdef0123456789abcdef".into(),
            parent_kind: "agent".into(),
            parent_id: "agent-one".into(),
            position: 0,
        }];
        store
            .set_graft_layout(&group.id, &entries)
            .expect("save layout");
        let stored = store.get_graft_layout(&group.id).expect("load layout");
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].node_kind, "credential");
        assert_eq!(stored[0].parent_id, "agent-one");
        assert_eq!(store.list_graft_layouts().expect("all layouts").len(), 1);
        store
            .set_graft_layout(&group.id, &[])
            .expect("clear layout");
        assert!(
            store
                .get_graft_layout(&group.id)
                .expect("empty layout")
                .is_empty()
        );
        let order = serde_json::json!({"focus:group:layout": ["a", "b"]});
        store
            .set_graft_order(&group.id, &order)
            .expect("save order");
        let orders = store.list_graft_orders().expect("load order");
        assert_eq!(orders.len(), 1);
        assert_eq!(orders[0].1, order);
    }

    #[test]
    fn graft_agent_group_scope_grants_each_member() {
        let (store, vault) = initialized();
        let item = store
            .insert_item(&vault, ItemType::Password, &payload())
            .expect("item");
        let asset = store
            .create_asset(
                "group-scoped",
                AssetKind::Host,
                "group-scoped.example",
                22,
                None,
            )
            .expect("asset");
        let first_key = crate::AgentKey::generate();
        let second_key = crate::AgentKey::generate();
        let first = store
            .create_agent("group-scope-first", &first_key.verifying_key_hex())
            .expect("first agent");
        let second = store
            .create_agent("group-scope-second", &second_key.verifying_key_hex())
            .expect("second agent");
        let agent_group = store
            .create_agent_group(
                "Scoped agents",
                None,
                std::slice::from_ref(&first.id),
                false,
            )
            .expect("agent group");
        let group = store
            .create_group(
                "Agent group scoped policy",
                false,
                false,
                GroupAccessMode::Inherit,
                std::slice::from_ref(&item),
                &[],
                &[first.id.clone(), second.id.clone()],
                std::slice::from_ref(&asset.id),
                &[],
            )
            .expect("group");
        store
            .add_graft_scope(
                &group.id,
                &item,
                "asset",
                &asset.id,
                None,
                Some(&agent_group.id),
            )
            .expect("agent group scope");
        assert!(
            store
                .access_asset_allows(&first.id, &item, &asset.id)
                .expect("member")
        );
        assert!(
            !store
                .access_asset_allows(&second.id, &item, &asset.id)
                .expect("non-member")
        );
        store
            .add_graft_scope(&group.id, &item, "asset", &asset.id, None, None)
            .expect("global scope");
        assert!(
            store
                .access_asset_allows(&second.id, &item, &asset.id)
                .expect("non-member after global")
        );
    }

    #[test]
    fn nested_policy_reference_flows_members_and_targets() {
        let (store, vault) = initialized();
        let item = store
            .insert_item(&vault, ItemType::Password, &payload())
            .expect("item");
        let asset = store
            .create_asset("nested", AssetKind::Host, "nested.example", 22, None)
            .expect("asset");
        let signing = crate::AgentKey::generate();
        let agent = store
            .create_agent("nested-agent", &signing.verifying_key_hex())
            .expect("agent");
        let child = store
            .create_group(
                "Child policy",
                false,
                false,
                GroupAccessMode::Inherit,
                std::slice::from_ref(&item),
                &[],
                std::slice::from_ref(&agent.id),
                std::slice::from_ref(&asset.id),
                &[],
            )
            .expect("child");
        let parent = store
            .create_group(
                "Parent policy",
                false,
                false,
                GroupAccessMode::Inherit,
                &[],
                &[],
                &[],
                &[],
                &[],
            )
            .expect("parent");
        store
            .add_group_ref(&parent.id, &child.id)
            .expect("nested reference");
        store
            .add_graft_scope(&child.id, &item, "asset", &asset.id, None, None)
            .expect("child scope");
        let loaded = store.get_group(&parent.id).expect("parent");
        assert_eq!(loaded.group_ref_ids, vec![child.id.clone()]);
        assert_eq!(
            loaded.item_ids,
            vec![
                item.0
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>()
            ]
        );
        assert_eq!(loaded.agent_ids, vec![agent.id.clone()]);
        assert_eq!(loaded.asset_ids, vec![asset.id.clone()]);
        assert!(
            store
                .access_asset_allows(&agent.id, &item, &asset.id)
                .expect("nested access")
        );
        assert!(store.add_group_ref(&child.id, &parent.id).is_err());
        let (removed, _) = store
            .remove_group_ref(&parent.id, &child.id)
            .expect("remove reference");
        assert!(removed);
        assert!(
            store
                .get_group(&parent.id)
                .expect("parent after remove")
                .item_ids
                .is_empty()
        );
    }

    #[test]
    fn graft_exclusions_hide_members_without_touching_inventory() {
        let (store, vault) = initialized();
        let item = store
            .insert_item(&vault, ItemType::Password, &payload())
            .expect("item");
        let asset = store
            .create_asset("exclusion", AssetKind::Host, "exclusion.example", 22, None)
            .expect("asset");
        let signing = crate::AgentKey::generate();
        let agent = store
            .create_agent("exclusion-agent", &signing.verifying_key_hex())
            .expect("agent");
        let group = store
            .create_group(
                "Exclusion policy",
                false,
                false,
                GroupAccessMode::Inherit,
                std::slice::from_ref(&item),
                &[],
                std::slice::from_ref(&agent.id),
                std::slice::from_ref(&asset.id),
                &[],
            )
            .expect("group");
        store
            .exclude_graft_member(&group.id, "agent", &agent.id)
            .expect("exclude agent");
        assert!(
            store
                .get_group(&group.id)
                .expect("group")
                .agent_ids
                .is_empty()
        );
        store
            .exclude_graft_member(&group.id, "credential", &hex::encode(item.0))
            .expect("exclude item");
        assert!(
            store
                .get_group(&group.id)
                .expect("group")
                .item_ids
                .is_empty()
        );
        store
            .exclude_graft_member(&group.id, "asset", &asset.id)
            .expect("exclude asset");
        assert!(
            store
                .get_group(&group.id)
                .expect("group")
                .asset_ids
                .is_empty()
        );
        assert!(
            store
                .clear_graft_exclusion(&group.id, "agent", &agent.id)
                .expect("clear agent")
        );
        assert_eq!(
            store.get_group(&group.id).expect("group").agent_ids,
            vec![agent.id]
        );
    }

    fn payload() -> ItemPayload {
        ItemPayload {
            name: "Example".into(),
            username: Some("sam".into()),
            url: Some("https://example.test".into()),
            notes: Some("a note".into()),
            secret: b"correct horse battery staple".to_vec(),
            public_key: None,
            header: None,
            prefix: None,
            canary: false,
            fields: BTreeMap::new(),
        }
    }

    fn initialized() -> (Store, VaultKey) {
        let mut store = Store::open_in_memory().expect("open");
        let vault = store
            .initialize(b"passphrase", KdfParams::new(256, 2, 1).unwrap())
            .expect("initialize");
        (store, vault)
    }

    #[test]
    fn group_credential_references_track_group_membership() {
        let (store, vault) = initialized();
        let first = store
            .insert_item(&vault, ItemType::Password, &payload())
            .expect("first item");
        let second = store
            .insert_item(&vault, ItemType::Password, &payload())
            .expect("second item");
        let signing = crate::AgentKey::generate();
        let agent = store
            .create_agent("folder-agent", &signing.verifying_key_hex())
            .expect("agent");
        let folder = store
            .create_credential_group("Folder", None, &[first.to_hex()])
            .expect("credential group");
        let group = store
            .create_group(
                "Folder readers",
                false,
                false,
                GroupAccessMode::Inherit,
                &[],
                std::slice::from_ref(&folder.id),
                std::slice::from_ref(&agent.id),
                &[],
                &[],
            )
            .expect("group");
        assert_eq!(group.credential_group_ids, vec![folder.id.clone()]);
        assert_eq!(group.item_ids, vec![first.to_hex()]);
        assert!(
            store
                .item_inherited_by_agent_group(&agent.id, &first)
                .expect("inherited first")
        );

        store
            .update_credential_group(&folder.id, "Folder", None, &[second.to_hex()])
            .expect("move folder");
        let refreshed = store.get_group(&group.id).expect("group after move");
        assert_eq!(refreshed.item_ids, vec![second.to_hex()]);
        assert!(
            store
                .item_inherited_by_agent_group(&agent.id, &second)
                .expect("inherited second")
        );
        assert!(
            !store
                .item_inherited_by_agent_group(&agent.id, &first)
                .expect("first no longer inherited")
        );
    }

    #[test]
    fn authenticated_agent_requests_record_last_seen() {
        let (store, _vault) = initialized();
        let signing = crate::AgentKey::generate();
        let agent = store
            .create_agent("seen-agent", &signing.verifying_key_hex())
            .expect("agent");
        assert!(agent.last_seen_at.is_none());
        store.touch_agent_seen(&agent.id).expect("touch");
        let refreshed = store.get_agent(&agent.id).expect("agent after touch");
        assert!(refreshed.last_seen_at.is_some());
    }

    #[test]
    fn group_inheritance_is_distinct_from_a_direct_policy() {
        let (store, vault) = initialized();
        let group_item = store
            .insert_item(&vault, ItemType::Password, &payload())
            .expect("group item");
        let direct_item = store
            .insert_item(&vault, ItemType::Password, &payload())
            .expect("direct item");
        let signing = crate::AgentKey::generate();
        let agent = store
            .create_agent("direct-agent", &signing.verifying_key_hex())
            .expect("agent");
        let group = store
            .create_group(
                "Readers",
                false,
                false,
                GroupAccessMode::Inherit,
                &[group_item],
                &[],
                std::slice::from_ref(&agent.id),
                &[],
                &[],
            )
            .expect("group");
        assert!(
            store
                .item_inherited_by_agent_group(&agent.id, &group_item)
                .expect("query")
        );
        assert!(
            !store
                .item_inherited_by_agent_group(&agent.id, &direct_item)
                .expect("query")
        );
        assert_eq!(group.agent_ids, vec![agent.id.clone()]);
        assert_eq!(group.item_ids, vec![group_item.to_hex()]);
        store
            .set_policy(
                &vault,
                &agent.id,
                &direct_item,
                GrantMode::Grant,
                false,
                None,
            )
            .expect("direct policy");
        assert_eq!(
            store
                .delete_policy(&agent.id, &direct_item)
                .expect("delete direct"),
            1
        );
        assert!(
            store
                .policy_for(&vault, &agent.id, &direct_item)
                .expect("policy")
                .is_none()
        );
    }

    #[test]
    fn credential_groups_are_organizational_only() {
        let (store, vault) = initialized();
        let first = store
            .insert_item(&vault, ItemType::Password, &payload())
            .expect("first item");
        let second = store
            .insert_item(&vault, ItemType::Token, &payload())
            .expect("second item");
        let group = store
            .create_credential_group(
                "Media",
                Some("Living room and downloads"),
                &[first.to_hex(), second.to_hex()],
            )
            .expect("credential group");
        assert_eq!(group.name, "Media");
        assert_eq!(group.item_ids.len(), 2);
        assert_eq!(store.list_credential_groups().expect("groups").len(), 1);

        let updated = store
            .update_credential_group("missing", "No", None, &[])
            .expect_err("missing group");
        assert!(matches!(updated, StoreError::NotFound));

        let edited = store
            .update_credential_group(&group.id, "Media credentials", None, &[second.to_hex()])
            .expect("update");
        assert_eq!(edited.name, "Media credentials");
        assert_eq!(edited.item_ids, vec![second.to_hex()]);

        store
            .delete_credential_group(&group.id)
            .expect("delete group");
        assert!(store.list_credential_groups().expect("groups").is_empty());
        assert!(
            store.get_item(&vault, &first).is_ok(),
            "items survive group deletion"
        );
        assert!(store.get_item(&vault, &second).is_ok());
    }

    #[test]
    fn credential_group_is_an_upstream_bucket() {
        let (store, vault) = initialized();
        let first = store
            .insert_item(&vault, ItemType::Password, &payload())
            .expect("first item");
        let second = store
            .insert_item(&vault, ItemType::Token, &payload())
            .expect("second item");
        let credential_group = store
            .create_credential_group("Lab", None, &[first.to_hex(), second.to_hex()])
            .expect("credential group");
        let key = crate::AgentKey::generate();
        let agent = store
            .create_agent("bucket-agent", &key.verifying_key_hex())
            .expect("agent");
        let group = store
            .create_group(
                "Lab environment",
                false,
                false,
                GroupAccessMode::Inherit,
                &[first],
                &[],
                std::slice::from_ref(&agent.id),
                &[],
                &[],
            )
            .expect("group");
        let group = store.get_group(&group.id).expect("refetched group");
        assert!(
            group.item_ids.contains(&second.to_hex()),
            "a shared credential pulls the whole folder into the environment: {:?}",
            group.item_ids
        );
        assert!(
            store
                .agent_group_item_allowed(&agent.id, &second)
                .expect("group access"),
            "the folder member is live for the environment agent"
        );
        assert!(
            store
                .agent_group_item_ids(&agent.id)
                .expect("group items")
                .contains(&second)
        );
        assert_eq!(credential_group.item_ids.len(), 2);
    }

    #[test]
    fn credential_group_names_are_unique() {
        let (store, _vault) = initialized();
        store
            .create_credential_group("Media", None, &[])
            .expect("first group");
        let duplicate = store
            .create_credential_group("media", None, &[])
            .expect_err("duplicate name");
        assert!(matches!(duplicate, StoreError::CredentialGroupExists));
    }

    #[test]
    fn group_save_aligns_credentials_to_targets() {
        let (store, vault) = initialized();
        let item = store
            .insert_item(&vault, ItemType::Password, &payload())
            .expect("item");
        let key = crate::AgentKey::generate();
        let agent = store
            .create_agent("asset-agent", &key.verifying_key_hex())
            .expect("agent");
        let asset = store
            .create_asset("Radarr", AssetKind::Host, "radarr.home", 7878, None)
            .expect("asset");
        let asset_group = store
            .create_asset_group("Media", None, std::slice::from_ref(&asset.id))
            .expect("asset group");
        let direct = store
            .create_asset("Sonarr", AssetKind::Host, "sonarr.home", 8989, None)
            .expect("direct asset");
        let group = store
            .create_group(
                "Media environment",
                false,
                false,
                GroupAccessMode::Inherit,
                std::slice::from_ref(&item),
                &[],
                std::slice::from_ref(&agent.id),
                std::slice::from_ref(&direct.id),
                std::slice::from_ref(&asset_group.id),
            )
            .expect("environment");

        assert_eq!(
            store
                .align_group_credentials_to_targets(&group.id)
                .expect("auto align"),
            2
        );
        let (assets, groups) = store.credential_asset_links(&item).expect("links");
        assert_eq!(assets, vec![direct.id.clone()]);
        assert_eq!(groups, vec![asset_group.id.clone()]);
        assert!(
            store
                .credential_can_use_asset(&item, &asset.id)
                .expect("group asset")
        );
        assert_eq!(
            store
                .align_group_credentials_to_targets(&group.id)
                .expect("idempotent auto align"),
            0
        );
    }

    #[test]
    fn legacy_plaintext_access_modes_normalize_to_brokered() {
        assert_eq!(
            AgentAccessMode::parse("plaintext").expect("legacy agent mode"),
            AgentAccessMode::Brokered
        );
        assert_eq!(
            GroupAccessMode::parse("plaintext").expect("legacy group mode"),
            GroupAccessMode::Brokered
        );
        assert_eq!(
            AgentAccessMode::parse("inherit").expect("inherit"),
            AgentAccessMode::Inherit
        );
        assert_eq!(
            GroupAccessMode::parse("brokered").expect("brokered"),
            GroupAccessMode::Brokered
        );
    }

    #[test]
    fn group_unlock_wraps_round_trip() {
        let (store, vault) = initialized();
        let item_id = store
            .insert_item(&vault, ItemType::Password, &payload())
            .expect("item");
        let signing = crate::AgentKey::generate();
        let kem = crate::kem::AgentKemKey::generate();
        let agent = store
            .create_agent_with_kem(
                "unlock-agent",
                &signing.verifying_key_hex(),
                Some(&kem.public_key_hex()),
            )
            .expect("agent");
        let group = store
            .create_group(
                "Unlock",
                false,
                false,
                GroupAccessMode::Inherit,
                &[item_id],
                &[],
                std::slice::from_ref(&agent.id),
                &[],
                &[],
            )
            .expect("group");
        let wrapped = store
            .set_group_unlock(&vault, &group.id, true)
            .expect("enable");
        assert_eq!(wrapped, 1);
        let wraps = store.list_agent_unlock_wraps(&agent.id).expect("wraps");
        assert_eq!(wraps.len(), 1);
        let wrap = &wraps[0];
        let shared = kem.decapsulate(&wrap.kem_ciphertext).expect("decap");
        let nonce: [u8; aead::NONCE_LEN] = wrap.nonce[..].try_into().expect("nonce");
        let aad = format!(
            "lotus-bearer:group-agent-wrap:v1:{}:{}",
            wrap.group_id, agent.id
        );
        let group_key =
            aead::open(&shared, &nonce, aad.as_bytes(), &wrap.ciphertext).expect("group key");
        let opened = store
            .open_group_vault(&group.id, &group_key)
            .expect("vault wrap");
        assert_eq!(opened.expose(), vault.expose());

        store
            .set_group_unlock(&vault, &group.id, false)
            .expect("disable");
        assert!(
            store
                .list_agent_unlock_wraps(&agent.id)
                .expect("wraps")
                .is_empty()
        );
    }

    #[test]
    fn agent_group_unlock_wraps_round_trip() {
        let (store, vault) = initialized();
        let signing = crate::AgentKey::generate();
        let kem = crate::kem::AgentKemKey::generate();
        let first = store
            .create_agent_with_kem(
                "group-unlock-first",
                &signing.verifying_key_hex(),
                Some(&kem.public_key_hex()),
            )
            .expect("first agent");
        let second_signing = crate::AgentKey::generate();
        let second = store
            .create_agent("group-unlock-second", &second_signing.verifying_key_hex())
            .expect("second agent");
        let group = store
            .create_agent_group(
                "Unlock agents",
                None,
                &[first.id.clone(), second.id.clone()],
                false,
            )
            .expect("agent group");
        assert!(!group.can_unlock);

        let wrapped = store
            .set_agent_group_unlock(&vault, &group.id, true)
            .expect("enable");
        assert_eq!(wrapped, 1, "only the agent with a KEM key is wrapped");
        assert!(store.get_agent_group(&group.id).expect("group").can_unlock);

        let wraps = store
            .list_agent_group_unlock_wraps(&first.id)
            .expect("agent group wraps");
        assert_eq!(wraps.len(), 1);
        let wrap = &wraps[0];
        assert_eq!(wrap.group_id, group.id);
        let shared = kem.decapsulate(&wrap.kem_ciphertext).expect("decap");
        let nonce: [u8; aead::NONCE_LEN] = wrap.nonce[..].try_into().expect("nonce");
        let aad = format!(
            "lotus-bearer:agent-group-agent-wrap:v1:{}:{}",
            group.id, first.id
        );
        let group_key =
            aead::open(&shared, &nonce, aad.as_bytes(), &wrap.ciphertext).expect("group key");
        let opened = store
            .open_agent_group_vault(&group.id, &group_key)
            .expect("vault wrap");
        assert_eq!(opened.expose(), vault.expose());
        assert!(
            store
                .list_agent_group_unlock_wraps(&second.id)
                .expect("second wraps")
                .is_empty()
        );

        // Removing a member hides its wrap at unlock time.
        store
            .update_agent_group(
                &group.id,
                "Unlock agents",
                None,
                std::slice::from_ref(&second.id),
            )
            .expect("remove first");
        assert!(
            store
                .list_agent_group_unlock_wraps(&first.id)
                .expect("removed wraps")
                .is_empty()
        );

        store
            .set_agent_group_unlock(&vault, &group.id, false)
            .expect("disable");
        assert!(!store.get_agent_group(&group.id).expect("group").can_unlock);
    }

    #[test]
    fn graft_asset_group_members_are_effective_assets() {
        let (store, _vault) = initialized();
        let first = store
            .create_asset("Github", AssetKind::Url, "https://github.com/", 0, None)
            .expect("first asset");
        let second = store
            .create_asset("Gitlab", AssetKind::Url, "https://gitlab.com/", 0, None)
            .expect("second asset");
        let asset_group = store
            .create_asset_group("External", None, std::slice::from_ref(&first.id))
            .expect("asset group");
        let group = store
            .create_group(
                "Home Lab",
                false,
                false,
                GroupAccessMode::Inherit,
                &[],
                &[],
                &[],
                &[],
                std::slice::from_ref(&asset_group.id),
            )
            .expect("graft");
        let loaded = store.get_group(&group.id).expect("group");
        assert_eq!(loaded.asset_ids, vec![first.id.clone()]);
        assert!(loaded.direct_asset_ids.is_empty());

        store
            .update_asset_group(
                &asset_group.id,
                "External",
                None,
                &[first.id.clone(), second.id.clone()],
            )
            .expect("add member");
        let refreshed = store.get_group(&group.id).expect("group after member add");
        assert_eq!(refreshed.asset_ids.len(), 2);
        assert!(refreshed.asset_ids.contains(&second.id));

        store
            .exclude_graft_member(&group.id, "asset", &second.id)
            .expect("exclude asset");
        let excluded = store.get_group(&group.id).expect("group after exclusion");
        assert_eq!(excluded.asset_ids, vec![first.id.clone()]);

        store
            .unlink_group_member(&group.id, "assetgroup", &asset_group.id)
            .expect("unlink asset group");
        assert!(
            store
                .get_group(&group.id)
                .expect("group after unlink")
                .asset_ids
                .is_empty()
        );
    }

    #[test]
    fn graft_direct_item_ids_exclude_folder_mates_and_nested_refs() {
        let (store, vault) = initialized();
        let mate = store
            .insert_item(&vault, ItemType::Password, &payload())
            .expect("mate");
        let direct = store
            .insert_item(&vault, ItemType::Password, &payload())
            .expect("direct");
        let nested_item = store
            .insert_item(&vault, ItemType::Password, &payload())
            .expect("nested item");
        let folder = store
            .create_credential_group("Folder", None, &[mate.to_hex(), direct.to_hex()])
            .expect("folder");
        let root = store
            .create_group(
                "Root",
                false,
                false,
                GroupAccessMode::Inherit,
                std::slice::from_ref(&direct),
                &[],
                &[],
                &[],
                &[],
            )
            .expect("root");
        let loaded = store.get_group(&root.id).expect("root loaded");
        assert_eq!(loaded.item_ids.len(), 2, "folder mate becomes effective");
        assert!(loaded.item_ids.contains(&mate.to_hex()));
        assert_eq!(
            loaded.direct_item_ids,
            vec![direct.to_hex()],
            "only the direct row is written back"
        );

        let child = store
            .create_group(
                "Child",
                false,
                false,
                GroupAccessMode::Inherit,
                std::slice::from_ref(&nested_item),
                &[],
                &[],
                &[],
                &[],
            )
            .expect("child");
        let _ = folder;
        store
            .add_group_ref(&root.id, &child.id)
            .expect("nested ref");
        let with_child = store.get_group(&root.id).expect("root with child");
        assert!(with_child.item_ids.contains(&nested_item.to_hex()));
        assert!(
            !with_child.direct_item_ids.contains(&nested_item.to_hex()),
            "nested Graft items stay on the child"
        );
    }

    #[test]
    fn graft_unlock_wrap_requires_current_membership() {
        let (store, vault) = initialized();
        let signing = crate::AgentKey::generate();
        let kem = crate::kem::AgentKemKey::generate();
        let agent = store
            .create_agent_with_kem(
                "graft-unlock-agent",
                &signing.verifying_key_hex(),
                Some(&kem.public_key_hex()),
            )
            .expect("agent");
        let group = store
            .create_group(
                "Unlock",
                false,
                true,
                GroupAccessMode::Inherit,
                &[],
                &[],
                std::slice::from_ref(&agent.id),
                &[],
                &[],
            )
            .expect("group");
        store
            .set_group_unlock(&vault, &group.id, true)
            .expect("enable");
        assert_eq!(
            store
                .list_agent_unlock_wraps(&agent.id)
                .expect("wraps")
                .len(),
            1
        );

        store
            .unlink_group_member(&group.id, "agent", &agent.id)
            .expect("unlink");
        assert!(
            store
                .list_agent_unlock_wraps(&agent.id)
                .expect("wraps after unlink")
                .is_empty()
        );
    }

    #[test]
    fn agent_unlock_wrap_round_trip() {
        let (store, vault) = initialized();
        let signing = crate::AgentKey::generate();
        let kem = crate::kem::AgentKemKey::generate();
        let agent = store
            .create_agent_with_kem(
                "direct-unlock-agent",
                &signing.verifying_key_hex(),
                Some(&kem.public_key_hex()),
            )
            .expect("agent");
        assert!(
            store
                .set_agent_unlock(&vault, &agent.id, true)
                .expect("enable")
        );
        let wrap = store
            .agent_direct_unlock_wrap(&agent.id)
            .expect("wrap")
            .expect("direct wrap");
        let shared = kem.decapsulate(&wrap.kem_ciphertext).expect("decap");
        let nonce: [u8; aead::NONCE_LEN] = wrap.nonce[..].try_into().expect("nonce");
        let aad = format!("lotus-bearer:agent-unlock-wrap:v1:{}", agent.id);
        let agent_key =
            aead::open(&shared, &nonce, aad.as_bytes(), &wrap.ciphertext).expect("agent key");
        let opened = store
            .open_agent_vault(&agent.id, &agent_key)
            .expect("vault wrap");
        assert_eq!(opened.expose(), vault.expose());

        store.clear_agent_unlock(&agent.id).expect("clear");
        assert!(
            store
                .agent_direct_unlock_wrap(&agent.id)
                .expect("wrap")
                .is_none()
        );
        assert!(store.open_agent_vault(&agent.id, &agent_key).is_err());
    }

    #[test]
    fn existing_assets_migrate_with_private_targets_allowed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("vault.db");
        {
            let conn = Connection::open(&path).expect("open");
            conn.execute_batch(
                "CREATE TABLE meta (key TEXT PRIMARY KEY, value BLOB NOT NULL) STRICT;
                 INSERT INTO meta (key, value) VALUES ('schema_version', X'3134');
                 CREATE TABLE assets (
                     id TEXT PRIMARY KEY,
                     name TEXT NOT NULL,
                     kind TEXT NOT NULL,
                     address TEXT NOT NULL,
                     port INTEGER NOT NULL DEFAULT 0,
                     notes TEXT,
                     created_at TEXT NOT NULL,
                     updated_at TEXT NOT NULL,
                     UNIQUE(kind, address, port)
                 ) STRICT;
                 INSERT INTO assets
                     (id, name, kind, address, port, notes, created_at, updated_at)
                 VALUES
                     ('legacy-asset', 'Homelab', 'domain', '*.home', 0, NULL,
                      '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z');",
            )
            .expect("seed");
        }
        let store = Store::open(&path).expect("migrate");
        assert_eq!(
            meta_get(&store.conn, "schema_version")
                .expect("version")
                .expect("present"),
            SCHEMA_VERSION.as_bytes()
        );
        assert!(
            store
                .get_asset("legacy-asset")
                .expect("legacy asset")
                .allow_private
        );
    }

    #[test]
    fn asset_private_targets_are_opt_in() {
        let (store, _vault) = initialized();
        let public = store
            .create_asset("public domain", AssetKind::Domain, "example.com", 0, None)
            .expect("public asset");
        assert!(!public.allow_private);
        let private = store
            .create_asset_with_private("homelab", AssetKind::Domain, "*.home", 0, None, true)
            .expect("private asset");
        assert!(private.allow_private);
        let updated = store
            .update_asset(&private.id, "homelab", AssetKind::Domain, "*.home", 0, None)
            .expect("preserve private flag");
        assert!(updated.allow_private);
        let cleared = store
            .update_asset_with_private(
                &private.id,
                "homelab",
                AssetKind::Domain,
                "*.home",
                0,
                None,
                false,
            )
            .expect("clear private flag");
        assert!(!cleared.allow_private);
    }

    #[test]
    fn network_and_domain_asset_addresses_are_normalized() {
        let (store, _vault) = initialized();
        let single = store
            .create_asset("Radarr", AssetKind::Network, "192.168.2.10", 0, None)
            .expect("single IP");
        assert_eq!(single.address, "192.168.2.10/32");
        let subnet = store
            .create_asset("LAN", AssetKind::Network, "192.168.2.0/24", 0, None)
            .expect("subnet");
        assert_eq!(subnet.address, "192.168.2.0/24");
        let domain = store
            .create_asset("Radarr", AssetKind::Domain, "Radarr.Home.", 0, None)
            .expect("domain");
        assert_eq!(domain.address, "radarr.home");
        assert_eq!(domain.port, 0);
        let wildcard = store
            .create_asset("Homelab", AssetKind::Domain, "*.home", 0, None)
            .expect("wildcard");
        assert_eq!(wildcard.address, "*.home");
        assert!(
            store
                .create_asset("Bad domain", AssetKind::Domain, "192.168.2.10", 0, None)
                .is_err()
        );
    }

    #[test]
    fn assets_are_many_to_many_and_gated_by_environment() {
        let (store, vault) = initialized();
        let item = store
            .insert_item(&vault, ItemType::SshKey, &payload())
            .expect("item");
        let signing = crate::AgentKey::generate();
        let agent = store
            .create_agent("asset-agent", &signing.verifying_key_hex())
            .expect("agent");
        let web = store
            .create_asset("web-01", AssetKind::Host, "Web-01.Example", 0, None)
            .expect("web");
        let bastion = store
            .create_asset("bastion", AssetKind::Host, "bastion.example", 2222, None)
            .expect("bastion");
        let other = store
            .create_asset("other", AssetKind::Host, "other.example", 22, None)
            .expect("other");
        let network = store
            .create_asset("LAN", AssetKind::Network, "192.168.2.0/24", 0, None)
            .expect("network");
        let url = store
            .create_asset("API", AssetKind::Url, "https://api.example.com/v1", 0, None)
            .expect("url");
        assert_eq!(web.port, 22);
        assert_eq!(bastion.port, 2222);
        assert_eq!(network.kind, AssetKind::Network);
        assert_eq!(url.kind, AssetKind::Url);

        let web_group = store
            .create_asset_group("Web tier", None, std::slice::from_ref(&web.id))
            .expect("asset group");
        store
            .set_credential_assets(
                &item,
                std::slice::from_ref(&bastion.id),
                std::slice::from_ref(&web_group.id),
            )
            .expect("alignments");
        let (direct, groups) = store.credential_asset_links(&item).expect("links");
        assert_eq!(direct, vec![bastion.id.clone()]);
        assert_eq!(groups, vec![web_group.id.clone()]);
        assert!(store.credential_can_use_asset(&item, &web.id).expect("web"));
        assert!(
            store
                .credential_can_use_asset(&item, &bastion.id)
                .expect("bastion")
        );
        assert!(
            !store
                .credential_can_use_asset(&item, &other.id)
                .expect("other")
        );

        let environment = store
            .create_group(
                "Production",
                false,
                false,
                GroupAccessMode::Inherit,
                std::slice::from_ref(&item),
                &[],
                std::slice::from_ref(&agent.id),
                std::slice::from_ref(&bastion.id),
                std::slice::from_ref(&web_group.id),
            )
            .expect("environment");
        assert!(
            store
                .access_asset_allows(&agent.id, &item, &web.id)
                .expect("web allowed")
        );
        assert!(
            store
                .access_asset_allows(&agent.id, &item, &bastion.id)
                .expect("bastion allowed")
        );
        assert!(
            !store
                .access_asset_allows(&agent.id, &item, &other.id)
                .expect("other denied")
        );

        store
            .update_group(
                &environment.id,
                "Production",
                false,
                GroupAccessMode::Inherit,
                std::slice::from_ref(&item),
                &[],
                std::slice::from_ref(&agent.id),
                &[],
                &[],
            )
            .expect("remove assets");
        assert!(
            !store
                .access_asset_allows(&agent.id, &item, &web.id)
                .expect("web denied")
        );
        assert!(
            !store
                .access_asset_allows(&agent.id, &item, &bastion.id)
                .expect("bastion denied")
        );
    }

    #[test]
    fn group_schedule_gates_group_credentials_not_direct() {
        let (store, vault) = initialized();
        let group_item = store
            .insert_item(&vault, ItemType::Password, &payload())
            .expect("group item");
        let direct_item = store
            .insert_item(&vault, ItemType::Password, &payload())
            .expect("direct item");
        let signing = crate::AgentKey::generate();
        let agent = store
            .create_agent("scheduled-agent", &signing.verifying_key_hex())
            .expect("agent");
        let group = store
            .create_group(
                "Scheduled",
                false,
                false,
                GroupAccessMode::Inherit,
                std::slice::from_ref(&group_item),
                &[],
                std::slice::from_ref(&agent.id),
                &[],
                &[],
            )
            .expect("group");
        let now = now_rfc3339().expect("now");
        let season = GroupSeason {
            group_id: group.id.clone(),
            mode: SeasonMode::Always,
            days: 0,
            start_minute: 0,
            end_minute: 1439,
            timezone: "UTC".into(),
            expires_at: Some("2000-01-01T00:00:00Z".into()),
            auto_delete_at: None,
            updated_at: now,
        };
        store.set_group_season(&season).expect("season");
        assert!(
            !store
                .group_schedule_allows(&agent.id, &group_item)
                .expect("group schedule")
        );
        assert!(
            store
                .group_schedule_allows(&agent.id, &direct_item)
                .expect("direct schedule")
        );

        store.delete_group_season(&group.id).expect("clear");
        assert!(
            store
                .group_schedule_allows(&agent.id, &group_item)
                .expect("open schedule")
        );
    }

    #[test]
    fn backup_config_is_sealed_and_status_round_trips() {
        let (store, vault) = initialized();
        let config = crate::BackupConfig {
            destination: crate::BackupDestination {
                kind: crate::BackupDestinationKind::Smb,
                server: "nas.example.com".into(),
                share: "backups".into(),
                folder: "lotus-bearer".into(),
                username: "lotus".into(),
                password: "hunter2".into(),
                ..crate::BackupDestination::default()
            },
            ..crate::BackupConfig::default()
        };
        store.set_backup_config(&vault, &config).expect("save");
        assert_eq!(store.backup_config(&vault).expect("load"), Some(config));
        let raw = meta_get(&store.conn, BACKUP_CONFIG_META)
            .expect("meta")
            .expect("present");
        assert!(!String::from_utf8_lossy(&raw).contains("hunter2"));

        let status = crate::BackupStatus {
            last_run: Some("2026-12-12T13:00:00Z".into()),
            last_ok: false,
            message: "SMB connect: refused".into(),
        };
        store.set_backup_status(&status).expect("status save");
        assert_eq!(store.backup_status().expect("status load"), status);
    }

    #[test]
    fn version_one_database_migrates() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("vault.db");
        {
            let conn = Connection::open(&path).expect("open");
            conn.execute_batch(
                "CREATE TABLE meta (key TEXT PRIMARY KEY, value BLOB NOT NULL) STRICT;
                 INSERT INTO meta (key, value) VALUES ('schema_version', X'31');",
            )
            .expect("seed");
        }
        let store = Store::open(&path).expect("migrate");
        let version = meta_get(&store.conn, "schema_version")
            .expect("version")
            .expect("present");
        assert_eq!(version, SCHEMA_VERSION.as_bytes());
        let asset_private_column: i64 = store
            .conn
            .query_row(
                "SELECT count(*) FROM pragma_table_info('assets') WHERE name = 'allow_private'",
                [],
                |row| row.get(0),
            )
            .expect("allow_private column");
        assert_eq!(asset_private_column, 1);
        assert!(store.list_agents().expect("agents").is_empty());
        let proposal_table: i64 = store
            .conn
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE type='table' AND name='proposals'",
                [],
                |row| row.get(0),
            )
            .expect("proposal table");
        assert_eq!(proposal_table, 1);
        let credential_group_table: i64 = store
            .conn
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE type='table' AND name='credential_groups'",
                [],
                |row| row.get(0),
            )
            .expect("credential group table");
        assert_eq!(credential_group_table, 1);
    }

    #[test]
    fn proposals_are_encrypted_and_scoped_to_the_owning_agent() {
        let mut store = Store::open_in_memory().expect("open");
        let (vault, _) = store
            .initialize_with_recovery(b"passphrase", KdfParams::new(256, 2, 1).unwrap())
            .expect("initialize");
        let key = crate::AgentKey::generate();
        let agent = store
            .create_agent("proposal-agent", &key.verifying_key_hex())
            .expect("agent");
        let other = store
            .create_agent(
                "other-agent",
                &crate::AgentKey::generate().verifying_key_hex(),
            )
            .expect("other");
        let body = br#"{"title":"Update Radarr","change":{"kind":"asset.update"}}"#;
        let proposal = store
            .create_proposal(&vault, &agent.id, "asset.update", body)
            .expect("proposal");
        assert_eq!(proposal.status, ProposalStatus::Pending);
        assert_eq!(proposal.payload, body);
        assert_eq!(
            store
                .list_proposals(&vault, Some(&agent.id), Some(ProposalStatus::Pending))
                .expect("own")
                .len(),
            1
        );
        assert!(
            store
                .list_proposals(&vault, Some(&other.id), None)
                .expect("other")
                .is_empty()
        );
        assert_eq!(
            store
                .count_proposals(ProposalStatus::Pending)
                .expect("count pending"),
            1
        );
        let raw: Vec<u8> = store
            .conn
            .query_row(
                "SELECT payload FROM proposals WHERE id = ?1",
                params![proposal.id],
                |row| row.get(0),
            )
            .expect("raw");
        assert!(!String::from_utf8_lossy(&raw).contains("Radarr"));
        assert!(
            store
                .withdraw_proposal(&vault, &proposal.id, &other.id)
                .is_err()
        );
        let withdrawn = store
            .withdraw_proposal(&vault, &proposal.id, &agent.id)
            .expect("withdraw");
        assert_eq!(withdrawn.status, ProposalStatus::Withdrawn);
        assert_eq!(
            store
                .count_proposals(ProposalStatus::Pending)
                .expect("count pending after withdraw"),
            0
        );
        assert_eq!(
            store
                .count_proposals(ProposalStatus::Withdrawn)
                .expect("count withdrawn"),
            1
        );
    }

    #[test]
    fn recovery_phrase_unlocks_and_rewraps() {
        let mut store = Store::open_in_memory().expect("open");
        let (vault, phrase) = store
            .initialize_with_recovery(b"old passphrase", KdfParams::new(256, 2, 1).unwrap())
            .expect("initialize");
        assert!(store.has_recovery().expect("recovery flag"));
        assert_eq!(phrase.split_whitespace().count(), 24);

        let item = payload();
        store
            .insert_item(&vault, ItemType::Password, &item)
            .expect("insert");

        let recovered = store
            .recover(
                &phrase,
                b"new passphrase",
                KdfParams::new(256, 2, 1).unwrap(),
            )
            .expect("recover");
        assert_eq!(vault.expose(), recovered.expose());

        assert!(store.unlock(b"old passphrase").is_err());
        let unlocked = store.unlock(b"new passphrase").expect("new passphrase");
        assert_eq!(vault.expose(), unlocked.expose());
    }

    #[test]
    fn recovery_rejects_a_bad_checksum() {
        let mut store = Store::open_in_memory().expect("open");
        let (_vault, phrase) = store
            .initialize_with_recovery(b"passphrase", KdfParams::new(256, 2, 1).unwrap())
            .expect("initialize");
        let mut words: Vec<&str> = phrase.split_whitespace().collect();
        words[23] = "abandon";
        assert!(
            store
                .recover(
                    &words.join(" "),
                    b"new passphrase",
                    KdfParams::new(256, 2, 1).unwrap()
                )
                .is_err()
        );
    }

    #[test]
    fn item_round_trip() {
        let (mut store, vault) = initialized();
        let id = store
            .insert_item(&vault, ItemType::Password, &payload())
            .unwrap();

        let listed = store.list_items().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, id);
        assert_eq!(listed[0].version, 1);

        let stored = store.get_item(&vault, &id).unwrap();
        assert_eq!(stored.payload, payload());

        let mut changed = payload();
        changed.secret = b"a new secret".to_vec();
        let version = store.update_item(&vault, &id, &changed).unwrap();
        assert_eq!(version, 2);

        let stored = store.get_item(&vault, &id).unwrap();
        assert_eq!(stored.version, 2);
        assert_eq!(stored.payload.secret, b"a new secret");

        let renamed = store.rename_item(&vault, &id, "Renamed").unwrap();
        assert_eq!(renamed.version, 3);
        assert_eq!(renamed.payload.name, "Renamed");
        assert_eq!(renamed.payload.secret, b"a new secret");

        store.delete_item(&id).unwrap();
        assert_eq!(store.count().unwrap(), 0);
        assert!(matches!(
            store.get_item(&vault, &id),
            Err(StoreError::NotFound)
        ));
    }

    #[test]
    fn host_keys_are_public_metadata_and_replace_by_host_port_type() {
        let (mut store, _vault) = initialized();
        let first = store
            .upsert_host_key(
                "service.example",
                22,
                "ssh-ed25519",
                "AAAAC3NzaC1lZDI1NTE5AAAAIFirst",
                "SHA256:first",
                None,
                None,
            )
            .expect("first host key");
        assert_eq!(first.host, "service.example");
        assert_eq!(first.port, 22);

        let replaced = store
            .upsert_host_key(
                "service.example",
                22,
                "ssh-ed25519",
                "AAAAC3NzaC1lZDI1NTE5AAAAISecond",
                "SHA256:second",
                None,
                None,
            )
            .expect("replace host key");
        assert_eq!(replaced.id, first.id, "rotation keeps the same row");
        assert_eq!(replaced.fingerprint, "SHA256:second");

        let listed = store.host_keys_for("service.example", 22).expect("list");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].public_key, "AAAAC3NzaC1lZDI1NTE5AAAAISecond");

        store.delete_host_key(&replaced.id).expect("delete");
        assert!(
            store
                .host_keys_for("service.example", 22)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn schema_19_migrates_to_host_keys_without_losing_rows() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.db");
        let mut store = Store::open(&path).unwrap();
        let _vault = store
            .initialize(b"passphrase", KdfParams::new(256, 2, 1).unwrap())
            .unwrap();
        store.conn.execute("DROP TABLE host_keys", []).unwrap();
        meta_insert(&store.conn, "schema_version", b"19").unwrap();
        drop(store);

        let store = Store::open(&path).unwrap();
        assert_eq!(
            meta_get(&store.conn, "schema_version").unwrap().as_deref(),
            Some(SCHEMA_VERSION.as_bytes())
        );
        let table: String = store
            .conn
            .query_row(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'host_keys'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(table, "host_keys");
    }

    #[test]
    fn schema_20_adds_agent_group_unlock() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.db");
        let mut store = Store::open(&path).unwrap();
        let _vault = store
            .initialize(b"passphrase", KdfParams::new(256, 2, 1).unwrap())
            .unwrap();
        store
            .conn
            .execute_batch(
                "DROP TABLE agent_group_unlock_wraps;
                 DROP TABLE agent_group_unlock_vault;
                 DROP TABLE agent_group_unlock_keys;
                 ALTER TABLE agent_groups DROP COLUMN can_unlock;",
            )
            .unwrap();
        meta_insert(&store.conn, "schema_version", b"20").unwrap();
        drop(store);

        let store = Store::open(&path).unwrap();
        assert_eq!(
            meta_get(&store.conn, "schema_version").unwrap().as_deref(),
            Some(SCHEMA_VERSION.as_bytes())
        );
        assert!(column_exists(&store.conn, "agent_groups", "can_unlock").unwrap());
        for table in [
            "agent_group_unlock_keys",
            "agent_group_unlock_vault",
            "agent_group_unlock_wraps",
        ] {
            let found: String = store
                .conn
                .query_row(
                    "SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?1",
                    params![table],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(found, table);
        }
        let group = store
            .create_agent_group("Legacy unlock", None, &[], false)
            .expect("create after migration");
        assert!(!group.can_unlock);
    }

    #[test]
    fn wrong_passphrase_is_rejected() {
        let (store, _vault) = initialized();
        assert!(matches!(store.unlock(b"wrong"), Err(StoreError::Core(_))));
    }

    #[test]
    fn uninitialized_store_refuses_unlock() {
        let store = Store::open_in_memory().unwrap();
        assert!(matches!(
            store.unlock(b"anything"),
            Err(StoreError::NotInitialized)
        ));
    }

    #[test]
    fn plaintext_is_not_in_the_database_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.db");
        let mut store = Store::open(&path).unwrap();
        let vault = store
            .initialize(b"passphrase", KdfParams::new(256, 2, 1).unwrap())
            .unwrap();

        let mut item = payload();
        item.name = "UNIQUE_NAME_9f2c".into();
        item.secret = b"UNIQUE_SECRET_7d1a".to_vec();
        store
            .insert_item(&vault, ItemType::Password, &item)
            .unwrap();
        store.checkpoint().unwrap();
        drop(store);

        let main = std::fs::read(&path).unwrap();
        assert!(!contains(&main, b"UNIQUE_NAME_9f2c"));
        assert!(!contains(&main, b"UNIQUE_SECRET_7d1a"));

        let wal = path.with_extension("db-wal");
        if let Ok(bytes) = std::fs::read(&wal) {
            assert!(!contains(&bytes, b"UNIQUE_NAME_9f2c"));
            assert!(!contains(&bytes, b"UNIQUE_SECRET_7d1a"));
        }
    }

    #[test]
    fn tampered_blob_is_rejected() {
        let (store, vault) = initialized();
        let id = store
            .insert_item(&vault, ItemType::Note, &payload())
            .unwrap();
        store
            .conn
            .execute(
                "UPDATE items SET blob = ?1 WHERE id = ?2",
                params![b"v1:xchacha20poly1305:AAAA:AAAA".as_slice(), &id.0[..]],
            )
            .unwrap();
        assert!(store.get_item(&vault, &id).is_err());
    }

    #[test]
    fn integrity_check_passes() {
        let (store, _vault) = initialized();
        assert!(store.integrity_check().unwrap());
    }

    #[test]
    fn audit_key_is_stable_and_vault_bound() {
        let (store, vault) = initialized();
        let first = store.audit_key(&vault).unwrap().verifying_key_hex();
        let second = store.audit_key(&vault).unwrap().verifying_key_hex();
        assert_eq!(first, second);
    }

    #[test]
    fn season_window_uses_its_timezone_and_days() {
        let season = Season {
            agent_id: "agent".into(),
            mode: SeasonMode::Window,
            days: 1 << 0,
            start_minute: 9 * 60,
            end_minute: 17 * 60,
            timezone: "America/New_York".into(),
            expires_at: Some("2026-12-31T00:00:00Z".into()),
            auto_delete_at: None,
            updated_at: "2026-12-14T00:00:00Z".into(),
        };
        let monday_10 = OffsetDateTime::parse("2026-12-14T15:00:00Z", &Rfc3339).unwrap();
        let monday_18 = OffsetDateTime::parse("2026-12-14T23:00:00Z", &Rfc3339).unwrap();
        let sunday_10 = OffsetDateTime::parse("2026-12-20T15:00:00Z", &Rfc3339).unwrap();
        assert!(season.allows(monday_10));
        assert!(!season.allows(monday_18));
        assert!(!season.allows(sunday_10));
        assert!(!season.allows(OffsetDateTime::parse("2027-01-01T00:00:00Z", &Rfc3339).unwrap()));
    }

    #[test]
    fn item_type_use_modes_are_explicit() {
        assert!(ItemType::Password.supports_use_mode(UseMode::Proxy));
        assert!(ItemType::Password.supports_use_mode(UseMode::SshExec));
        assert!(ItemType::Token.supports_use_mode(UseMode::Proxy));
        assert!(!ItemType::Token.supports_use_mode(UseMode::SshExec));
        assert!(ItemType::SshKey.supports_use_mode(UseMode::SshExec));
        assert!(!ItemType::SshKey.supports_use_mode(UseMode::Proxy));
        assert!(ItemType::Cisco.supports_use_mode(UseMode::SshExec));
        assert!(!ItemType::Cisco.supports_use_mode(UseMode::Proxy));
        assert_eq!(ItemType::Snmp.use_modes(), &[UseMode::Snmp]);
        assert_eq!(ItemType::Cisco.as_str(), "cisco");
        assert_eq!(ItemType::Snmp.as_str(), "snmp");
        assert_eq!(ItemType::parse("cisco").unwrap(), ItemType::Cisco);
        assert_eq!(ItemType::parse("snmp").unwrap(), ItemType::Snmp);
        assert_eq!(ItemType::Note.use_modes(), &[]);
        assert_eq!(UseMode::SshExec.as_str(), "ssh_exec");
        assert_eq!(UseMode::Snmp.as_str(), "snmp");
    }

    #[test]
    fn season_round_trips_and_auto_delete_is_due() {
        let (store, _vault) = initialized();
        let key = crate::AgentKey::generate();
        let agent = store
            .create_agent("seasonal", &key.verifying_key_hex())
            .unwrap();
        let season = Season {
            agent_id: agent.id.clone(),
            mode: SeasonMode::Always,
            days: 0b0111_1111,
            start_minute: 0,
            end_minute: 23 * 60 + 59,
            timezone: "America/New_York".into(),
            expires_at: None,
            auto_delete_at: Some("2026-12-31T00:00:00Z".into()),
            updated_at: "2026-12-14T00:00:00Z".into(),
        };
        store.set_agent_season(&season).unwrap();
        assert_eq!(store.get_agent_season(&agent.id).unwrap(), Some(season));
        assert!(
            store
                .agents_due_for_deletion("2026-12-30T23:59:59Z")
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            store
                .agents_due_for_deletion("2026-12-31T00:00:00Z")
                .unwrap(),
            vec![agent.id.clone()]
        );
        store.delete_agent(&agent.id).unwrap();
        assert_eq!(store.get_agent_season(&agent.id).unwrap(), None);
    }

    #[test]
    fn legacy_policy_body_allow_redeem_is_ignored() {
        let (store, vault) = initialized();
        let item = store
            .insert_item(&vault, ItemType::Password, &payload())
            .expect("item");
        let key = crate::AgentKey::generate();
        let agent = store
            .create_agent("legacy-agent", &key.verifying_key_hex())
            .expect("agent");
        let policy = store
            .set_policy(&vault, &agent.id, &item, GrantMode::Grant, false, None)
            .expect("policy");
        let legacy_body =
            serde_json::json!({"mode": "grant", "high_risk": false, "allow_redeem": true});
        let plaintext = serde_json::to_vec(&legacy_body).expect("legacy body");
        let envelope = seal_secret(&vault, POLICY_AAD, &plaintext).expect("seal legacy");
        store
            .conn
            .execute(
                "UPDATE policies SET version = 1, blob = ?1 WHERE id = ?2",
                params![
                    Envelope::Aead(envelope).encode().as_bytes(),
                    policy.id.as_str()
                ],
            )
            .expect("write legacy body");

        let migrated = store
            .policy_for(&vault, &agent.id, &item)
            .expect("policy")
            .expect("present");
        assert_eq!(migrated.mode, GrantMode::Grant);
        assert!(!migrated.high_risk);
    }

    fn contains(haystack: &[u8], needle: &[u8]) -> bool {
        haystack
            .windows(needle.len())
            .any(|window| window == needle)
    }
}
