#![deny(unsafe_code)]
//! Core of Lotus Bearer: keys, envelopes, items, policy and the audit chain.
//!
//! This crate is the only place that touches plaintext secrets. It has no
//! network code and no async runtime. See `docs/security-architecture.md` for
//! the invariants the implementation must satisfy.
//!
//! `unsafe` is denied crate-wide. The one exception is the `mlock`/`munlock`
//! FFI in `secret.rs`, which is scoped with `#[allow(unsafe_code)]` and audited.

pub mod aead;
pub mod agent;
pub mod audit;
pub mod backup;
pub mod envelope;
pub mod error;
pub mod item;
pub mod kdf;
pub mod kem;
pub mod recovery;
pub mod secret;
pub mod store;
pub mod vault;

pub use agent::{
    Agent, AgentAccessMode, AgentAuthProof, AgentKey, AgentRequest, AgentStatus, AgentUnlockMode,
    ExecRequest, FormLogin, Grant, GrantMode, GrantStatus, Policy, ProposalRequest, ProxyAuth,
    ProxyPolicy, ProxyRequest, SignedAgentRequest, SignedCertificateRequest, SignedExecRequest,
    SignedProposalRequest, SignedProxyRequest, SignedSnmpRequest, SnmpOperation, SnmpRequest,
    verify as verify_agent_signature,
};
pub use audit::{
    ActorType, AuditEvent, AuditKey, AuditLog, Decision, DetailValue, EventInput, Source, Surface,
    VerifyReport, verify_bundle, verify_bundle_with_key,
};
pub use backup::{
    BackupConfig, BackupDestination, BackupDestinationKind, BackupError, BackupFrequency,
    BackupManifest, BackupPruneConfig, BackupSchedule, BackupStatus, create_bundle, restore_bundle,
    restore_bundle_with_key, verify_backup, verify_backup_with_key,
};
pub use envelope::Envelope;
pub use error::Error;
pub use kdf::KdfParams;
pub use recovery::{RecoveryEnvelope, RecoveryKey};
pub use secret::{ItemKey, RootKey, VaultKey};
pub use store::{
    AgentEnrollment, AgentUnlockWrap, Asset, AssetGroup, AssetKind, Group, GroupAccessMode,
    GroupLayoutEntry, GroupLayoutInput, GroupSeason, HostKey, ItemId, ItemPayload, ItemSummary,
    ItemType, Proposal, ProposalStatus, Season, SeasonMode, Store, StoreError, StoredItem, UseMode,
};
pub use vault::{create_vault, unlock_vault, wrap_vault_key};

/// The crate version, taken from `Cargo.toml`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// A trivial readiness probe used by the M0 scaffold.
pub fn health() -> &'static str {
    "ok"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_is_not_empty() {
        assert!(!VERSION.is_empty());
    }

    #[test]
    fn health_is_ok() {
        assert_eq!(health(), "ok");
    }

    #[test]
    fn end_to_end_unlock_and_item_round_trip() {
        let params = KdfParams::new(256, 2, 1).expect("fast test params");
        let (vault, envelope) = create_vault(b"passphrase", params).expect("create vault");
        let unlocked = unlock_vault(b"passphrase", &envelope).expect("unlock vault");
        let id = [42u8; 16];
        let item = item::seal_item(&unlocked, &id, 1, b"the secret").expect("seal item");
        let plaintext = item::open_item(&unlocked, &id, 1, &item).expect("open item");
        assert_eq!(plaintext, b"the secret");
        assert_eq!(vault.expose().len(), 32);
    }
}
