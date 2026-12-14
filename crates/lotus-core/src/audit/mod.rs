//! The audit chain: canonical events, append-only segments, signed checkpoints
//! and offline verification.

mod chain;
mod event;
mod verify;

pub use chain::{AuditKey, AuditLog, Checkpoint, CheckpointFile};
pub use event::{
    ActorType, AuditEvent, Decision, DetailValue, EventInput, Source, Surface, ZERO_HASH,
    canonical_json, hash_value,
};
pub use verify::{VerifyReport, verify_bundle, verify_bundle_with_key};

use thiserror::Error;

#[derive(Debug, Error)]
pub enum AuditError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),

    #[error("json: {0}")]
    Json(#[from] serde_json::Error),

    #[error("invalid audit event: {0}")]
    Invalid(&'static str),

    #[error("broken chain at seq {seq}: {reason}")]
    Chain { seq: u64, reason: String },

    #[error("checkpoint: {0}")]
    Checkpoint(String),

    #[error("signature: {0}")]
    Signature(String),

    #[error("crypto: {0}")]
    Crypto(String),

    #[error("bundle: {0}")]
    Bundle(String),

    #[error("audit log is poisoned")]
    Poisoned,
}
