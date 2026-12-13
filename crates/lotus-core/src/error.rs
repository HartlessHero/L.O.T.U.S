use thiserror::Error;

/// Errors returned by the core crypto and envelope layer.
#[derive(Debug, Error)]
pub enum Error {
    #[error("unsupported envelope version: {0}")]
    UnsupportedVersion(String),

    #[error("unsupported envelope suite: {0}")]
    UnsupportedSuite(String),

    #[error("malformed envelope: {0}")]
    MalformedEnvelope(&'static str),

    #[error("invalid key material")]
    InvalidKey,

    #[error("invalid KDF parameters")]
    InvalidKdfParams,

    #[error("authentication failed")]
    AuthenticationFailed,

    #[error("randomness unavailable")]
    Randomness,

    #[error("memory could not be locked")]
    MemoryLock,

    #[error("invalid recovery phrase")]
    InvalidRecoveryPhrase,

    #[error("key derivation failed")]
    KeyDerivation,
}
