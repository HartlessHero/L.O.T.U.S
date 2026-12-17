use std::fmt;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

use crate::aead;
use crate::error::Error;
use crate::kdf::KdfParams;

pub const VERSION_V1: &str = "v1";
pub const VERSION_V2: &str = "v2";
pub const SUITE_ARGON2ID: &str = "argon2id";
pub const SUITE_XCHACHA20POLY1305: &str = "xchacha20poly1305";
pub const SUITE_HYBRID: &str = "hybrid-x25519-mlkem768";

pub const SALT_LEN: usize = 16;

/// A passphrase-wrapped key: Argon2id parameters plus an XChaCha20-Poly1305 ciphertext.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PassphraseEnvelope {
    pub params: KdfParams,
    pub salt: [u8; SALT_LEN],
    pub nonce: [u8; aead::NONCE_LEN],
    pub ciphertext: Vec<u8>,
}

/// A key or item encrypted under an already-derived key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AeadEnvelope {
    pub nonce: [u8; aead::NONCE_LEN],
    pub ciphertext: Vec<u8>,
}

/// A reserved hybrid agent envelope. The `v2` format is parsed and preserved
/// so the parser stays strict and ready; nothing produces it yet and the
/// current agent unlock path uses `kem::encapsulate` directly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HybridEnvelope {
    pub ephemeral_key: Vec<u8>,
    pub kem_ciphertext: Vec<u8>,
    pub nonce: [u8; aead::NONCE_LEN],
    pub ciphertext: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Envelope {
    Passphrase(PassphraseEnvelope),
    Aead(AeadEnvelope),
    Hybrid(HybridEnvelope),
}

impl Envelope {
    /// Parse a tagged envelope. Unknown versions and suites are rejected, not guessed.
    pub fn parse(input: &str) -> Result<Self, Error> {
        let parts: Vec<&str> = input.split(':').collect();
        if parts.len() < 2 {
            return Err(Error::MalformedEnvelope("too few fields"));
        }

        match (parts[0], parts[1]) {
            (VERSION_V1, SUITE_ARGON2ID) => {
                if parts.len() != 6 {
                    return Err(Error::MalformedEnvelope("wrong field count"));
                }
                let params = KdfParams::parse(parts[2])?;
                let salt = fixed::<SALT_LEN>(parts[3], "bad salt")?;
                let nonce = fixed::<{ aead::NONCE_LEN }>(parts[4], "bad nonce")?;
                let ciphertext = decode(parts[5])?;
                if ciphertext.len() < aead::TAG_LEN {
                    return Err(Error::MalformedEnvelope("ciphertext too short"));
                }
                Ok(Self::Passphrase(PassphraseEnvelope {
                    params,
                    salt,
                    nonce,
                    ciphertext,
                }))
            }
            (VERSION_V1, SUITE_XCHACHA20POLY1305) => {
                if parts.len() != 4 {
                    return Err(Error::MalformedEnvelope("wrong field count"));
                }
                let nonce = fixed::<{ aead::NONCE_LEN }>(parts[2], "bad nonce")?;
                let ciphertext = decode(parts[3])?;
                if ciphertext.len() < aead::TAG_LEN {
                    return Err(Error::MalformedEnvelope("ciphertext too short"));
                }
                Ok(Self::Aead(AeadEnvelope { nonce, ciphertext }))
            }
            (VERSION_V2, SUITE_HYBRID) => {
                if parts.len() != 6 {
                    return Err(Error::MalformedEnvelope("wrong field count"));
                }
                let ephemeral_key = decode(parts[2])?;
                let kem_ciphertext = decode(parts[3])?;
                let nonce = fixed::<{ aead::NONCE_LEN }>(parts[4], "bad nonce")?;
                let ciphertext = decode(parts[5])?;
                if ciphertext.len() < aead::TAG_LEN {
                    return Err(Error::MalformedEnvelope("ciphertext too short"));
                }
                Ok(Self::Hybrid(HybridEnvelope {
                    ephemeral_key,
                    kem_ciphertext,
                    nonce,
                    ciphertext,
                }))
            }
            (VERSION_V1 | VERSION_V2, suite) => Err(Error::UnsupportedSuite(suite.to_string())),
            (version, _) => Err(Error::UnsupportedVersion(version.to_string())),
        }
    }
}

impl fmt::Display for Envelope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Passphrase(e) => write!(
                f,
                "{}:{}:{}:{}:{}:{}",
                VERSION_V1,
                SUITE_ARGON2ID,
                e.params.token(),
                encode(&e.salt),
                encode(&e.nonce),
                encode(&e.ciphertext)
            ),
            Self::Aead(e) => write!(
                f,
                "{}:{}:{}:{}",
                VERSION_V1,
                SUITE_XCHACHA20POLY1305,
                encode(&e.nonce),
                encode(&e.ciphertext)
            ),
            Self::Hybrid(e) => write!(
                f,
                "{}:{}:{}:{}:{}:{}",
                VERSION_V2,
                SUITE_HYBRID,
                encode(&e.ephemeral_key),
                encode(&e.kem_ciphertext),
                encode(&e.nonce),
                encode(&e.ciphertext)
            ),
        }
    }
}

impl Envelope {
    pub fn encode(&self) -> String {
        self.to_string()
    }
}

fn encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

fn decode(value: &str) -> Result<Vec<u8>, Error> {
    if value.is_empty() {
        return Err(Error::MalformedEnvelope("empty base64 field"));
    }
    URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| Error::MalformedEnvelope("bad base64"))
}

fn fixed<const N: usize>(value: &str, error: &'static str) -> Result<[u8; N], Error> {
    let bytes = decode(value)?;
    bytes
        .try_into()
        .map_err(|_| Error::MalformedEnvelope(error))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn passphrase() -> PassphraseEnvelope {
        PassphraseEnvelope {
            params: KdfParams::new(256, 2, 1).unwrap(),
            salt: [1u8; SALT_LEN],
            nonce: [2u8; aead::NONCE_LEN],
            ciphertext: vec![3u8; 48],
        }
    }

    #[test]
    fn passphrase_round_trips() {
        let envelope = Envelope::Passphrase(passphrase());
        let encoded = envelope.encode();
        assert_eq!(Envelope::parse(&encoded).unwrap(), envelope);
    }

    #[test]
    fn aead_round_trips() {
        let envelope = Envelope::Aead(AeadEnvelope {
            nonce: [4u8; aead::NONCE_LEN],
            ciphertext: vec![5u8; 40],
        });
        assert_eq!(Envelope::parse(&envelope.encode()).unwrap(), envelope);
    }

    #[test]
    fn hybrid_round_trips() {
        let envelope = Envelope::Hybrid(HybridEnvelope {
            ephemeral_key: vec![6u8; 64],
            kem_ciphertext: vec![7u8; 64],
            nonce: [8u8; aead::NONCE_LEN],
            ciphertext: vec![9u8; 48],
        });
        assert_eq!(Envelope::parse(&envelope.encode()).unwrap(), envelope);
    }

    #[test]
    fn rejects_unknown_version() {
        assert!(matches!(
            Envelope::parse("v9:argon2id:m=256,t=2,p=1:x:y:z"),
            Err(Error::UnsupportedVersion(v)) if v == "v9"
        ));
    }

    #[test]
    fn rejects_unknown_suite() {
        assert!(matches!(
            Envelope::parse("v1:magic:abc:def"),
            Err(Error::UnsupportedSuite(s)) if s == "magic"
        ));
    }

    #[test]
    fn rejects_truncated_and_bad_base64() {
        assert!(matches!(
            Envelope::parse("v1:xchacha20poly1305:AAAA"),
            Err(Error::MalformedEnvelope("wrong field count"))
        ));
        assert!(matches!(
            Envelope::parse("v1:xchacha20poly1305:!!!!:AAAA"),
            Err(Error::MalformedEnvelope(_))
        ));
    }

    #[test]
    fn rejects_short_ciphertext() {
        let encoded = format!(
            "v1:xchacha20poly1305:{}:{}",
            encode(&[0u8; 24]),
            encode(&[0u8; 8])
        );
        assert!(matches!(
            Envelope::parse(&encoded),
            Err(Error::MalformedEnvelope("ciphertext too short"))
        ));
    }

    #[test]
    fn rejects_bad_salt_length() {
        let encoded = format!(
            "v1:argon2id:m=256,t=2,p=1:{}:{}:{}",
            encode(&[0u8; 8]),
            encode(&[0u8; 24]),
            encode(&[0u8; 40])
        );
        assert!(matches!(
            Envelope::parse(&encoded),
            Err(Error::MalformedEnvelope("bad salt"))
        ));
    }

    #[test]
    fn rejects_too_few_fields_with_the_right_error() {
        assert!(matches!(
            Envelope::parse("v1"),
            Err(Error::MalformedEnvelope("too few fields"))
        ));
        assert!(matches!(
            Envelope::parse("v1:argon2id"),
            Err(Error::MalformedEnvelope("wrong field count"))
        ));
    }

    #[test]
    fn ciphertext_must_be_at_least_a_tag() {
        let short_passphrase = format!(
            "v1:argon2id:m=256,t=2,p=1:{}:{}:{}",
            encode(&[0u8; 16]),
            encode(&[0u8; 24]),
            encode(&[0u8; 8])
        );
        assert!(matches!(
            Envelope::parse(&short_passphrase),
            Err(Error::MalformedEnvelope("ciphertext too short"))
        ));
        let exact_passphrase = format!(
            "v1:argon2id:m=256,t=2,p=1:{}:{}:{}",
            encode(&[0u8; 16]),
            encode(&[0u8; 24]),
            encode(&[0u8; 16])
        );
        assert!(Envelope::parse(&exact_passphrase).is_ok());

        let short_aead = format!(
            "v1:xchacha20poly1305:{}:{}",
            encode(&[0u8; 24]),
            encode(&[0u8; 8])
        );
        assert!(matches!(
            Envelope::parse(&short_aead),
            Err(Error::MalformedEnvelope("ciphertext too short"))
        ));
        let exact_aead = format!(
            "v1:xchacha20poly1305:{}:{}",
            encode(&[0u8; 24]),
            encode(&[0u8; 16])
        );
        assert!(Envelope::parse(&exact_aead).is_ok());

        let short_hybrid = format!(
            "v2:hybrid-x25519-mlkem768:{}:{}:{}:{}",
            encode(&[1u8; 32]),
            encode(&[2u8; 32]),
            encode(&[0u8; 24]),
            encode(&[0u8; 8])
        );
        assert!(matches!(
            Envelope::parse(&short_hybrid),
            Err(Error::MalformedEnvelope("ciphertext too short"))
        ));
        let exact_hybrid = format!(
            "v2:hybrid-x25519-mlkem768:{}:{}:{}:{}",
            encode(&[1u8; 32]),
            encode(&[2u8; 32]),
            encode(&[0u8; 24]),
            encode(&[0u8; 16])
        );
        assert!(Envelope::parse(&exact_hybrid).is_ok());
    }

    #[test]
    fn rejects_an_empty_hybrid_kem_field() {
        let empty_ephemeral = format!(
            "v2:hybrid-x25519-mlkem768::{}:{}:{}",
            encode(&[1u8; 32]),
            encode(&[0u8; 24]),
            encode(&[0u8; 16])
        );
        assert!(matches!(
            Envelope::parse(&empty_ephemeral),
            Err(Error::MalformedEnvelope("empty base64 field"))
        ));
        let empty_kem = format!(
            "v2:hybrid-x25519-mlkem768:{}::{}:{}",
            encode(&[1u8; 32]),
            encode(&[0u8; 24]),
            encode(&[0u8; 16])
        );
        assert!(matches!(
            Envelope::parse(&empty_kem),
            Err(Error::MalformedEnvelope("empty base64 field"))
        ));
    }
}
