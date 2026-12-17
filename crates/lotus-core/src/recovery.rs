//! Recovery phrase: a 256-bit key encoded as 24 checksummed words, and a
//! second wrap of the vault key under that key.
//!
//! The encoding is the BIP-39 English word list and checksum layout. The
//! recovery key is independent of the passphrase; changing the passphrase
//! never touches item ciphertext.

use std::fmt;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use sha2::{Digest, Sha256};

use crate::aead;
use crate::error::Error;
use crate::secret::{SecretBytes, VaultKey};

const WORDS: &str = include_str!("recovery_words.txt");
const RECOVERY_AAD: &[u8] = b"lotus-bearer:recovery-key:v1";
const RECOVERY_PREFIX: &str = "v1:recovery";

/// A 256-bit recovery key. Mlocked, zeroized on drop, never printed.
pub struct RecoveryKey(SecretBytes);

impl RecoveryKey {
    pub fn generate() -> Result<Self, Error> {
        let mut bytes = [0u8; 32];
        getrandom::fill(&mut bytes).map_err(|_| Error::Randomness)?;
        Ok(Self(SecretBytes::new(bytes.to_vec())?))
    }

    pub fn from_phrase(phrase: &str) -> Result<Self, Error> {
        let mut entropy = decode_phrase(phrase)?;
        let key = SecretBytes::new(entropy.to_vec())?;
        entropy.zeroize();
        Ok(Self(key))
    }

    pub fn phrase(&self) -> Result<String, Error> {
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(self.0.expose());
        let phrase = encode_phrase(&bytes)?;
        bytes.zeroize();
        Ok(phrase)
    }

    pub(crate) fn expose(&self) -> &[u8] {
        self.0.expose()
    }
}

impl fmt::Debug for RecoveryKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecoveryKey(<redacted>)")
    }
}

use zeroize::Zeroize;

/// The second wrap of the vault key. This is deliberately its own tagged
/// format so it can never be mistaken for a passphrase or item envelope.
pub struct RecoveryEnvelope {
    nonce: [u8; aead::NONCE_LEN],
    ciphertext: Vec<u8>,
}

impl RecoveryEnvelope {
    pub fn encode(&self) -> String {
        let mut bytes = Vec::with_capacity(self.nonce.len() + self.ciphertext.len());
        bytes.extend_from_slice(&self.nonce);
        bytes.extend_from_slice(&self.ciphertext);
        format!("{RECOVERY_PREFIX}:{}", URL_SAFE_NO_PAD.encode(bytes))
    }

    pub fn parse(value: &str) -> Result<Self, Error> {
        let mut parts = value.split(':');
        if parts.next() != Some("v1") || parts.next() != Some("recovery") {
            return Err(Error::MalformedEnvelope("recovery prefix"));
        }
        let encoded = parts
            .next()
            .ok_or(Error::MalformedEnvelope("recovery payload"))?;
        if parts.next().is_some() {
            return Err(Error::MalformedEnvelope("recovery trailing data"));
        }
        let bytes = URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|_| Error::MalformedEnvelope("recovery base64"))?;
        if bytes.len() <= aead::NONCE_LEN + aead::TAG_LEN {
            return Err(Error::MalformedEnvelope("recovery length"));
        }
        let mut nonce = [0u8; aead::NONCE_LEN];
        nonce.copy_from_slice(&bytes[..aead::NONCE_LEN]);
        Ok(Self {
            nonce,
            ciphertext: bytes[aead::NONCE_LEN..].to_vec(),
        })
    }
}

pub fn wrap_vault(vault: &VaultKey, recovery: &RecoveryKey) -> Result<RecoveryEnvelope, Error> {
    let mut nonce = [0u8; aead::NONCE_LEN];
    getrandom::fill(&mut nonce).map_err(|_| Error::Randomness)?;
    let ciphertext = aead::seal(recovery.expose(), &nonce, RECOVERY_AAD, vault.expose())?;
    Ok(RecoveryEnvelope { nonce, ciphertext })
}

pub fn unwrap_vault(
    envelope: &RecoveryEnvelope,
    recovery: &RecoveryKey,
) -> Result<VaultKey, Error> {
    let plaintext = aead::open(
        recovery.expose(),
        &envelope.nonce,
        RECOVERY_AAD,
        &envelope.ciphertext,
    )?;
    VaultKey::from_slice(&plaintext)
}

fn words() -> Vec<&'static str> {
    WORDS
        .lines()
        .map(str::trim)
        .filter(|word| !word.is_empty())
        .collect()
}

fn encode_phrase(entropy: &[u8; 32]) -> Result<String, Error> {
    let list = words();
    if list.len() != 2048 {
        return Err(Error::InvalidRecoveryPhrase);
    }
    let checksum = Sha256::digest(entropy)[0];
    let mut bits = String::with_capacity(264);
    for byte in entropy {
        bits.push_str(&format!("{byte:08b}"));
    }
    bits.push_str(&format!("{checksum:08b}"));
    let mut out = Vec::with_capacity(24);
    for index in 0..24 {
        let start = index * 11;
        let end = start + 11;
        let value = u16::from_str_radix(&bits[start..end], 2)
            .map_err(|_| Error::InvalidRecoveryPhrase)? as usize;
        out.push(list[value]);
    }
    Ok(out.join(" "))
}

fn decode_phrase(phrase: &str) -> Result<[u8; 32], Error> {
    let list = words();
    if list.len() != 2048 {
        return Err(Error::InvalidRecoveryPhrase);
    }
    let normalized = phrase.to_lowercase();
    let parts: Vec<&str> = normalized.split_whitespace().collect();
    if parts.len() != 24 {
        return Err(Error::InvalidRecoveryPhrase);
    }

    let mut bits = String::with_capacity(264);
    for word in parts {
        let index = list
            .iter()
            .position(|candidate| *candidate == word)
            .ok_or(Error::InvalidRecoveryPhrase)?;
        bits.push_str(&format!("{index:011b}"));
    }

    let mut entropy = [0u8; 32];
    for (byte_index, byte) in entropy.iter_mut().enumerate() {
        let start = byte_index * 8;
        *byte = u8::from_str_radix(&bits[start..start + 8], 2)
            .map_err(|_| Error::InvalidRecoveryPhrase)?;
    }
    let expected = Sha256::digest(entropy)[0];
    let actual =
        u8::from_str_radix(&bits[256..264], 2).map_err(|_| Error::InvalidRecoveryPhrase)?;
    if expected != actual {
        return Err(Error::InvalidRecoveryPhrase);
    }
    Ok(entropy)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn phrase_round_trip_and_checksum() {
        let key = RecoveryKey::generate().expect("key");
        let phrase = key.phrase().expect("phrase");
        assert_eq!(phrase.split_whitespace().count(), 24);
        let recovered = RecoveryKey::from_phrase(&phrase).expect("recover");
        assert_eq!(key.expose(), recovered.expose());

        let mut bad = phrase
            .split_whitespace()
            .map(str::to_owned)
            .collect::<Vec<_>>();
        let replacement = if bad[23] == "abandon" {
            "ability"
        } else {
            "abandon"
        };
        bad[23] = replacement.to_owned();
        assert!(matches!(
            RecoveryKey::from_phrase(&bad.join(" ")),
            Err(Error::InvalidRecoveryPhrase)
        ));
        assert!(matches!(
            RecoveryKey::from_phrase("too short"),
            Err(Error::InvalidRecoveryPhrase)
        ));
    }

    #[test]
    fn recovery_wrap_round_trip_and_wrong_key() {
        let vault = VaultKey::generate().expect("vault");
        let key = RecoveryKey::generate().expect("recovery");
        let envelope = wrap_vault(&vault, &key).expect("wrap");
        let encoded = envelope.encode();
        let parsed = RecoveryEnvelope::parse(&encoded).expect("parse");
        let opened = unwrap_vault(&parsed, &key).expect("unwrap");
        assert_eq!(vault.expose(), opened.expose());

        let other = RecoveryKey::generate().expect("other");
        assert!(matches!(
            unwrap_vault(&parsed, &other),
            Err(Error::AuthenticationFailed)
        ));
    }

    #[test]
    fn recovery_envelope_parser_is_strict() {
        assert!(RecoveryEnvelope::parse("v1:recovery:AAAA").is_err());
        assert!(RecoveryEnvelope::parse("v2:recovery:AAAA").is_err());
        assert!(RecoveryEnvelope::parse("v1:recovery:AAAA:BBBB").is_err());
        assert!(RecoveryEnvelope::parse("v1:recovery:!!!!").is_err());
    }

    #[test]
    fn recovery_envelope_rejects_a_truncated_payload() {
        // Exactly nonce + tag bytes is not enough; a payload shorter than that must
        // fail for the same reason.
        for length in [12usize, 30, 36] {
            let payload = URL_SAFE_NO_PAD.encode(vec![0u8; length]);
            let encoded = format!("v1:recovery:{payload}");
            assert!(
                matches!(
                    RecoveryEnvelope::parse(&encoded),
                    Err(Error::MalformedEnvelope("recovery length"))
                ),
                "{length}"
            );
        }
    }

    #[test]
    fn recovery_key_debug_is_redacted() {
        let key = RecoveryKey::generate().expect("key");
        assert_eq!(format!("{key:?}"), "RecoveryKey(<redacted>)");
    }
}
