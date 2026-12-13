//! ML-KEM-768 helpers for agent key delivery.
//!
//! ML-DSA signs agent requests. ML-KEM is the confidentiality half: Lotus
//! encapsulates a group unlock key to the agent's encapsulation key, and only
//! the holder of the corresponding decapsulation key can recover it.

use ml_kem::{
    MlKem768,
    kem::{Decapsulate, Encapsulate, Kem, KeyExport, KeyInit, TryKeyInit},
};
use zeroize::Zeroizing;

use crate::error::Error;

pub const MLKEM768_PUBLIC_KEY_LEN: usize = 1184;
pub const MLKEM768_SEED_LEN: usize = 64;
pub const MLKEM768_CIPHERTEXT_LEN: usize = 1088;
pub const MLKEM768_SHARED_KEY_LEN: usize = 32;

/// An agent-held ML-KEM-768 decapsulation key.
pub struct AgentKemKey {
    decapsulation: <MlKem768 as Kem>::DecapsulationKey,
}

impl AgentKemKey {
    pub fn generate() -> Self {
        let (decapsulation, _encapsulation) = MlKem768::generate_keypair();
        Self { decapsulation }
    }

    pub fn from_seed(seed: &[u8]) -> Result<Self, Error> {
        if seed.len() != MLKEM768_SEED_LEN {
            return Err(Error::UnsupportedSuite("bad agent KEM seed".into()));
        }
        let decapsulation = <MlKem768 as Kem>::DecapsulationKey::new_from_slice(seed)
            .map_err(|_| Error::UnsupportedSuite("bad agent KEM seed".into()))?;
        Ok(Self { decapsulation })
    }

    pub fn seed_hex(&self) -> String {
        hex::encode(self.decapsulation.to_bytes().as_slice())
    }

    pub fn public_key_hex(&self) -> String {
        hex::encode(self.decapsulation.encapsulation_key().to_bytes().as_slice())
    }

    /// Recover the 32-byte shared secret for a ciphertext produced by
    /// [`encapsulate`].
    pub fn decapsulate(&self, ciphertext: &[u8]) -> Result<[u8; MLKEM768_SHARED_KEY_LEN], Error> {
        if ciphertext.len() != MLKEM768_CIPHERTEXT_LEN {
            return Err(Error::UnsupportedSuite("bad ML-KEM ciphertext".into()));
        }
        let shared = self
            .decapsulation
            .decapsulate_slice(ciphertext)
            .map_err(|_| Error::UnsupportedSuite("bad ML-KEM ciphertext".into()))?;
        let mut out = [0u8; MLKEM768_SHARED_KEY_LEN];
        out.copy_from_slice(shared.as_slice());
        Ok(out)
    }
}

/// Validate an ML-KEM-768 encapsulation key in hex form.
pub fn valid_public_key_hex(public_key_hex: &str) -> bool {
    let Ok(bytes) = hex::decode(public_key_hex) else {
        return false;
    };
    bytes.len() == MLKEM768_PUBLIC_KEY_LEN
        && <MlKem768 as Kem>::EncapsulationKey::new_from_slice(&bytes).is_ok()
}

/// Encapsulate a fresh shared secret to an agent's ML-KEM-768 public key.
/// Returns the ciphertext (hex) and the shared secret.
pub fn encapsulate(
    public_key_hex: &str,
) -> Result<(String, Zeroizing<[u8; MLKEM768_SHARED_KEY_LEN]>), Error> {
    let bytes = hex::decode(public_key_hex)
        .map_err(|_| Error::UnsupportedSuite("bad agent KEM public key".into()))?;
    let encapsulation = <MlKem768 as Kem>::EncapsulationKey::new_from_slice(&bytes)
        .map_err(|_| Error::UnsupportedSuite("bad agent KEM public key".into()))?;
    let (ciphertext, shared) = encapsulation.encapsulate();
    let mut secret = Zeroizing::new([0u8; MLKEM768_SHARED_KEY_LEN]);
    secret.copy_from_slice(shared.as_slice());
    Ok((hex::encode(ciphertext.as_slice()), secret))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kem_round_trip() {
        let key = AgentKemKey::generate();
        let public = key.public_key_hex();
        assert!(valid_public_key_hex(&public));
        let (ciphertext, sent) = encapsulate(&public).expect("encapsulate");
        let received = key.decapsulate(&hex::decode(ciphertext).unwrap()).unwrap();
        assert_eq!(sent.as_slice(), &received);
    }

    #[test]
    fn seed_round_trip() {
        let key = AgentKemKey::generate();
        let seed = key.seed_hex();
        let restored = AgentKemKey::from_seed(&hex::decode(seed).unwrap()).unwrap();
        assert_eq!(key.public_key_hex(), restored.public_key_hex());
    }
}
