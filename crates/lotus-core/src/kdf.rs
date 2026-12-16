use argon2::{Algorithm, Argon2, Params, Version};

use crate::error::Error;
use crate::secret::RootKey;

/// Argon2id cost parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    pub m_cost: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl KdfParams {
    /// The deployment default: 256 MiB, three passes, one lane.
    pub const DEFAULT: Self = Self {
        m_cost: 262_144,
        t_cost: 3,
        p_cost: 1,
    };

    pub fn new(m_cost: u32, t_cost: u32, p_cost: u32) -> Result<Self, Error> {
        let params = Self {
            m_cost,
            t_cost,
            p_cost,
        };
        params.validate()?;
        Ok(params)
    }

    fn validate(self) -> Result<(), Error> {
        Params::new(self.m_cost, self.t_cost, self.p_cost, Some(32))
            .map_err(|_| Error::InvalidKdfParams)?;
        Ok(())
    }

    /// Encode as the `m=…,t=…,p=…` token used in the envelope.
    pub fn token(self) -> String {
        format!("m={},t={},p={}", self.m_cost, self.t_cost, self.p_cost)
    }

    /// Parse the `m=…,t=…,p=…` token. Rejects missing, duplicate or unknown keys.
    pub fn parse(token: &str) -> Result<Self, Error> {
        let mut m = None;
        let mut t = None;
        let mut p = None;

        for part in token.split(',') {
            let (key, value) = part.split_once('=').ok_or(Error::InvalidKdfParams)?;
            let value: u32 = value.parse().map_err(|_| Error::InvalidKdfParams)?;
            match key {
                "m" if m.is_none() => m = Some(value),
                "t" if t.is_none() => t = Some(value),
                "p" if p.is_none() => p = Some(value),
                _ => return Err(Error::InvalidKdfParams),
            }
        }

        Self::new(
            m.ok_or(Error::InvalidKdfParams)?,
            t.ok_or(Error::InvalidKdfParams)?,
            p.ok_or(Error::InvalidKdfParams)?,
        )
    }
}

/// Derive the root key from a passphrase and a salt (at least 8 bytes).
pub fn derive_root_key(
    passphrase: &[u8],
    salt: &[u8],
    params: KdfParams,
) -> Result<RootKey, Error> {
    params.validate()?;
    if salt.len() < 8 || salt.len() > 64 {
        return Err(Error::InvalidKdfParams);
    }
    let argon = Argon2::new(
        Algorithm::Argon2id,
        Version::V0x13,
        Params::new(params.m_cost, params.t_cost, params.p_cost, Some(32))
            .map_err(|_| Error::InvalidKdfParams)?,
    );

    let mut out = [0u8; 32];
    argon
        .hash_password_into(passphrase, salt, &mut out)
        .map_err(|_| Error::KeyDerivation)?;
    RootKey::from_slice(&out)
}

const _: () = assert!(KdfParams::DEFAULT.m_cost >= 262_144);
const _: () = assert!(KdfParams::DEFAULT.t_cost >= 3);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_reference_vector() {
        // Argon2id v=19, m=256 KiB, t=2, p=1, password "password", salt "somesalt".
        let params = KdfParams::new(256, 2, 1).expect("valid params");
        let key = derive_root_key(b"password", b"somesalt", params).expect("reference derivation");
        assert_eq!(
            hex::encode(key.expose()),
            "9dfeb910e80bad0311fee20f9c0e2b12c17987b4cac90c2ef54d5b3021c68bfe"
        );
    }

    #[test]
    fn rejects_weak_or_malformed_params() {
        assert!(KdfParams::new(0, 1, 1).is_err());
        assert!(KdfParams::new(256, 0, 1).is_err());
        assert!(KdfParams::new(256, 1, 0).is_err());
        assert!(KdfParams::parse("m=256,t=2").is_err());
        assert!(KdfParams::parse("m=256,t=2,p=1,p=2").is_err());
        assert!(KdfParams::parse("m=256,t=2,x=1").is_err());
    }

    #[test]
    fn rejects_duplicate_and_missing_parameters() {
        assert!(KdfParams::parse("m=256,m=512,t=2,p=1").is_err());
        assert!(KdfParams::parse("m=256,t=2,t=3,p=1").is_err());
        assert!(KdfParams::parse("t=2,p=1").is_err());
        assert!(KdfParams::parse("m=256,p=1").is_err());
        assert!(KdfParams::parse("m=256,t=2").is_err());
    }

    #[test]
    fn salt_length_bounds_are_enforced() {
        let params = KdfParams::new(256, 2, 1).expect("valid params");
        assert!(derive_root_key(b"pw", &[0u8; 7], params).is_err());
        assert!(derive_root_key(b"pw", &[0u8; 65], params).is_err());
        assert!(derive_root_key(b"pw", &[0u8; 8], params).is_ok());
        assert!(derive_root_key(b"pw", &[0u8; 64], params).is_ok());
    }

    #[test]
    fn token_round_trips() {
        let params = KdfParams::new(19_456, 2, 1).expect("valid params");
        assert_eq!(KdfParams::parse(&params.token()).unwrap(), params);
    }
}
