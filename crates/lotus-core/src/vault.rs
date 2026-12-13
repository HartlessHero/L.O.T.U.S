use crate::aead;
use crate::envelope::{AeadEnvelope, Envelope, PassphraseEnvelope, SALT_LEN};
use crate::error::Error;
use crate::kdf::{KdfParams, derive_root_key};
use crate::secret::VaultKey;

const VAULT_KEY_AAD: &[u8] = b"lotus-bearer:vault-key:v1";

/// Create a fresh vault key, wrap it under a passphrase, and return both.
pub fn create_vault(passphrase: &[u8], params: KdfParams) -> Result<(VaultKey, Envelope), Error> {
    let vault = VaultKey::generate()?;
    let envelope = wrap_vault_key(&vault, passphrase, params)?;
    Ok((vault, envelope))
}

/// Wrap an existing vault key under a passphrase. Used at initialization and
/// after a recovery unlock; item ciphertext is never touched.
pub fn wrap_vault_key(
    vault: &VaultKey,
    passphrase: &[u8],
    params: KdfParams,
) -> Result<Envelope, Error> {
    let mut salt = [0u8; SALT_LEN];
    getrandom::fill(&mut salt).map_err(|_| Error::Randomness)?;

    let mut nonce = [0u8; aead::NONCE_LEN];
    getrandom::fill(&mut nonce).map_err(|_| Error::Randomness)?;

    let root = derive_root_key(passphrase, &salt, params)?;
    let ciphertext = aead::seal(root.expose(), &nonce, VAULT_KEY_AAD, vault.expose())?;

    Ok(Envelope::Passphrase(PassphraseEnvelope {
        params,
        salt,
        nonce,
        ciphertext,
    }))
}

/// Unlock a vault by deriving the root key from the passphrase and unwrapping
/// the vault key. A wrong passphrase is indistinguishable from a tampered
/// envelope: both fail authentication.
pub fn unlock_vault(passphrase: &[u8], envelope: &Envelope) -> Result<VaultKey, Error> {
    let envelope = match envelope {
        Envelope::Passphrase(envelope) => envelope,
        _ => {
            return Err(Error::UnsupportedSuite(
                "expected a passphrase envelope".into(),
            ));
        }
    };

    let root = derive_root_key(passphrase, &envelope.salt, envelope.params)?;
    let plaintext = aead::open(
        root.expose(),
        &envelope.nonce,
        VAULT_KEY_AAD,
        &envelope.ciphertext,
    )?;
    VaultKey::from_slice(&plaintext)
}

/// Encrypt a small secret under the unlocked vault key. Used for the audit
/// signing seed and other daemon-held secrets.
pub fn seal_secret(vault: &VaultKey, aad: &[u8], plaintext: &[u8]) -> Result<AeadEnvelope, Error> {
    let mut nonce = [0u8; aead::NONCE_LEN];
    getrandom::fill(&mut nonce).map_err(|_| Error::Randomness)?;
    let ciphertext = aead::seal(vault.expose(), &nonce, aad, plaintext)?;
    Ok(AeadEnvelope { nonce, ciphertext })
}

/// Decrypt a secret sealed under the vault key.
pub fn open_secret(
    vault: &VaultKey,
    aad: &[u8],
    envelope: &AeadEnvelope,
) -> Result<Vec<u8>, Error> {
    aead::open(vault.expose(), &envelope.nonce, aad, &envelope.ciphertext)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params() -> KdfParams {
        KdfParams::new(256, 2, 1).expect("fast test params")
    }

    #[test]
    fn create_and_unlock_round_trip() {
        let (vault, envelope) = create_vault(b"correct horse battery staple", params()).unwrap();
        let unlocked = unlock_vault(b"correct horse battery staple", &envelope).unwrap();
        assert_eq!(vault.expose(), unlocked.expose());
    }

    #[test]
    fn wrong_passphrase_fails() {
        let (_vault, envelope) = create_vault(b"correct", params()).unwrap();
        assert!(matches!(
            unlock_vault(b"wrong", &envelope),
            Err(Error::AuthenticationFailed)
        ));
    }

    #[test]
    fn wrong_envelope_kind_is_refused() {
        let envelope = Envelope::Aead(crate::envelope::AeadEnvelope {
            nonce: [0u8; aead::NONCE_LEN],
            ciphertext: vec![0u8; 48],
        });
        assert!(matches!(
            unlock_vault(b"anything", &envelope),
            Err(Error::UnsupportedSuite(_))
        ));
    }

    #[test]
    fn tampered_ciphertext_fails() {
        let (_vault, mut envelope) = create_vault(b"correct", params()).unwrap();
        if let Envelope::Passphrase(ref mut inner) = envelope {
            inner.ciphertext[0] ^= 1;
        }
        assert!(matches!(
            unlock_vault(b"correct", &envelope),
            Err(Error::AuthenticationFailed)
        ));
    }

    #[test]
    fn different_vaults_have_different_keys() {
        let (first, _) = create_vault(b"same", params()).unwrap();
        let (second, _) = create_vault(b"same", params()).unwrap();
        assert_ne!(first.expose(), second.expose());
    }

    #[test]
    fn secret_wrap_round_trip_and_aad_binding() {
        let vault = VaultKey::generate().unwrap();
        let envelope = seal_secret(&vault, b"audit-key", b"a 32-byte seed").unwrap();
        assert_eq!(
            open_secret(&vault, b"audit-key", &envelope).unwrap(),
            b"a 32-byte seed"
        );
        assert!(matches!(
            open_secret(&vault, b"other", &envelope),
            Err(Error::AuthenticationFailed)
        ));
    }
}
