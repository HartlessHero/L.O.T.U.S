use hkdf::Hkdf;
use sha2::Sha256;

use crate::aead;
use crate::envelope::AeadEnvelope;
use crate::error::Error;
use crate::secret::{ItemKey, VaultKey};

const ITEM_KEY_INFO: &[u8] = b"lotus-bearer:item-key:v1";
const ITEM_AAD_PREFIX: &[u8] = b"lotus-bearer:item:v1";

/// Derive the per-item key from the vault key and the item id.
pub fn derive_item_key(vault: &VaultKey, item_id: &[u8; 16]) -> Result<ItemKey, Error> {
    let hkdf = Hkdf::<Sha256>::new(None, vault.expose());
    let mut info = Vec::with_capacity(ITEM_KEY_INFO.len() + item_id.len());
    info.extend_from_slice(ITEM_KEY_INFO);
    info.extend_from_slice(item_id);

    let mut okm = [0u8; 32];
    hkdf.expand(&info, &mut okm)
        .map_err(|_| Error::KeyDerivation)?;
    ItemKey::from_slice(&okm)
}

/// Build the AAD that binds an item blob to its id and version.
fn item_aad(item_id: &[u8; 16], version: u32) -> Vec<u8> {
    let mut aad = Vec::with_capacity(ITEM_AAD_PREFIX.len() + item_id.len() + 4);
    aad.extend_from_slice(ITEM_AAD_PREFIX);
    aad.extend_from_slice(item_id);
    aad.extend_from_slice(&version.to_be_bytes());
    aad
}

/// Encrypt one item. Metadata and secret live inside the plaintext blob.
pub fn seal_item(
    vault: &VaultKey,
    item_id: &[u8; 16],
    version: u32,
    plaintext: &[u8],
) -> Result<AeadEnvelope, Error> {
    let key = derive_item_key(vault, item_id)?;

    let mut nonce = [0u8; aead::NONCE_LEN];
    getrandom::fill(&mut nonce).map_err(|_| Error::Randomness)?;

    let ciphertext = aead::seal(key.expose(), &nonce, &item_aad(item_id, version), plaintext)?;
    Ok(AeadEnvelope { nonce, ciphertext })
}

/// Decrypt one item, rejecting a wrong id or version.
pub fn open_item(
    vault: &VaultKey,
    item_id: &[u8; 16],
    version: u32,
    envelope: &AeadEnvelope,
) -> Result<Vec<u8>, Error> {
    let key = derive_item_key(vault, item_id)?;
    aead::open(
        key.expose(),
        &envelope.nonce,
        &item_aad(item_id, version),
        &envelope.ciphertext,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vault() -> VaultKey {
        VaultKey::generate().expect("random vault key")
    }

    #[test]
    fn item_round_trips() {
        let vault = vault();
        let id = [1u8; 16];
        let envelope = seal_item(&vault, &id, 1, b"{\"password\":\"hunter2\"}").unwrap();
        let plaintext = open_item(&vault, &id, 1, &envelope).unwrap();
        assert_eq!(plaintext, b"{\"password\":\"hunter2\"}");
    }

    #[test]
    fn wrong_item_id_fails() {
        let vault = vault();
        let envelope = seal_item(&vault, &[1u8; 16], 1, b"secret").unwrap();
        assert!(matches!(
            open_item(&vault, &[2u8; 16], 1, &envelope),
            Err(Error::AuthenticationFailed)
        ));
    }

    #[test]
    fn wrong_version_fails() {
        let vault = vault();
        let envelope = seal_item(&vault, &[1u8; 16], 1, b"secret").unwrap();
        assert!(matches!(
            open_item(&vault, &[1u8; 16], 2, &envelope),
            Err(Error::AuthenticationFailed)
        ));
    }

    #[test]
    fn tampered_item_fails() {
        let vault = vault();
        let mut envelope = seal_item(&vault, &[1u8; 16], 1, b"secret").unwrap();
        envelope.ciphertext[0] ^= 1;
        assert!(matches!(
            open_item(&vault, &[1u8; 16], 1, &envelope),
            Err(Error::AuthenticationFailed)
        ));
    }

    #[test]
    fn item_keys_are_deterministic_and_distinct() {
        let vault = vault();
        let first = derive_item_key(&vault, &[1u8; 16]).unwrap();
        let again = derive_item_key(&vault, &[1u8; 16]).unwrap();
        let other = derive_item_key(&vault, &[2u8; 16]).unwrap();
        assert_eq!(first.expose(), again.expose());
        assert_ne!(first.expose(), other.expose());
    }
}
