use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};

use crate::error::Error;

pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 24;
pub const TAG_LEN: usize = 16;

/// Encrypt with XChaCha20-Poly1305. The caller supplies the AAD.
pub fn seal(
    key: &[u8],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, Error> {
    if key.len() != KEY_LEN {
        return Err(Error::InvalidKey);
    }
    let cipher = XChaCha20Poly1305::new_from_slice(key).map_err(|_| Error::InvalidKey)?;
    let nonce = XNonce::try_from(&nonce[..]).map_err(|_| Error::InvalidKey)?;
    cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| Error::AuthenticationFailed)
}

/// Decrypt with XChaCha20-Poly1305, checking the AAD and tag.
pub fn open(
    key: &[u8],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, Error> {
    if key.len() != KEY_LEN {
        return Err(Error::InvalidKey);
    }
    let cipher = XChaCha20Poly1305::new_from_slice(key).map_err(|_| Error::InvalidKey)?;
    let nonce = XNonce::try_from(&nonce[..]).map_err(|_| Error::InvalidKey)?;
    cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| Error::AuthenticationFailed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> [u8; 32] {
        [7u8; 32]
    }

    fn nonce() -> [u8; NONCE_LEN] {
        [9u8; NONCE_LEN]
    }

    #[test]
    fn round_trips() {
        let plaintext = b"a secret value";
        let sealed = seal(&key(), &nonce(), b"context", plaintext).expect("seal");
        let opened = open(&key(), &nonce(), b"context", &sealed).expect("open");
        assert_eq!(opened, plaintext);
    }

    #[test]
    fn wrong_key_fails() {
        let sealed = seal(&key(), &nonce(), b"context", b"secret").expect("seal");
        let mut other = key();
        other[0] ^= 1;
        assert!(matches!(
            open(&other, &nonce(), b"context", &sealed),
            Err(Error::AuthenticationFailed)
        ));
    }

    #[test]
    fn wrong_aad_fails() {
        let sealed = seal(&key(), &nonce(), b"context", b"secret").expect("seal");
        assert!(matches!(
            open(&key(), &nonce(), b"other", &sealed),
            Err(Error::AuthenticationFailed)
        ));
    }

    #[test]
    fn tampering_fails() {
        let mut sealed = seal(&key(), &nonce(), b"context", b"secret").expect("seal");
        sealed[0] ^= 1;
        assert!(matches!(
            open(&key(), &nonce(), b"context", &sealed),
            Err(Error::AuthenticationFailed)
        ));
    }

    #[test]
    fn rejects_short_key() {
        assert!(matches!(
            seal(&[0u8; 31], &nonce(), b"context", b"secret"),
            Err(Error::InvalidKey)
        ));
    }
}
