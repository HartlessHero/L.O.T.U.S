use std::fmt;

use zeroize::{Zeroize, Zeroizing};

use crate::error::Error;

pub(crate) const KEY_LEN: usize = 32;

/// A byte string that is locked into RAM, zeroized when dropped, and never printed.
pub struct SecretBytes(Zeroizing<Vec<u8>>);

impl SecretBytes {
    pub(crate) fn new(bytes: impl Into<Vec<u8>>) -> Result<Self, Error> {
        let inner = Zeroizing::new(bytes.into());
        lock(inner.as_ptr(), inner.len())?;
        Ok(Self(inner))
    }

    pub(crate) fn expose(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        self.0.zeroize();
        unlock(self.0.as_ptr(), self.0.len());
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBytes(<redacted>)")
    }
}

/// Lock a live allocation into RAM.
#[allow(unsafe_code)]
fn lock(ptr: *const u8, len: usize) -> Result<(), Error> {
    if len == 0 {
        return Ok(());
    }
    // SAFETY: `ptr` and `len` describe a live allocation owned by the caller.
    let rc = unsafe { libc::mlock(ptr.cast(), len) };
    if rc == 0 {
        Ok(())
    } else {
        Err(Error::MemoryLock)
    }
}

/// Release the lock before the allocation is freed. Zeroization happens first.
#[allow(unsafe_code)]
fn unlock(ptr: *const u8, len: usize) {
    if len == 0 {
        return;
    }
    // SAFETY: the allocation is still live; dropping the lock is best-effort.
    unsafe {
        libc::munlock(ptr.cast(), len);
    }
}

macro_rules! secret_key {
    ($name:ident) => {
        pub struct $name(SecretBytes);

        impl $name {
            pub(crate) fn from_slice(bytes: &[u8]) -> Result<Self, Error> {
                if bytes.len() != KEY_LEN {
                    return Err(Error::InvalidKey);
                }
                Ok(Self(SecretBytes::new(bytes.to_vec())?))
            }

            pub(crate) fn expose(&self) -> &[u8] {
                self.0.expose()
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "(<redacted>)"))
            }
        }
    };
}

secret_key!(RootKey);
secret_key!(VaultKey);
secret_key!(ItemKey);

impl VaultKey {
    /// Generate a fresh random vault key.
    pub fn generate() -> Result<Self, Error> {
        let mut bytes = [0u8; KEY_LEN];
        getrandom::fill(&mut bytes).map_err(|_| Error::Randomness)?;
        Self::from_slice(&bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_bytes_debug_is_redacted() {
        let secret = SecretBytes::new(vec![1, 2, 3, 4]).expect("mlock");
        let printed = format!("{secret:?}");
        assert_eq!(printed, "SecretBytes(<redacted>)");
        assert!(!printed.contains('1'));
    }

    #[test]
    fn vault_key_is_32_bytes() {
        let key = VaultKey::generate().expect("random vault key");
        assert_eq!(key.expose().len(), KEY_LEN);
    }

    #[test]
    fn key_debug_is_redacted() {
        let key = VaultKey::generate().expect("random vault key");
        let printed = format!("{key:?}");
        assert_eq!(printed, "VaultKey(<redacted>)");
    }
}
