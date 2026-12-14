use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::aead;
use crate::envelope::AeadEnvelope;
use crate::error::Error;
use crate::secret::{ItemKey, VaultKey};

const ITEM_KEY_INFO: &[u8] = b"lotus-bearer:item-key:v1";
const ITEM_AAD_PREFIX: &[u8] = b"lotus-bearer:item:v1";

/// Per-credential policy for use-only SSH. When present, the credential can be
/// executed by the use-only broker but cannot be redeemed as plaintext.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshPolicy {
    pub allowed_hosts: Vec<String>,
    pub allowed_users: Vec<String>,
    pub allowed_commands: Vec<String>,
}

impl SshPolicy {
    pub fn normalized(self) -> Result<Self, String> {
        if self.allowed_hosts.is_empty()
            || self.allowed_users.is_empty()
            || self.allowed_commands.is_empty()
        {
            return Err("SSH use requires at least one host, user and command".into());
        }
        let mut allowed_hosts = Vec::new();
        for host in self.allowed_hosts {
            let host = host.trim().to_ascii_lowercase();
            if host.is_empty() || host.len() > 253 || !valid_host(&host) {
                return Err("SSH host is not valid".into());
            }
            if !allowed_hosts.contains(&host) {
                allowed_hosts.push(host);
            }
        }
        let mut allowed_users = Vec::new();
        for user in self.allowed_users {
            let user = user.trim().to_owned();
            if user.is_empty() || user.len() > 64 || !valid_name(&user) {
                return Err("SSH user is not valid".into());
            }
            if !allowed_users.contains(&user) {
                allowed_users.push(user);
            }
        }
        let mut allowed_commands = Vec::new();
        for command in self.allowed_commands {
            let command = command.trim().to_owned();
            if command.is_empty() || command.len() > 512 || !valid_command(&command) {
                return Err("SSH command is not valid".into());
            }
            if !allowed_commands.contains(&command) {
                allowed_commands.push(command);
            }
        }
        if allowed_hosts.len() > 32 || allowed_users.len() > 32 || allowed_commands.len() > 64 {
            return Err("SSH use policy has too many entries".into());
        }
        Ok(Self {
            allowed_hosts,
            allowed_users,
            allowed_commands,
        })
    }

    pub fn allows(&self, host: &str, user: &str, argv: &[String]) -> bool {
        if argv.is_empty() || argv.len() > 64 {
            return false;
        }
        if !argv.iter().all(|arg| valid_arg(arg)) {
            return false;
        }
        let host = host.trim().to_ascii_lowercase();
        let user = user.trim();
        if !self.allowed_hosts.iter().any(|allowed| allowed == &host) {
            return false;
        }
        if !self.allowed_users.iter().any(|allowed| allowed == user) {
            return false;
        }
        let command = argv;
        self.allowed_commands.iter().any(|allowed| {
            let allowed: Vec<&str> = allowed.split_whitespace().collect();
            allowed.len() == command.len()
                && allowed
                    .iter()
                    .zip(command.iter())
                    .all(|(left, right)| *left == right)
        })
    }
}

fn valid_host(value: &str) -> bool {
    if value.starts_with('-') || value.ends_with('-') || value.contains("..") {
        return false;
    }
    value
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
}

fn valid_name(value: &str) -> bool {
    value
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn valid_command(value: &str) -> bool {
    let mut any = false;
    for token in value.split_whitespace() {
        any = true;
        if !valid_arg(token) {
            return false;
        }
    }
    any
}

fn valid_arg(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 1024
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'-' | b'_' | b'.' | b'/' | b':' | b'@' | b',' | b'+' | b'%' | b'='
                )
        })
}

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

    #[test]
    fn ssh_policy_is_deny_by_default_and_matches_exact_scope() {
        let policy = SshPolicy {
            allowed_hosts: vec!["SERVICE.EXAMPLE".into()],
            allowed_users: vec!["admin".into()],
            allowed_commands: vec!["systemctl status radarr".into(), "git-upload-pack".into()],
        }
        .normalized()
        .expect("policy");
        assert!(policy.allows(
            "service.example",
            "admin",
            &["systemctl".into(), "status".into(), "radarr".into()]
        ));
        assert!(policy.allows("service.example", "admin", &["git-upload-pack".into()]));
        assert!(!policy.allows(
            "service.example",
            "admin",
            &["git-upload-pack".into(), "hodlhart/lotusbearer.git".into()]
        ));
        assert!(!policy.allows("other.home", "admin", &["id".into()]));
        assert!(!policy.allows("service.example", "root", &["id".into()]));
        assert!(!policy.allows("service.example", "admin", &["rm".into(), "-rf".into()]));
        assert!(!policy.allows("service.example", "admin", &["id;whoami".into()]));
    }

    #[test]
    fn ssh_policy_allows_a_command_flag() {
        let policy = SshPolicy {
            allowed_hosts: vec!["service.example".into()],
            allowed_users: vec!["admin".into()],
            allowed_commands: vec!["hostname -f".into(), "hostname".into()],
        }
        .normalized()
        .expect("policy");
        assert!(policy.allows(
            "service.example",
            "admin",
            &["hostname".into(), "-f".into()]
        ));
        let hostname_only = SshPolicy {
            allowed_hosts: vec!["service.example".into()],
            allowed_users: vec!["admin".into()],
            allowed_commands: vec!["hostname".into()],
        }
        .normalized()
        .expect("policy");
        assert!(!hostname_only.allows(
            "service.example",
            "admin",
            &["hostname".into(), "-f".into()]
        ));
    }

    #[test]
    fn ssh_policy_does_not_allow_command_prefixes_to_grow_arguments() {
        let policy = SshPolicy {
            allowed_hosts: vec!["service.example".into()],
            allowed_users: vec!["admin".into()],
            allowed_commands: vec!["cat /var/log/app".into()],
        }
        .normalized()
        .expect("policy");
        assert!(policy.allows(
            "service.example",
            "admin",
            &["cat".into(), "/var/log/app".into()]
        ));
        assert!(!policy.allows(
            "service.example",
            "admin",
            &["cat".into(), "/var/log/app".into(), "/etc/shadow".into()]
        ));
    }

    #[test]
    fn ssh_policy_rejects_empty_and_unsafe_values() {
        assert!(
            SshPolicy {
                allowed_hosts: vec![],
                allowed_users: vec!["admin".into()],
                allowed_commands: vec!["id".into()],
            }
            .normalized()
            .is_err()
        );
        assert!(
            SshPolicy {
                allowed_hosts: vec!["-oProxyCommand=evil".into()],
                allowed_users: vec!["admin".into()],
                allowed_commands: vec!["id".into()],
            }
            .normalized()
            .is_err()
        );
        assert!(
            SshPolicy {
                allowed_hosts: vec!["service.example".into()],
                allowed_users: vec!["admin".into()],
                allowed_commands: vec!["id;whoami".into()],
            }
            .normalized()
            .is_err()
        );
    }
}
