//! Automatic TLS material for the agent listener.
//!
//! A private CA and a server leaf are generated on first use. Agents pin the
//! CA, so the CA is stable across restarts while the leaf can be reissued with
//! the current host names and addresses.

use std::fs;
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, SanType,
};
use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};

#[derive(Clone, Debug)]
pub struct Material {
    pub ca_pem: String,
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TlsState {
    pub enabled: bool,
    pub bind: String,
}

pub fn default_paths(data_dir: &Path) -> (PathBuf, PathBuf, PathBuf, PathBuf) {
    let dir = data_dir.join("tls");
    (
        dir.join("ca.pem"),
        dir.join("ca-key.pem"),
        dir.join("server.pem"),
        dir.join("server-key.pem"),
    )
}

pub fn load_state(data_dir: &Path) -> Option<TlsState> {
    let text = fs::read_to_string(data_dir.join("tls").join("state.json")).ok()?;
    let state: TlsState = serde_json::from_str(&text).ok()?;
    state.bind.parse::<std::net::SocketAddr>().ok()?;
    Some(state)
}

pub fn save_state(data_dir: &Path, state: &TlsState) -> Result<(), String> {
    let dir = data_dir.join("tls");
    create_private_dir(&dir)?;
    let text = serde_json::to_vec(state).map_err(|error| error.to_string())?;
    write_file(&dir.join("state.json"), &text, 0o600)
}

/// Ensure the CA and server leaf exist. `reissue_leaf` replaces the leaf with a
/// certificate for the current host names and addresses; the CA is not rotated.
pub fn ensure_material(data_dir: &Path, reissue_leaf: bool) -> Result<Material, String> {
    ensure_material_with_ips(data_dir, reissue_leaf, &[])
}

/// Ensure the CA and leaf exist, adding explicit addresses to the leaf SANs.
/// The network GUI binds to a concrete interface address; do not rely on the
/// host's interface enumeration to include it.
pub fn ensure_material_with_ips(
    data_dir: &Path,
    reissue_leaf: bool,
    extra_ips: &[IpAddr],
) -> Result<Material, String> {
    let (ca_path, ca_key_path, cert_path, key_path) = default_paths(data_dir);
    let dir = data_dir.join("tls");
    create_private_dir(&dir)?;

    let ca_exists = ca_path.exists();
    let ca_key_exists = ca_key_path.exists();
    if ca_exists != ca_key_exists {
        return Err(format!(
            "TLS CA is incomplete in {}; restore both ca.pem and ca-key.pem, or remove the pair to generate a new CA",
            dir.display()
        ));
    }

    let ca_pem = if ca_exists {
        fs::read_to_string(&ca_path).map_err(|error| format!("read CA: {error}"))?
    } else {
        let key = KeyPair::generate().map_err(|error| format!("generate CA key: {error}"))?;
        let now = OffsetDateTime::now_utc();
        let mut params = CertificateParams::new(Vec::<String>::new())
            .map_err(|error| format!("CA parameters: {error}"))?;
        params.distinguished_name = DistinguishedName::new();
        params
            .distinguished_name
            .push(DnType::CommonName, "Lotus Bearer CA");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params.not_before = now - Duration::days(1);
        params.not_after = now + Duration::days(3650);
        let cert = params
            .self_signed(&key)
            .map_err(|error| format!("generate CA: {error}"))?;
        write_file(&ca_path, cert.pem().as_bytes(), 0o644)?;
        write_file(&ca_key_path, key.serialize_pem().as_bytes(), 0o600)?;
        cert.pem()
    };

    if reissue_leaf || !cert_path.exists() || !key_path.exists() {
        let leaf = issue_leaf(&ca_pem, &ca_key_path, extra_ips)?;
        write_file(&cert_path, leaf.0.as_bytes(), 0o644)?;
        write_file(&key_path, leaf.1.as_bytes(), 0o600)?;
    }

    Ok(Material {
        ca_pem,
        cert_path,
        key_path,
    })
}

pub fn read_ca(data_dir: &Path) -> Result<String, String> {
    let (ca_path, _, _, _) = default_paths(data_dir);
    fs::read_to_string(&ca_path).map_err(|error| format!("read CA: {error}"))
}

fn issue_leaf(
    ca_pem: &str,
    ca_key_path: &Path,
    extra_ips: &[IpAddr],
) -> Result<(String, String), String> {
    let ca_key_pem =
        fs::read_to_string(ca_key_path).map_err(|error| format!("read CA key: {error}"))?;
    let ca_key =
        KeyPair::from_pem(&ca_key_pem).map_err(|error| format!("parse CA key: {error}"))?;
    let ca_params = CertificateParams::from_ca_cert_pem(ca_pem)
        .map_err(|error| format!("parse CA certificate: {error}"))?;
    // Rebuild an issuer descriptor from the stored CA. It carries the same
    // subject and public key as the stored certificate, which is all the leaf
    // needs; agents validate the signature against the stored CA PEM.
    let issuer = ca_params
        .self_signed(&ca_key)
        .map_err(|error| format!("prepare CA issuer: {error}"))?;

    let mut names = vec![
        "localhost".to_owned(),
        "vault.example.com".to_owned(),
        host_name(),
    ];
    if let Ok(extra) = std::env::var("LOTUS_TLS_NAMES") {
        names.extend(
            extra
                .split(',')
                .map(str::trim)
                .filter(|name| !name.is_empty())
                .map(str::to_owned),
        );
    }
    names.retain(|name| !name.trim().is_empty());
    names.sort();
    names.dedup();
    let mut params = CertificateParams::new(names)
        .map_err(|error| format!("server certificate parameters: {error}"))?;
    params.distinguished_name = DistinguishedName::new();
    params
        .distinguished_name
        .push(DnType::CommonName, "Lotus Bearer Agent");
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let mut addresses = local_addresses();
    addresses.extend(extra_ips.iter().copied());
    addresses.sort();
    addresses.dedup();
    for ip in addresses {
        params.subject_alt_names.push(SanType::IpAddress(ip));
    }
    let now = OffsetDateTime::now_utc();
    params.not_before = now - Duration::days(1);
    params.not_after = now + Duration::days(825);

    let key = KeyPair::generate().map_err(|error| format!("generate server key: {error}"))?;
    let cert = params
        .signed_by(&key, &issuer, &ca_key)
        .map_err(|error| format!("sign server certificate: {error}"))?;
    Ok((cert.pem(), key.serialize_pem()))
}

fn host_name() -> String {
    fs::read_to_string("/etc/hostname")
        .map(|value| value.trim().to_owned())
        .unwrap_or_default()
}

fn local_addresses() -> Vec<IpAddr> {
    let mut addresses = vec![
        "127.0.0.1".parse().expect("loopback IPv4"),
        "::1".parse().expect("loopback IPv6"),
    ];
    if let Ok(interfaces) = get_if_addrs::get_if_addrs() {
        for interface in interfaces {
            addresses.push(interface.addr.ip());
        }
    }
    addresses.sort();
    addresses.dedup();
    addresses
}

fn create_private_dir(path: &Path) -> Result<(), String> {
    fs::create_dir_all(path).map_err(|error| format!("create {}: {error}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .map_err(|error| format!("permissions {}: {error}", path.display()))?;
    }
    Ok(())
}

fn write_file(path: &Path, data: &[u8], mode: u32) -> Result<(), String> {
    let temp = path.with_extension("tmp");
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(mode)
            .open(&temp)
            .map_err(|error| format!("write {}: {error}", temp.display()))?;
        file.write_all(data)
            .map_err(|error| format!("write {}: {error}", temp.display()))?;
        file.sync_all()
            .map_err(|error| format!("sync {}: {error}", temp.display()))?;
    }
    #[cfg(not(unix))]
    {
        let mut file = fs::File::create(&temp)
            .map_err(|error| format!("write {}: {error}", temp.display()))?;
        file.write_all(data)
            .map_err(|error| format!("write {}: {error}", temp.display()))?;
        file.sync_all()
            .map_err(|error| format!("sync {}: {error}", temp.display()))?;
    }
    fs::rename(&temp, path).map_err(|error| format!("install {}: {error}", path.display()))
}

/// A certificate issued to an agent for transport authentication.
#[derive(Clone, Debug)]
pub struct AgentCertificate {
    pub cert_pem: String,
    pub ca_pem: String,
    pub serial: String,
    pub expires_at: String,
}

/// Sign an agent's certificate signing request with the vault CA.
///
/// The CSR's public key is preserved; the subject, SAN, usages and validity are
/// set here so an agent cannot choose its own identity or lifetime.
pub fn issue_agent_certificate(
    data_dir: &Path,
    csr_pem: &str,
    agent_id: &str,
    days: i64,
) -> Result<AgentCertificate, String> {
    if agent_id.is_empty() || agent_id.len() > 64 {
        return Err("bad agent id".to_owned());
    }
    if !(1..=365).contains(&days) {
        return Err("bad certificate lifetime".to_owned());
    }
    let material = ensure_material(data_dir, false)?;
    let (_, ca_key_path, _, _) = default_paths(data_dir);
    let ca_key_pem =
        fs::read_to_string(&ca_key_path).map_err(|error| format!("read CA key: {error}"))?;
    let ca_key = KeyPair::from_pem(&ca_key_pem).map_err(|error| format!("CA key: {error}"))?;
    let ca_params = CertificateParams::from_ca_cert_pem(&material.ca_pem)
        .map_err(|error| format!("CA certificate: {error}"))?;
    let ca_cert = ca_params
        .self_signed(&ca_key)
        .map_err(|error| format!("CA certificate: {error}"))?;
    let mut csr = rcgen::CertificateSigningRequestParams::from_pem(csr_pem)
        .map_err(|_| "invalid certificate signing request".to_owned())?;

    let mut serial = [0u8; 16];
    getrandom::fill(&mut serial).map_err(|_| "randomness".to_owned())?;
    let serial_hex = serial
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let now = OffsetDateTime::now_utc();
    csr.params.distinguished_name = DistinguishedName::new();
    csr.params
        .distinguished_name
        .push(DnType::CommonName, format!("agent:{agent_id}"));
    csr.params.subject_alt_names = vec![SanType::URI(
        format!("lotus://agent/{agent_id}")
            .try_into()
            .map_err(|_| "bad agent id".to_owned())?,
    )];
    csr.params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    csr.params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    csr.params.not_before = now - Duration::days(1);
    csr.params.not_after = now + Duration::days(days);
    csr.params.serial_number = Some(rcgen::SerialNumber::from_slice(&serial));
    let cert = csr
        .signed_by(&ca_cert, &ca_key)
        .map_err(|error| format!("sign agent certificate: {error}"))?;
    Ok(AgentCertificate {
        cert_pem: cert.pem(),
        ca_pem: material.ca_pem,
        serial: serial_hex,
        expires_at: (now + Duration::days(days))
            .format(&time::format_description::well_known::Rfc3339)
            .map_err(|error| format!("format expiry: {error}"))?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_ca_and_leaf_automatically() {
        let dir = tempfile::tempdir().expect("tempdir");
        let material = ensure_material(dir.path(), true).expect("material");
        assert!(material.ca_pem.contains("BEGIN CERTIFICATE"));
        assert!(dir.path().join("tls").join("ca.pem").exists());
        assert!(material.cert_path.exists());
        assert!(material.key_path.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&material.key_path)
                .expect("key metadata")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let state = TlsState {
            enabled: true,
            bind: "0.0.0.0:9443".into(),
        };
        save_state(dir.path(), &state).expect("state");
        let loaded = load_state(dir.path()).expect("load state");
        assert!(loaded.enabled);
        assert_eq!(loaded.bind, "0.0.0.0:9443");
    }

    #[test]
    fn reissues_the_leaf_without_rotating_the_ca() {
        let dir = tempfile::tempdir().expect("tempdir");
        let first = ensure_material(dir.path(), true).expect("first");
        let ca_key = fs::read(dir.path().join("tls").join("ca-key.pem")).expect("ca key");
        let second = ensure_material(dir.path(), true).expect("second");
        assert_eq!(first.ca_pem, second.ca_pem);
        assert_eq!(
            ca_key,
            fs::read(dir.path().join("tls").join("ca-key.pem")).expect("ca key")
        );
    }

    #[test]
    fn issues_an_agent_certificate_from_a_csr() {
        if std::process::Command::new("openssl")
            .arg("version")
            .output()
            .is_err()
        {
            return;
        }
        let dir = tempfile::tempdir().expect("tempdir");
        let key = rcgen::KeyPair::generate().expect("agent key");
        let params = CertificateParams::new(Vec::<String>::new()).expect("params");
        let csr = params
            .serialize_request(&key)
            .expect("csr")
            .pem()
            .expect("csr pem");
        let certificate =
            issue_agent_certificate(dir.path(), &csr, "0123456789abcdef", 90).expect("issue");
        assert!(certificate.cert_pem.contains("BEGIN CERTIFICATE"));
        assert_eq!(certificate.serial.len(), 32);
        let cert_path = dir.path().join("agent.pem");
        std::fs::write(&cert_path, &certificate.cert_pem).expect("write cert");
        let ca_path = dir.path().join("tls").join("ca.pem");
        let status = std::process::Command::new("openssl")
            .args([
                "verify",
                "-CAfile",
                ca_path.to_str().expect("ca path"),
                cert_path.to_str().expect("cert path"),
            ])
            .status()
            .expect("openssl verify");
        assert!(status.success());
        let output = std::process::Command::new("openssl")
            .args([
                "x509",
                "-noout",
                "-subject",
                "-in",
                cert_path.to_str().expect("cert path"),
            ])
            .output()
            .expect("openssl subject");
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("agent:0123456789abcdef"),
            "subject: {}",
            String::from_utf8_lossy(&output.stdout)
        );
    }

    #[test]
    fn generated_chain_verifies_and_names_the_vault_host() {
        if std::process::Command::new("openssl")
            .arg("version")
            .output()
            .is_err()
        {
            return;
        }
        let dir = tempfile::tempdir().expect("tempdir");
        let material = ensure_material(dir.path(), true).expect("material");
        let ca_path = dir.path().join("tls").join("ca.pem");
        let status = std::process::Command::new("openssl")
            .args([
                "verify",
                "-CAfile",
                ca_path.to_str().expect("ca path"),
                material.cert_path.to_str().expect("cert path"),
            ])
            .status()
            .expect("openssl verify");
        assert!(status.success());
        let status = std::process::Command::new("openssl")
            .args([
                "x509",
                "-checkhost",
                "vault.example.com",
                "-noout",
                "-in",
                material.cert_path.to_str().expect("cert path"),
            ])
            .status()
            .expect("openssl checkhost");
        assert!(status.success());
    }
}
