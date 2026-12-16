//! Persisted network-GUI settings and the source-IP access list.
//!
//! The loopback listener is always present. A second listener can be enabled
//! on one concrete, non-loopback interface address. That listener always uses
//! TLS and is gated by the allowlist here; loopback is always allowed so the
//! Bearer can recover the GUI locally.

use std::fs;
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

const GUI_FILE: &str = "gui.json";

#[derive(Clone, Debug)]
pub struct GuiAccess {
    pub enabled: bool,
    pub bind: SocketAddr,
    pub allowed: Vec<IpNet>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct StoredGui {
    enabled: bool,
    bind: String,
    allowed_ips: Vec<String>,
}

impl GuiAccess {
    pub fn disabled(local_bind: SocketAddr) -> Self {
        Self {
            enabled: false,
            bind: local_bind,
            allowed: loopback_nets(),
        }
    }

    pub fn endpoint(&self) -> Option<String> {
        if !self.enabled {
            return None;
        }
        Some(format!("https://{}", self.bind))
    }

    pub fn allowed_strings(&self) -> Vec<String> {
        self.allowed.iter().map(ToString::to_string).collect()
    }

    pub fn permits(&self, address: IpAddr) -> bool {
        address.is_loopback() || self.allowed.iter().any(|net| net.contains(&address))
    }
}

pub fn load(data_dir: &Path, local_bind: SocketAddr) -> GuiAccess {
    let path = data_dir.join(GUI_FILE);
    let Ok(text) = fs::read_to_string(&path) else {
        return GuiAccess::disabled(local_bind);
    };
    let Ok(stored) = serde_json::from_str::<StoredGui>(&text) else {
        eprintln!("gui settings: ignoring malformed {}", path.display());
        return GuiAccess::disabled(local_bind);
    };
    let Ok(bind) = stored.bind.parse::<SocketAddr>() else {
        eprintln!("gui settings: ignoring bad bind in {}", path.display());
        return GuiAccess::disabled(local_bind);
    };
    let Ok(allowed) = parse_allowed(&stored.allowed_ips) else {
        eprintln!("gui settings: ignoring bad IP ACL in {}", path.display());
        return GuiAccess::disabled(local_bind);
    };
    if let Err(error) = validate(stored.enabled, bind, &allowed) {
        eprintln!("gui settings: ignoring invalid state: {error}");
        return GuiAccess::disabled(local_bind);
    }
    GuiAccess {
        enabled: stored.enabled,
        bind,
        allowed,
    }
}

pub fn save(data_dir: &Path, access: &GuiAccess) -> Result<(), String> {
    validate(access.enabled, access.bind, &access.allowed)?;
    let stored = StoredGui {
        enabled: access.enabled,
        bind: access.bind.to_string(),
        allowed_ips: access.allowed_strings(),
    };
    let bytes = serde_json::to_vec_pretty(&stored).map_err(|error| error.to_string())?;
    let path = data_dir.join(GUI_FILE);
    let temp: PathBuf = path.with_extension("tmp");
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&temp)
        .map_err(|error| format!("write {}: {error}", temp.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|error| format!("permissions {}: {error}", temp.display()))?;
    }
    file.write_all(&bytes)
        .map_err(|error| format!("write {}: {error}", temp.display()))?;
    file.sync_all()
        .map_err(|error| format!("sync {}: {error}", temp.display()))?;
    fs::rename(&temp, &path).map_err(|error| format!("replace {}: {error}", path.display()))?;
    Ok(())
}

pub fn parse_bind(value: &str, port: u16) -> Result<SocketAddr, String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err("listen address is required".to_owned());
    }
    if let Ok(bind) = trimmed.parse::<SocketAddr>() {
        return Ok(bind);
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    Err("listen address must be an IP address, optionally with a port".to_owned())
}

pub fn parse_allowed(values: &[String]) -> Result<Vec<IpNet>, String> {
    let mut nets = Vec::new();
    for value in values {
        for part in value.split([',', '\n', '\r']) {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            let net = if let Ok(net) = part.parse::<IpNet>() {
                net
            } else if let Ok(ip) = part.parse::<IpAddr>() {
                IpNet::from(ip)
            } else {
                return Err(format!("invalid IP or CIDR: {part}"));
            };
            if net.prefix_len() == 0 {
                return Err("an allowlist entry cannot cover the whole internet".to_owned());
            }
            nets.push(net);
        }
    }
    for net in loopback_nets() {
        if !nets.contains(&net) {
            nets.push(net);
        }
    }
    nets.sort_by_key(ToString::to_string);
    nets.dedup();
    Ok(nets)
}

pub fn validate(enabled: bool, bind: SocketAddr, allowed: &[IpNet]) -> Result<(), String> {
    if !enabled {
        return Ok(());
    }
    if bind.port() == 0 {
        return Err("network GUI port must be greater than zero".to_owned());
    }
    if bind.ip().is_loopback() || bind.ip().is_unspecified() {
        return Err("network GUI requires a concrete, non-loopback interface address".to_owned());
    }
    if allowed.iter().all(|net| net.addr().is_loopback()) {
        return Err("add at least one non-loopback source IP or CIDR".to_owned());
    }
    Ok(())
}

fn loopback_nets() -> Vec<IpNet> {
    vec![
        "127.0.0.1/32".parse().expect("loopback IPv4"),
        "::1/128".parse().expect("loopback IPv6"),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn acl_accepts_ips_and_cidrs_and_always_adds_loopback() {
        let allowed = parse_allowed(&[
            "198.51.100.10".to_owned(),
            "10.0.0.0/8\n198.51.100.0/24".to_owned(),
        ])
        .expect("acl");
        assert!(
            allowed
                .iter()
                .any(|net| net.to_string() == "198.51.100.10/32")
        );
        assert!(allowed.iter().any(|net| net.to_string() == "10.0.0.0/8"));
        assert!(allowed.iter().any(|net| net.to_string() == "127.0.0.1/32"));
        assert!(allowed.iter().any(|net| net.to_string() == "::1/128"));
        assert!(allowed.iter().any(|net| !net.addr().is_loopback()));
    }

    #[test]
    fn acl_rejects_whole_internet_and_garbage() {
        assert!(parse_allowed(&["0.0.0.0/0".to_owned()]).is_err());
        assert!(parse_allowed(&["::/0".to_owned()]).is_err());
        assert!(parse_allowed(&["not-an-ip".to_owned()]).is_err());
    }

    #[test]
    fn network_bind_requires_a_concrete_address_and_a_real_acl() {
        let port = 8710;
        let local = SocketAddr::from(([127, 0, 0, 1], port));
        let lan: SocketAddr = "198.51.100.20:8710".parse().expect("lan");
        let loopback_only = parse_allowed(&[]).expect("loopback");
        assert!(validate(true, local, &loopback_only).is_err());
        assert!(validate(true, lan, &loopback_only).is_err());
        let acl = parse_allowed(&["198.51.100.0/24".to_owned()]).expect("acl");
        assert!(validate(true, lan, &acl).is_ok());
        assert!(validate(false, local, &loopback_only).is_ok());
    }

    #[test]
    fn permits_loopback_outside_the_allowlist() {
        let access = GuiAccess {
            enabled: true,
            bind: "198.51.100.20:8710".parse().expect("bind"),
            allowed: parse_allowed(&["198.51.100.0/24".to_owned()]).expect("acl"),
        };
        assert!(access.permits("127.0.0.1".parse().expect("loopback")));
        assert!(access.permits("198.51.100.50".parse().expect("lan")));
        assert!(!access.permits("198.51.101.50".parse().expect("other")));
    }
}
