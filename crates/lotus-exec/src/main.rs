//! Brokered SSH executor for Lotus Bearer.
//!
//! `lotusd` verifies the agent, grant and credential policy. This process only
//! accepts a narrow request from the daemon over a Unix socket, performs the
//! SSH operation, and returns command output. The agent never receives the
//! password or private key.

use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::net::IpAddr;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use nix::sys::signal::{Signal, killpg};
use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
use nix::unistd::Pid;
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

const MAX_FRAME: usize = 256 * 1024;
const MAX_OUTPUT: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum AuthKind {
    SshKey,
    Password,
}

#[derive(Debug, Deserialize)]
struct Request {
    #[serde(default = "default_kind")]
    kind: String,
    host: String,
    #[serde(default)]
    host_key_alias: Option<String>,
    #[serde(default = "default_port")]
    port: u16,
    #[serde(default)]
    user: String,
    #[serde(default)]
    command: Vec<String>,
    #[serde(default)]
    secret: String,
    #[serde(default)]
    auth: Option<AuthKind>,
    #[serde(default)]
    enable_password: Option<String>,
    #[serde(default)]
    sudo: bool,
    #[serde(default)]
    sudo_password: Option<String>,
    #[serde(default = "default_timeout")]
    timeout_s: u64,
    #[serde(default)]
    snmp: Option<SnmpRequest>,
    /// Approved known_hosts lines supplied by the daemon for this request.
    #[serde(default)]
    known_hosts_lines: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct SnmpRequest {
    auth_protocol: String,
    auth_password: String,
    #[serde(default)]
    priv_protocol: Option<String>,
    #[serde(default)]
    priv_password: Option<String>,
    operation: String,
    oids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct HostKey {
    key_type: String,
    public_key: String,
}

fn default_kind() -> String {
    "ssh".to_owned()
}

fn default_port() -> u16 {
    22
}

fn default_timeout() -> u64 {
    30
}

#[derive(Debug, Serialize)]
struct Response {
    status: Option<i32>,
    stdout: String,
    stderr: String,
    error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    host_keys: Option<Vec<HostKey>>,
}

impl Response {
    fn error(message: impl Into<String>) -> Self {
        Self {
            status: None,
            stdout: String::new(),
            stderr: String::new(),
            error: Some(message.into()),
            host_keys: None,
        }
    }
}

struct Config {
    socket: PathBuf,
    known_hosts: PathBuf,
    allowed_user: String,
    data_dir: PathBuf,
    ssh: PathBuf,
    ssh_keyscan: PathBuf,
}

fn main() {
    if let Err(error) = run() {
        eprintln!("lotus-exec: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let config = match Config::from_args() {
        Ok(Some(config)) => config,
        Ok(None) => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    fs::create_dir_all(&config.data_dir)?;
    fs::set_permissions(&config.data_dir, fs::Permissions::from_mode(0o700))?;
    if !config.known_hosts.is_file() {
        return Err(format!("known_hosts is missing: {}", config.known_hosts.display()).into());
    }
    let allowed_uid = lookup_uid(&config.allowed_user)
        .ok_or_else(|| format!("allowed user {} does not exist", config.allowed_user))?;

    if let Some(parent) = config.socket.parent() {
        fs::create_dir_all(parent)?;
        if fs::metadata(parent)
            .map(|metadata| metadata.uid() == nix::unistd::geteuid().as_raw())
            .unwrap_or(false)
        {
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o770));
        }
    }
    if config.socket.exists() {
        match UnixStream::connect(&config.socket) {
            Ok(_) => {
                return Err(
                    format!("executor already listening on {}", config.socket.display()).into(),
                );
            }
            Err(_) => {
                let _ = fs::remove_file(&config.socket);
            }
        }
    }
    let listener = UnixListener::bind(&config.socket)?;
    fs::set_permissions(&config.socket, fs::Permissions::from_mode(0o660))?;
    eprintln!(
        "lotus-exec listening on {} (known_hosts {})",
        config.socket.display(),
        config.known_hosts.display()
    );

    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                let config = Config {
                    socket: config.socket.clone(),
                    known_hosts: config.known_hosts.clone(),
                    allowed_user: config.allowed_user.clone(),
                    data_dir: config.data_dir.clone(),
                    ssh: config.ssh.clone(),
                    ssh_keyscan: config.ssh_keyscan.clone(),
                };
                thread::spawn(move || handle(stream, &config, allowed_uid));
            }
            Err(error) => eprintln!("lotus-exec accept: {error}"),
        }
    }
    Ok(())
}

impl Config {
    fn from_args() -> Result<Option<Self>, String> {
        let mut socket = PathBuf::from("/run/lotus/exec.sock");
        let mut known_hosts = PathBuf::from("/etc/lotus-bearer/known_hosts");
        let mut allowed_user = "lotus".to_owned();
        let mut data_dir = PathBuf::from("/var/lib/lotus-exec");
        let mut ssh = PathBuf::from("/usr/bin/ssh");
        let mut ssh_keyscan = PathBuf::from("/usr/bin/ssh-keyscan");
        let mut args = std::env::args().skip(1);
        while let Some(arg) = args.next() {
            let value = |args: &mut std::iter::Skip<std::env::Args>| {
                args.next().ok_or_else(|| format!("{arg} needs a value"))
            };
            match arg.as_str() {
                "--socket" => socket = PathBuf::from(value(&mut args)?),
                "--known-hosts" => known_hosts = PathBuf::from(value(&mut args)?),
                "--allowed-user" => allowed_user = value(&mut args)?,
                "--data-dir" => data_dir = PathBuf::from(value(&mut args)?),
                "--ssh" => ssh = PathBuf::from(value(&mut args)?),
                "--ssh-keyscan" => ssh_keyscan = PathBuf::from(value(&mut args)?),
                "--help" | "-h" => {
                    println!(
                        "usage: lotus-exec [--socket PATH] [--known-hosts FILE] [--allowed-user NAME] [--data-dir DIR] [--ssh PATH] [--ssh-keyscan PATH]"
                    );
                    return Ok(None);
                }
                other => return Err(format!("unknown argument: {other}")),
            }
        }
        Ok(Some(Self {
            socket,
            known_hosts,
            allowed_user,
            data_dir,
            ssh,
            ssh_keyscan,
        }))
    }
}

fn handle(mut stream: UnixStream, config: &Config, allowed_uid: u32) {
    let peer = match getsockopt(&stream, PeerCredentials) {
        Ok(peer) => peer,
        Err(_) => return,
    };
    if peer.uid() != allowed_uid {
        eprintln!("lotus-exec rejected peer uid {}", peer.uid());
        let _ = write_response(&mut stream, &Response::error("unauthorized peer"));
        return;
    }
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    let mut request = match read_request(&mut stream) {
        Ok(request) => request,
        Err(error) => {
            let _ = write_response(&mut stream, &Response::error(error));
            return;
        }
    };
    let valid = valid_request(&request);
    let mut secret = std::mem::take(&mut request.secret);
    let mut enable_password = request.enable_password.take().unwrap_or_default();
    let mut sudo_password = if request.sudo {
        request.sudo_password.take().unwrap_or_default()
    } else {
        String::new()
    };
    let response = if let Err(error) = valid {
        Response::error(error)
    } else if request.kind == "snmp" {
        exec_snmp(&request)
    } else if request.kind == "scan" {
        scan_host_keys(config, &request.host, request.port, request.timeout_s)
    } else {
        exec_ssh(
            config,
            &request.host,
            request.host_key_alias.as_deref(),
            request.port,
            &request.user,
            &request.command,
            &secret,
            request.auth.unwrap_or(AuthKind::Password),
            (!enable_password.is_empty()).then_some(enable_password.as_str()),
            (!sudo_password.is_empty()).then_some(sudo_password.as_str()),
            request.timeout_s,
            &request.known_hosts_lines,
        )
    };
    secret.zeroize();
    enable_password.zeroize();
    sudo_password.zeroize();
    if let Some(snmp) = request.snmp.as_mut() {
        snmp.auth_password.zeroize();
        if let Some(password) = snmp.priv_password.as_mut() {
            password.zeroize();
        }
    }
    let _ = write_response(&mut stream, &response);
}

fn read_request(stream: &mut UnixStream) -> Result<Request, String> {
    let mut length = [0u8; 4];
    stream
        .read_exact(&mut length)
        .map_err(|_| "could not read request length".to_owned())?;
    let length = u32::from_be_bytes(length) as usize;
    if length == 0 || length > MAX_FRAME {
        return Err("request size is out of range".into());
    }
    let mut body = vec![0u8; length];
    stream
        .read_exact(&mut body)
        .map_err(|_| "could not read request".to_owned())?;
    serde_json::from_slice(&body).map_err(|_| "request is not valid JSON".into())
}

fn write_response(stream: &mut UnixStream, response: &Response) -> io::Result<()> {
    let body = serde_json::to_vec(response).map_err(io::Error::other)?;
    if body.len() > MAX_FRAME {
        return Err(io::Error::other("response too large"));
    }
    stream.write_all(&(body.len() as u32).to_be_bytes())?;
    stream.write_all(&body)?;
    stream.flush()
}

fn valid_host(host: &str) -> bool {
    if host.parse::<IpAddr>().is_ok() {
        return !host.starts_with('-') && !host.contains('%');
    }
    !host.is_empty()
        && host.len() <= 253
        && !host.starts_with('-')
        && host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
}

/// A known_hosts line supplied by the daemon. Keep this narrow: the executor
/// writes the line into a temporary known_hosts file and must not accept
/// comments, markers, multiple records or control characters.
fn valid_known_hosts_line(line: &str) -> bool {
    let line = line.trim();
    if line.is_empty()
        || line.len() > 4096
        || line.starts_with('@')
        || line.starts_with('#')
        || line.contains(['\n', '\r', '\0'])
    {
        return false;
    }
    let mut parts = line.split_whitespace();
    let (Some(host), Some(key_type), Some(public_key), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    !host.is_empty()
        && host.len() <= 300
        && !host.starts_with('-')
        && !key_type.is_empty()
        && key_type.len() <= 64
        && key_type
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'@' | b'.' | b'_'))
        && !public_key.is_empty()
        && public_key.len() <= 8192
        && public_key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'='))
}

fn valid_request(request: &Request) -> Result<(), String> {
    if !valid_host(&request.host) {
        return Err("invalid host".into());
    }
    if request.port == 0 {
        return Err("invalid port".into());
    }
    if request.timeout_s == 0 || request.timeout_s > 300 {
        return Err("invalid timeout".into());
    }
    match request.kind.as_str() {
        "ssh" => {
            if let Some(alias) = request.host_key_alias.as_deref()
                && !valid_host(alias)
            {
                return Err("invalid host key alias".into());
            }
            if !valid_user(&request.user) {
                return Err("invalid user".into());
            }
            if request.command.is_empty() || request.command.len() > 64 {
                return Err("invalid command".into());
            }
            for arg in &request.command {
                if arg.is_empty() || arg.len() > 1024 || arg.contains('\0') {
                    return Err("invalid command argument".into());
                }
            }
            if request.auth.is_none() {
                return Err("missing authentication kind".into());
            }
            for line in &request.known_hosts_lines {
                if !valid_known_hosts_line(line) {
                    return Err("invalid known_hosts line".into());
                }
            }
            if let Some(password) = request.enable_password.as_deref() {
                if password.len() > 256 || password.contains(['\n', '\r', '\0']) {
                    return Err("invalid enable password".into());
                }
                if request.auth != Some(AuthKind::Password) {
                    return Err("enable mode requires password authentication".into());
                }
            }
            if let Some(password) = request.sudo_password.as_deref()
                && (password.is_empty()
                    || password.len() > 256
                    || password.contains(['\n', '\r', '\0']))
            {
                return Err("invalid sudo password".into());
            }
            if request.sudo && request.sudo_password.as_deref().is_none_or(str::is_empty) {
                return Err("sudo requires a sudo password".into());
            }
            if !request.sudo && request.sudo_password.is_some() {
                return Err("sudo password without sudo".into());
            }
            if request.sudo
                && request
                    .enable_password
                    .as_deref()
                    .is_some_and(|password| !password.is_empty())
            {
                return Err("sudo cannot be combined with enable mode".into());
            }
        }
        "scan" => {
            if request.timeout_s > 15 {
                return Err("invalid scan timeout".into());
            }
        }
        "snmp" => {
            if !valid_user(&request.user) {
                return Err("invalid SNMPv3 user".into());
            }
            let Some(snmp) = request.snmp.as_ref() else {
                return Err("missing SNMP parameters".into());
            };
            if !matches!(snmp.operation.as_str(), "get" | "walk") {
                return Err("invalid SNMP operation".into());
            }
            if snmp.oids.is_empty() || snmp.oids.len() > 32 {
                return Err("invalid OID list".into());
            }
            for oid in &snmp.oids {
                if !valid_oid(oid) {
                    return Err("invalid OID".into());
                }
            }
            if snmp_auth_protocol(&snmp.auth_protocol).is_none() {
                return Err("unsupported SNMPv3 auth protocol".into());
            }
            if snmp.auth_password.is_empty() || snmp.auth_password.len() > 256 {
                return Err("invalid SNMPv3 auth password".into());
            }
            match snmp.priv_protocol.as_deref() {
                None => {
                    if snmp
                        .priv_password
                        .as_deref()
                        .is_some_and(|password| !password.is_empty())
                    {
                        return Err("privacy password without a protocol".into());
                    }
                }
                Some(protocol) => {
                    if snmp_cipher(protocol).is_none() {
                        return Err("unsupported SNMPv3 privacy protocol".into());
                    }
                    match snmp.priv_password.as_deref() {
                        Some(password) if !password.is_empty() && password.len() <= 256 => {}
                        _ => return Err("invalid SNMPv3 privacy password".into()),
                    }
                }
            }
        }
        _ => return Err("unknown request kind".into()),
    }
    Ok(())
}

fn valid_user(user: &str) -> bool {
    !user.is_empty()
        && user.len() <= 64
        && user
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn valid_oid(oid: &str) -> bool {
    let oid = oid.trim_start_matches('.');
    !oid.is_empty()
        && oid.len() <= 128
        && oid.split('.').count() >= 2
        && oid
            .split('.')
            .all(|arc| !arc.is_empty() && arc.len() <= 10 && arc.parse::<u32>().is_ok())
}

fn snmp_auth_protocol(name: &str) -> Option<snmp2::v3::AuthProtocol> {
    use snmp2::v3::AuthProtocol;
    match name.to_ascii_lowercase().as_str() {
        "md5" => Some(AuthProtocol::Md5),
        "sha1" => Some(AuthProtocol::Sha1),
        "sha224" => Some(AuthProtocol::Sha224),
        "sha256" => Some(AuthProtocol::Sha256),
        "sha384" => Some(AuthProtocol::Sha384),
        "sha512" => Some(AuthProtocol::Sha512),
        _ => None,
    }
}

fn snmp_cipher(name: &str) -> Option<snmp2::v3::Cipher> {
    use snmp2::v3::Cipher;
    match name.to_ascii_lowercase().as_str() {
        "des" => Some(Cipher::Des),
        "aes128" => Some(Cipher::Aes128),
        "aes192" => Some(Cipher::Aes192),
        "aes256" => Some(Cipher::Aes256),
        _ => None,
    }
}

fn exec_snmp(request: &Request) -> Response {
    use snmp2::v3;
    use snmp2::{Oid, SyncSession};
    use std::str::FromStr;

    let Some(snmp) = request.snmp.as_ref() else {
        return Response::error("missing SNMP parameters");
    };
    let auth_protocol = match snmp_auth_protocol(&snmp.auth_protocol) {
        Some(protocol) => protocol,
        None => return Response::error("unsupported SNMPv3 auth protocol"),
    };
    let auth = match snmp.priv_protocol.as_deref() {
        Some(protocol) => {
            let Some(cipher) = snmp_cipher(protocol) else {
                return Response::error("unsupported SNMPv3 privacy protocol");
            };
            v3::Auth::AuthPriv {
                cipher,
                privacy_password: snmp.priv_password.clone().unwrap_or_default().into_bytes(),
            }
        }
        None => v3::Auth::AuthNoPriv,
    };
    let security = v3::Security::new(request.user.as_bytes(), snmp.auth_password.as_bytes())
        .with_auth_protocol(auth_protocol)
        .with_auth(auth);
    let timeout = Duration::from_secs(request.timeout_s.min(30));
    let mut session = match SyncSession::new_v3(
        (request.host.as_str(), request.port),
        Some(timeout),
        1,
        security,
    ) {
        Ok(session) => session,
        Err(error) => return Response::error(format!("could not open SNMP session: {error}")),
    };
    // SNMPv3 discovery: learn the authoritative engine id (and derive the
    // localized auth/privacy keys) before the first get/walk. Without this,
    // snmp2 rejects the signed request with "Security parameters not ready".
    if let Err(error) = session.init() {
        return Response::error(format!("could not initialize SNMPv3 session: {error}"));
    }
    let deadline = Instant::now() + Duration::from_secs(request.timeout_s);
    let mut varbinds = Vec::new();
    let mut truncated = false;

    for raw_oid in &snmp.oids {
        let base = raw_oid.trim_start_matches('.').to_owned();
        if snmp.operation == "get" {
            let oid = match Oid::from_str(&base) {
                Ok(oid) => oid,
                Err(_) => return Response::error("invalid OID"),
            };
            let pdu = match session.get(&oid) {
                Ok(pdu) => pdu,
                Err(error) => return Response::error(format!("SNMP get failed: {error}")),
            };
            for (oid, value) in pdu.varbinds {
                varbinds.push(snmp_varbind(oid.to_string(), value));
            }
            continue;
        }

        let mut current = base.clone();
        let mut count = 0usize;
        loop {
            if Instant::now() >= deadline {
                truncated = true;
                break;
            }
            let next = {
                let oid = match Oid::from_str(&current) {
                    Ok(oid) => oid,
                    Err(_) => return Response::error("invalid OID"),
                };
                let mut pdu = match session.getnext(&oid) {
                    Ok(pdu) => pdu,
                    Err(error) => return Response::error(format!("SNMP walk failed: {error}")),
                };
                let mut next = None;
                if let Some((oid, value)) = pdu.varbinds.next() {
                    let text = oid.to_string();
                    varbinds.push(snmp_varbind(text.clone(), value));
                    next = Some(text);
                }
                next
            };
            let Some(next) = next else { break };
            if !(next == base || next.starts_with(&format!("{base}."))) {
                break;
            }
            count += 1;
            if count >= 2000 || varbinds.len() >= 4000 {
                truncated = true;
                break;
            }
            current = next;
        }
    }

    let body = serde_json::json!({
        "operation": snmp.operation,
        "varbinds": varbinds,
        "truncated": truncated,
    });
    Response {
        status: Some(0),
        stdout: body.to_string(),
        stderr: String::new(),
        error: None,
        host_keys: None,
    }
}

fn snmp_varbind(oid: String, value: snmp2::Value<'_>) -> serde_json::Value {
    use snmp2::Value as SnmpValue;
    let (kind, value) = match value {
        SnmpValue::Boolean(value) => ("boolean", serde_json::json!(value)),
        SnmpValue::Integer(value) => ("integer", serde_json::json!(value)),
        SnmpValue::OctetString(bytes) => match std::str::from_utf8(bytes) {
            Ok(text)
                if text.chars().all(|character| {
                    !character.is_control() || character == '\n' || character == '\t'
                }) =>
            {
                ("octet_string", serde_json::json!(text))
            }
            _ => ("octet_string", serde_json::json!(hex(bytes))),
        },
        SnmpValue::ObjectIdentifier(value) => ("oid", serde_json::json!(value.to_string())),
        SnmpValue::IpAddress(address) => (
            "ip_address",
            serde_json::json!(format!(
                "{}.{}.{}.{}",
                address[0], address[1], address[2], address[3]
            )),
        ),
        SnmpValue::Counter32(value) => ("counter32", serde_json::json!(value)),
        SnmpValue::Unsigned32(value) => ("unsigned32", serde_json::json!(value)),
        SnmpValue::Timeticks(value) => ("timeticks", serde_json::json!(value)),
        SnmpValue::Counter64(value) => ("counter64", serde_json::json!(value)),
        SnmpValue::Opaque(bytes) => ("opaque", serde_json::json!(hex(bytes))),
        SnmpValue::Null => ("null", serde_json::Value::Null),
        SnmpValue::NoSuchObject => ("no_such_object", serde_json::Value::Null),
        SnmpValue::NoSuchInstance => ("no_such_instance", serde_json::Value::Null),
        SnmpValue::EndOfMibView => ("end_of_mib_view", serde_json::Value::Null),
        other => ("unsupported", serde_json::json!(format!("{other:?}"))),
    };
    serde_json::json!({ "oid": oid, "type": kind, "value": value })
}

/// Scan a host for its public SSH keys without authenticating or sending a
/// credential. This is used only to turn an unknown-host failure into a
/// Bearer-approvable proposal.
fn scan_host_keys(config: &Config, host: &str, port: u16, timeout_s: u64) -> Response {
    if !config.ssh_keyscan.is_file() {
        return Response::error("ssh-keyscan binary is missing");
    }
    let timeout = timeout_s.clamp(1, 10).to_string();
    let port = port.to_string();
    let mut child = match Command::new(&config.ssh_keyscan)
        .arg("-T")
        .arg(&timeout)
        .arg("-p")
        .arg(&port)
        .arg("-t")
        .arg("ed25519,ecdsa,rsa")
        .arg(host)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", &config.data_dir)
        .env("LANG", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(child) => child,
        Err(error) => return Response::error(format!("could not start ssh-keyscan: {error}")),
    };
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let out_reader = stdout.map(|stdout| thread::spawn(move || read_capped(stdout)));
    let err_reader = stderr.map(|stderr| thread::spawn(move || read_capped(stderr)));
    let started = Instant::now();
    let deadline = Duration::from_secs(timeout_s.clamp(1, 10) + 2);
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if started.elapsed() >= deadline => {
                timed_out = true;
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            Ok(None) => thread::sleep(Duration::from_millis(50)),
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Response::error(format!("ssh-keyscan wait failed: {error}"));
            }
        }
    };
    let stdout = out_reader
        .and_then(|handle| handle.join().ok())
        .unwrap_or_default();
    let stderr = err_reader
        .and_then(|handle| handle.join().ok())
        .unwrap_or_default();
    if timed_out {
        return Response::error("ssh-keyscan timed out");
    }
    let mut keys = Vec::new();
    for line in stdout.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let (Some(_host), Some(key_type), Some(public_key), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        if !key_type.starts_with("ssh-") && !key_type.starts_with("ecdsa-sha2-") {
            continue;
        }
        if public_key.is_empty()
            || public_key.len() > 8192
            || !public_key
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'='))
        {
            continue;
        }
        if keys.iter().any(|key: &HostKey| key.key_type == key_type) {
            continue;
        }
        keys.push(HostKey {
            key_type: key_type.to_owned(),
            public_key: public_key.to_owned(),
        });
    }
    if keys.is_empty() {
        let detail = stderr.trim();
        return Response::error(if detail.is_empty() {
            "ssh-keyscan returned no host keys".to_owned()
        } else {
            format!("ssh-keyscan returned no host keys: {detail}")
        });
    }
    let _ = status;
    Response {
        status: Some(0),
        stdout: String::new(),
        stderr,
        error: None,
        host_keys: Some(keys),
    }
}

fn stage_known_hosts(config: &Config, tag: &str, extra: &[String]) -> Result<PathBuf, String> {
    let mut content = fs::read(&config.known_hosts)
        .map_err(|error| format!("known_hosts read failed: {error}"))?;
    if !content.is_empty() && !content.ends_with(b"\n") {
        content.push(b'\n');
    }
    for line in extra {
        content.extend_from_slice(line.trim().as_bytes());
        content.push(b'\n');
    }
    let path = config.data_dir.join(format!("known-hosts-{tag}"));
    write_private(&path, &content, 0o600)
        .map_err(|error| format!("known_hosts write failed: {error}"))?;
    Ok(path)
}

#[allow(clippy::too_many_arguments)]
fn exec_ssh(
    config: &Config,
    host: &str,
    host_key_alias: Option<&str>,
    port: u16,
    user: &str,
    command: &[String],
    secret: &str,
    auth: AuthKind,
    enable_password: Option<&str>,
    sudo_password: Option<&str>,
    timeout_s: u64,
    known_hosts_lines: &[String],
) -> Response {
    if let Some(enable) = enable_password
        && !enable.is_empty()
        && auth == AuthKind::Password
    {
        return exec_ssh_enable(
            config,
            host,
            port,
            user,
            command,
            secret,
            enable,
            timeout_s,
            known_hosts_lines,
        );
    }
    if !config.ssh.is_file() {
        return Response::error("ssh binary is missing");
    }
    let tag = match random_tag() {
        Ok(tag) => tag,
        Err(_) => return Response::error("randomness failed"),
    };
    let key_path = config.data_dir.join(format!("key-{tag}"));
    let password_path = config.data_dir.join(format!("password-{tag}"));
    let askpass_path = config.data_dir.join(format!("askpass-{tag}.sh"));
    let known_hosts_path = match stage_known_hosts(config, &tag, known_hosts_lines) {
        Ok(path) => path,
        Err(error) => return Response::error(error),
    };
    let is_key = auth == AuthKind::SshKey;

    let cleanup = || {
        let _ = fs::remove_file(&key_path);
        let _ = fs::remove_file(&password_path);
        let _ = fs::remove_file(&askpass_path);
        let _ = fs::remove_file(&known_hosts_path);
    };

    let mut command_builder = Command::new(&config.ssh);
    command_builder
        .process_group(0)
        .arg("-F")
        .arg("/dev/null")
        .arg("-o")
        .arg("BatchMode=no")
        .arg("-o")
        .arg("StrictHostKeyChecking=yes")
        .arg("-o")
        .arg(format!("UserKnownHostsFile={}", known_hosts_path.display()))
        .arg("-o")
        .arg("GlobalKnownHostsFile=/dev/null")
        .arg("-o")
        .arg(format!("HostKeyAlias={}", host_key_alias.unwrap_or(host)))
        .arg("-o")
        .arg(format!("ConnectTimeout={}", timeout_s.min(10)))
        .arg("-o")
        .arg("ServerAliveInterval=5")
        .arg("-o")
        .arg("ServerAliveCountMax=2")
        .arg("-o")
        .arg("NumberOfPasswordPrompts=1")
        .arg("-o")
        .arg("LogLevel=ERROR")
        .arg("-l")
        .arg(user)
        .arg("-p")
        .arg(port.to_string())
        .arg(host);
    command_builder.env_clear();
    command_builder
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", &config.data_dir)
        .env("LANG", "C")
        .stdin(if sudo_password.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    if is_key {
        if let Err(error) = write_private(&key_path, secret.as_bytes(), 0o600) {
            cleanup();
            return Response::error(format!("could not stage SSH key: {error}"));
        }
        command_builder
            .arg("-i")
            .arg(&key_path)
            .arg("-o")
            .arg("IdentitiesOnly=yes")
            .arg("-o")
            .arg("PreferredAuthentications=publickey")
            .arg("-o")
            .arg("PasswordAuthentication=no")
            .arg("-o")
            .arg("KbdInteractiveAuthentication=no");
    } else {
        if let Err(error) = write_private(&password_path, secret.as_bytes(), 0o600) {
            cleanup();
            return Response::error(format!("could not stage SSH password: {error}"));
        }
        let script = "#!/bin/sh\ncat \"$LOTUS_ASKPASS_FILE\"\n";
        if let Err(error) = write_private(&askpass_path, script.as_bytes(), 0o700) {
            cleanup();
            return Response::error(format!("could not stage askpass helper: {error}"));
        }
        command_builder
            .env("SSH_ASKPASS", &askpass_path)
            .env("SSH_ASKPASS_REQUIRE", "force")
            .env("LOTUS_ASKPASS_FILE", &password_path)
            .env("DISPLAY", ":0")
            .arg("-o")
            .arg("PreferredAuthentications=password,keyboard-interactive")
            .arg("-o")
            .arg("PubkeyAuthentication=no")
            .arg("-o")
            .arg("KbdInteractiveAuthentication=yes");
    }
    if sudo_password.is_some() {
        // Run the remote command through sudo -S. -k ignores any cached
        // timestamp and -p '' suppresses the prompt; the password goes to
        // stdin, never to argv or the environment.
        let remote = format!("sudo -S -k -p '' -- {}", remote_command_line(command));
        command_builder.arg(remote);
    } else {
        command_builder.args(command);
    }

    let mut child = match command_builder.spawn() {
        Ok(child) => child,
        Err(error) => {
            cleanup();
            return Response::error(format!("could not start ssh: {error}"));
        }
    };
    if let Some(password) = sudo_password
        && let Some(mut stdin) = child.stdin.take()
    {
        let _ = stdin.write_all(password.as_bytes());
        let _ = stdin.write_all(b"\n");
        let _ = stdin.flush();
    }
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let out_reader = stdout.map(|stdout| thread::spawn(move || read_capped(stdout)));
    let err_reader = stderr.map(|stderr| thread::spawn(move || read_capped(stderr)));

    let started = Instant::now();
    let deadline = Duration::from_secs(timeout_s);
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if started.elapsed() >= deadline => {
                timed_out = true;
                // Kill the whole local process group. Killing only ssh can
                // leave its remote-command children holding the pipes open,
                // which makes a one-second timeout take as long as the child.
                let _ = killpg(Pid::from_raw(child.id() as i32), Signal::SIGKILL);
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            Ok(None) => thread::sleep(Duration::from_millis(50)),
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                cleanup();
                return Response::error(format!("ssh wait failed: {error}"));
            }
        }
    };
    let stdout = out_reader
        .and_then(|handle| handle.join().ok())
        .unwrap_or_default();
    let stderr = err_reader
        .and_then(|handle| handle.join().ok())
        .unwrap_or_default();
    cleanup();

    if timed_out {
        return Response {
            status: None,
            stdout,
            stderr,
            error: Some("SSH command timed out".into()),
            host_keys: None,
        };
    }
    Response {
        status: status.and_then(|status| status.code()),
        stdout,
        stderr,
        error: None,
        host_keys: None,
    }
}

fn remote_command_line(command: &[String]) -> String {
    command
        .iter()
        .map(|argument| sh_quote(argument))
        .collect::<Vec<_>>()
        .join(" ")
}

fn sh_quote(argument: &str) -> String {
    if !argument.is_empty()
        && argument.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'-' | b'_' | b'.' | b'/' | b':' | b'=' | b'@' | b',' | b'%' | b'+'
                )
        })
    {
        argument.to_owned()
    } else {
        format!("'{}'", argument.replace('\'', "'\\''"))
    }
}

/// Cisco enable mode needs an interactive SSH session: the executor sends
/// `enable`, waits for the password prompt, and only then runs the command.
/// The enable password travels over stdin, never in argv or the environment.
#[allow(clippy::too_many_arguments)]
fn exec_ssh_enable(
    config: &Config,
    host: &str,
    port: u16,
    user: &str,
    command: &[String],
    secret: &str,
    enable_password: &str,
    timeout_s: u64,
    known_hosts_lines: &[String],
) -> Response {
    if !config.ssh.is_file() {
        return Response::error("ssh binary is missing");
    }
    let tag = match random_tag() {
        Ok(tag) => tag,
        Err(_) => return Response::error("randomness failed"),
    };
    let password_path = config.data_dir.join(format!("password-{tag}"));
    let askpass_path = config.data_dir.join(format!("askpass-{tag}.sh"));
    let known_hosts_path = match stage_known_hosts(config, &tag, known_hosts_lines) {
        Ok(path) => path,
        Err(error) => return Response::error(error),
    };
    let cleanup = || {
        let _ = fs::remove_file(&password_path);
        let _ = fs::remove_file(&askpass_path);
        let _ = fs::remove_file(&known_hosts_path);
    };
    if let Err(error) = write_private(&password_path, secret.as_bytes(), 0o600) {
        cleanup();
        return Response::error(format!("could not stage SSH password: {error}"));
    }
    let script = "#!/bin/sh\ncat \"$LOTUS_ASKPASS_FILE\"\n";
    if let Err(error) = write_private(&askpass_path, script.as_bytes(), 0o700) {
        cleanup();
        return Response::error(format!("could not stage askpass helper: {error}"));
    }

    let mut builder = Command::new(&config.ssh);
    builder
        .process_group(0)
        .arg("-F")
        .arg("/dev/null")
        .arg("-o")
        .arg("BatchMode=no")
        .arg("-o")
        .arg("StrictHostKeyChecking=yes")
        .arg("-o")
        .arg(format!("UserKnownHostsFile={}", known_hosts_path.display()))
        .arg("-o")
        .arg("GlobalKnownHostsFile=/dev/null")
        .arg("-o")
        .arg(format!("HostKeyAlias={host}"))
        .arg("-o")
        .arg(format!("ConnectTimeout={}", timeout_s.min(10)))
        .arg("-o")
        .arg("ServerAliveInterval=5")
        .arg("-o")
        .arg("ServerAliveCountMax=2")
        .arg("-o")
        .arg("NumberOfPasswordPrompts=1")
        .arg("-o")
        .arg("LogLevel=ERROR")
        .arg("-o")
        .arg("PreferredAuthentications=password,keyboard-interactive")
        .arg("-o")
        .arg("PubkeyAuthentication=no")
        .arg("-o")
        .arg("KbdInteractiveAuthentication=yes")
        .arg("-tt")
        .arg("-l")
        .arg(user)
        .arg("-p")
        .arg(port.to_string())
        .arg(host)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", &config.data_dir)
        .env("LANG", "C")
        .env("SSH_ASKPASS", &askpass_path)
        .env("SSH_ASKPASS_REQUIRE", "force")
        .env("LOTUS_ASKPASS_FILE", &password_path)
        .env("DISPLAY", ":0")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = match builder.spawn() {
        Ok(child) => child,
        Err(error) => {
            cleanup();
            return Response::error(format!("could not start ssh: {error}"));
        }
    };
    let mut stdin = match child.stdin.take() {
        Some(stdin) => stdin,
        None => {
            cleanup();
            return Response::error("ssh stdin is unavailable");
        }
    };
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let (sender, receiver) = std::sync::mpsc::channel();
    let out_reader = stdout.map(|mut stdout| {
        thread::spawn(move || {
            let mut buffer = [0u8; 4096];
            loop {
                match stdout.read(&mut buffer) {
                    Ok(0) => break,
                    Ok(count) => {
                        if sender.send(buffer[..count].to_vec()).is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        })
    });
    let err_reader = stderr.map(|stderr| thread::spawn(move || read_capped(stderr)));

    let started = Instant::now();
    let deadline = Duration::from_secs(timeout_s);
    let mut output = Vec::new();
    let mut sent_password = false;
    let mut sent_command = false;
    let mut denied = false;
    let mut timed_out = false;
    let command_line = format!("{}\n", remote_command_line(command));

    let _ = stdin.write_all(b"terminal length 0\n");
    let _ = stdin.write_all(b"enable\n");
    let _ = stdin.flush();
    let status = loop {
        if started.elapsed() >= deadline {
            timed_out = true;
            let _ = killpg(Pid::from_raw(child.id() as i32), Signal::SIGKILL);
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        match receiver.recv_timeout(Duration::from_millis(100)) {
            Ok(chunk) => {
                output.extend_from_slice(&chunk);
                let text = String::from_utf8_lossy(&output).to_ascii_lowercase();
                if !sent_password && text.contains("password") {
                    let _ = stdin.write_all(enable_password.as_bytes());
                    let _ = stdin.write_all(b"\n");
                    let _ = stdin.flush();
                    sent_password = true;
                }
                if !sent_command && (sent_password || started.elapsed() >= Duration::from_secs(3)) {
                    let _ = stdin.write_all(command_line.as_bytes());
                    let _ = stdin.write_all(b"exit\n");
                    let _ = stdin.flush();
                    sent_command = true;
                }
                if text.contains("% access denied")
                    || text.contains("% authorization failed")
                    || text.contains("authentication failed")
                {
                    denied = true;
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                if !sent_command && (sent_password || started.elapsed() >= Duration::from_secs(3)) {
                    let _ = stdin.write_all(command_line.as_bytes());
                    let _ = stdin.write_all(b"exit\n");
                    let _ = stdin.flush();
                    sent_command = true;
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                break child.try_wait().ok().flatten();
            }
        }
        if let Ok(Some(status)) = child.try_wait() {
            break Some(status);
        }
    };
    let status = match status {
        Some(status) => Some(status),
        None => child.wait().ok(),
    };
    let _ = stdin.write_all(b"exit\n");
    let _ = stdin.flush();
    drop(stdin);
    if let Some(handle) = out_reader {
        let _ = handle.join();
    }
    let stderr = err_reader
        .and_then(|handle| handle.join().ok())
        .unwrap_or_default();
    cleanup();

    if timed_out {
        return Response {
            status: None,
            stdout: filter_enable_output(&String::from_utf8_lossy(&output)),
            stderr,
            error: Some("SSH command timed out".into()),
            host_keys: None,
        };
    }
    if denied {
        return Response {
            status: status.and_then(|status| status.code()),
            stdout: String::new(),
            stderr,
            error: Some("enable mode was refused".into()),
            host_keys: None,
        };
    }
    Response {
        status: status.and_then(|status| status.code()),
        stdout: filter_enable_output(&String::from_utf8_lossy(&output)),
        stderr,
        error: None,
        host_keys: None,
    }
}

fn filter_enable_output(text: &str) -> String {
    text.lines()
        .filter(|line| {
            let trimmed = line.trim();
            let lower = trimmed.to_ascii_lowercase();
            !(lower == "enable"
                || lower.ends_with(">enable")
                || lower.ends_with("#enable")
                || lower == "exit"
                || lower.ends_with(">exit")
                || lower.ends_with("#exit")
                || lower == "password"
                || lower.starts_with("password:")
                || lower.ends_with("password:"))
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn write_private(path: &Path, bytes: &[u8], mode: u32) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)?;
    file.write_all(bytes)?;
    file.flush()
}

fn read_capped(mut reader: impl Read) -> String {
    let mut collected = Vec::new();
    let mut buffer = [0u8; 8192];
    loop {
        match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(count) => {
                if collected.len() < MAX_OUTPUT {
                    let remaining = MAX_OUTPUT - collected.len();
                    collected.extend_from_slice(&buffer[..count.min(remaining)]);
                }
            }
            Err(_) => break,
        }
    }
    String::from_utf8_lossy(&collected).into_owned()
}

fn random_tag() -> Result<String, ()> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| ())?;
    Ok(hex(&bytes))
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut value = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        value.push(DIGITS[(byte >> 4) as usize] as char);
        value.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    value
}

fn lookup_uid(name: &str) -> Option<u32> {
    let text = fs::read_to_string("/etc/passwd").ok()?;
    for line in text.lines() {
        let mut fields = line.split(':');
        if fields.next() == Some(name) {
            let _password = fields.next()?;
            return fields.next()?.parse().ok();
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn base_request() -> Request {
        Request {
            kind: "ssh".into(),
            host: "service.example".into(),
            host_key_alias: None,
            port: 22,
            user: "admin".into(),
            command: vec!["id".into()],
            secret: "secret".into(),
            auth: Some(AuthKind::Password),
            enable_password: None,
            sudo: false,
            sudo_password: None,
            timeout_s: 30,
            snmp: None,
            known_hosts_lines: Vec::new(),
        }
    }

    #[test]
    fn request_validation_rejects_bad_destination_not_remote_command_syntax() {
        assert!(valid_request(&base_request()).is_ok());

        let mut bad = base_request();
        bad.host = "-oProxyCommand=evil".into();
        assert!(valid_request(&bad).is_err());

        let mut remote_shell = base_request();
        remote_shell.command = vec!["id;whoami".into()];
        assert!(
            valid_request(&remote_shell).is_ok(),
            "command syntax belongs to the remote shell, not the broker"
        );

        let mut flags = base_request();
        flags.command = vec!["hostname".into(), "-f".into()];
        assert!(
            valid_request(&flags).is_ok(),
            "flags are remote command arguments, not ssh options"
        );

        let mut bad = base_request();
        bad.port = 0;
        assert!(valid_request(&bad).is_err());

        let mut bad = base_request();
        bad.timeout_s = 301;
        assert!(valid_request(&bad).is_err());
    }

    #[test]
    fn known_hosts_lines_reject_multiple_records_and_injection() {
        assert!(valid_known_hosts_line(
            "service.example ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKey"
        ));
        assert!(valid_known_hosts_line(
            "[service.example]:2222 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKey"
        ));
        assert!(!valid_known_hosts_line(
            "service.example ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKey extra"
        ));
        assert!(!valid_known_hosts_line(
            "@cert-authority *.example ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKey"
        ));
        assert!(!valid_known_hosts_line(
            "service.example ssh-ed25519 AAAA\nother.example ssh-rsa AAAA"
        ));
    }

    #[test]
    fn remote_flags_reach_ssh_argv() {
        let args_file =
            std::env::temp_dir().join(format!("lotus-exec-flags-{}", random_tag().expect("tag")));
        let script = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > {}\nexit 0\n",
            args_file.display()
        );
        let (config, dir) = fake_ssh_config(&script);
        fs::create_dir_all(&config.data_dir).expect("data dir");
        let request = Request {
            command: vec!["hostname".into(), "-f".into()],
            host_key_alias: Some("service.example".into()),
            ..base_request()
        };
        assert!(valid_request(&request).is_ok());
        let response = exec_ssh(
            &config,
            &request.host,
            request.host_key_alias.as_deref(),
            request.port,
            &request.user,
            &request.command,
            &request.secret,
            request.auth.unwrap_or(AuthKind::Password),
            None,
            None,
            request.timeout_s.max(30),
            &[],
        );
        assert_eq!(
            response.status,
            Some(0),
            "executor error: {:?}",
            response.error
        );
        let args = fs::read_to_string(&args_file).expect("args");
        assert!(args.lines().any(|line| line == "-f"));
        assert!(args.contains("HostKeyAlias=service.example"));
        let _ = fs::remove_dir_all(dir);
        let _ = fs::remove_file(args_file);
    }

    #[test]
    fn host_validation_accepts_pinned_ip_literals_and_aliases() {
        let mut request = base_request();
        request.host = "2606:4700:4700::1111".into();
        request.host_key_alias = Some("service.example".into());
        assert!(valid_request(&request).is_ok());

        request.host_key_alias = Some("-oProxyCommand=evil".into());
        assert!(valid_request(&request).is_err());
    }

    #[test]
    fn lookup_uid_reads_the_uid_field() {
        assert_eq!(lookup_uid("root"), Some(0));
    }

    fn fake_ssh_config(script_body: &str) -> (Config, PathBuf) {
        let dir =
            std::env::temp_dir().join(format!("lotus-exec-test-{}", random_tag().expect("tag")));
        fs::create_dir_all(&dir).expect("test dir");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("mode");
        let known_hosts = dir.join("known_hosts");
        fs::write(&known_hosts, "").expect("known_hosts");
        let ssh = dir.join("ssh-fake");
        fs::write(&ssh, script_body).expect("script");
        fs::set_permissions(&ssh, fs::Permissions::from_mode(0o755)).expect("script mode");
        // A concurrent fork can briefly hold the write descriptor, which makes
        // the kernel report ETXTBSY when the test immediately execs the script.
        std::thread::sleep(std::time::Duration::from_millis(25));
        (
            Config {
                socket: dir.join("exec.sock"),
                known_hosts,
                allowed_user: "nobody".into(),
                data_dir: dir.join("data"),
                ssh,
                ssh_keyscan: dir.join("ssh-keyscan-fake"),
            },
            dir,
        )
    }

    #[test]
    fn explicit_auth_kind_selects_key_or_password_path() {
        let args_file =
            std::env::temp_dir().join(format!("lotus-exec-args-{}", random_tag().expect("tag")));
        let script = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > {}\nexit 0\n",
            args_file.display()
        );
        let (config, dir) = fake_ssh_config(&script);
        fs::create_dir_all(&config.data_dir).expect("data dir");

        let key_like_password = "-----BEGIN OPENSSH PRIVATE KEY-----\nnot-a-key";
        let response = exec_ssh(
            &config,
            "service.example",
            None,
            22,
            "admin",
            &["id".into()],
            key_like_password,
            AuthKind::Password,
            None,
            None,
            5,
            &[],
        );
        assert_eq!(response.status, Some(0));
        let args = fs::read_to_string(&args_file).expect("args");
        assert!(args.contains("PreferredAuthentications=password,keyboard-interactive"));
        assert!(!args.lines().any(|line| line == "-i"));

        let response = exec_ssh(
            &config,
            "service.example",
            None,
            22,
            "admin",
            &["id".into()],
            "not-a-pem-key",
            AuthKind::SshKey,
            None,
            None,
            5,
            &[],
        );
        assert_eq!(response.status, Some(0));
        let args = fs::read_to_string(&args_file).expect("args");
        assert!(args.lines().any(|line| line == "-i"));
        assert!(args.contains("IdentitiesOnly=yes"));
        assert!(!args.contains("PreferredAuthentications=password"));

        assert!(
            fs::read_dir(&config.data_dir)
                .expect("data dir")
                .next()
                .is_none(),
            "temporary credential files were not removed"
        );

        let _ = fs::remove_dir_all(dir);
        let _ = fs::remove_file(args_file);
    }

    #[test]
    fn executor_caps_output() {
        let input = vec![b'x'; MAX_OUTPUT + 1024];
        assert_eq!(read_capped(input.as_slice()).len(), MAX_OUTPUT);
    }

    #[test]
    fn executor_caps_a_timed_out_ssh_process() {
        let script = "#!/bin/sh\nsleep 5\nexit 0\n";
        let (config, dir) = fake_ssh_config(script);
        fs::create_dir_all(&config.data_dir).expect("data dir");
        let started = Instant::now();
        let response = exec_ssh(
            &config,
            "service.example",
            None,
            22,
            "admin",
            &["id".into()],
            "secret",
            AuthKind::Password,
            None,
            None,
            1,
            &[],
        );
        assert!(
            response
                .error
                .as_deref()
                .unwrap_or("")
                .contains("timed out")
        );
        assert!(started.elapsed() < Duration::from_secs(4));
        let _ = fs::remove_dir_all(dir);
    }

    fn snmp_request() -> Request {
        let mut request = base_request();
        request.kind = "snmp".into();
        request.port = 161;
        request.user = "monitor".into();
        request.command.clear();
        request.secret.clear();
        request.auth = None;
        request.snmp = Some(SnmpRequest {
            auth_protocol: "sha256".into(),
            auth_password: "auth-secret".into(),
            priv_protocol: Some("aes128".into()),
            priv_password: Some("priv-secret".into()),
            operation: "get".into(),
            oids: vec!["1.3.6.1.2.1.1.1.0".into()],
        });
        request
    }

    #[test]
    fn snmp_validation_requires_v3_credentials_and_numeric_oids() {
        assert!(valid_request(&snmp_request()).is_ok());

        let mut bad = snmp_request();
        if let Some(snmp) = bad.snmp.as_mut() {
            snmp.oids = vec!["1.3.6.1.inject".into()];
        }
        assert!(valid_request(&bad).is_err());

        let mut bad = snmp_request();
        if let Some(snmp) = bad.snmp.as_mut() {
            snmp.oids = vec!["1.3.6.1.2.1.1.1.0".into(); 33];
        }
        assert!(valid_request(&bad).is_err());

        let mut bad = snmp_request();
        if let Some(snmp) = bad.snmp.as_mut() {
            snmp.auth_protocol = "none".into();
        }
        assert!(valid_request(&bad).is_err());

        let mut bad = snmp_request();
        if let Some(snmp) = bad.snmp.as_mut() {
            snmp.priv_password = None;
        }
        assert!(valid_request(&bad).is_err());

        let mut bad = snmp_request();
        bad.kind = "telnet".into();
        assert!(valid_request(&bad).is_err());
    }

    #[test]
    fn snmp_values_are_rendered_as_typed_json() {
        use snmp2::Value as SnmpValue;
        let integer = snmp_varbind("1.3.6.1".into(), SnmpValue::Integer(7));
        assert_eq!(integer["type"], "integer");
        assert_eq!(integer["value"], 7);

        let text = snmp_varbind("1.3.6.1".into(), SnmpValue::OctetString(b"lotus"));
        assert_eq!(text["value"], "lotus");

        let binary = snmp_varbind("1.3.6.1".into(), SnmpValue::OctetString(&[0xff, 0x00]));
        assert_eq!(binary["value"], "ff00");
    }

    #[test]
    fn enable_arguments_are_quoted_and_prompts_are_stripped() {
        assert_eq!(sh_quote("show"), "show");
        assert_eq!(sh_quote("192.168.1.1"), "192.168.1.1");
        assert_eq!(sh_quote("a b"), "'a b'");
        assert_eq!(sh_quote("it's"), "'it'\\''s'");
        assert_eq!(
            filter_enable_output("switch>enable\nPassword: \nswitch#show run\nexit\n"),
            "switch#show run"
        );
    }

    #[test]
    fn enable_mode_prompts_for_the_password_and_runs_the_command() {
        let script = "#!/bin/sh\nread first\nread second\nprintf 'Password: '\nread secret\nprintf '\\nswitch#'\nread command\necho \"OUTPUT: $command\"\nread done\nexit 0\n";
        let (config, dir) = fake_ssh_config(script);
        fs::create_dir_all(&config.data_dir).expect("data dir");
        let response = exec_ssh(
            &config,
            "switch.example",
            None,
            22,
            "admin",
            &["show".into(), "version".into()],
            "login-secret",
            AuthKind::Password,
            Some("enable-secret"),
            None,
            10,
            &[],
        );
        assert_eq!(response.status, Some(0), "error: {:?}", response.error);
        assert!(
            response.stdout.contains("OUTPUT: show version"),
            "stdout: {}",
            response.stdout
        );
        assert!(!response.stdout.contains("enable-secret"));
        assert!(!response.stdout.contains("Password:"));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn sudo_validation_requires_a_password_and_rejects_newlines() {
        let mut request = base_request();
        request.sudo = true;
        assert!(valid_request(&request).is_err(), "sudo needs a password");

        request.sudo_password = Some("sudo-secret".into());
        assert!(valid_request(&request).is_ok());

        let mut without_sudo = base_request();
        without_sudo.sudo_password = Some("sudo-secret".into());
        assert!(valid_request(&without_sudo).is_err());

        let mut bad = base_request();
        bad.sudo = true;
        bad.sudo_password = Some("two\nlines".into());
        assert!(valid_request(&bad).is_err());

        let mut combined = base_request();
        combined.sudo = true;
        combined.sudo_password = Some("sudo-secret".into());
        combined.enable_password = Some("enable-secret".into());
        assert!(valid_request(&combined).is_err());
    }

    #[test]
    fn sudo_runs_the_command_through_sudo_s_with_the_password_on_stdin() {
        let args_file = std::env::temp_dir().join(format!(
            "lotus-exec-sudo-args-{}",
            random_tag().expect("tag")
        ));
        let stdin_file = std::env::temp_dir().join(format!(
            "lotus-exec-sudo-stdin-{}",
            random_tag().expect("tag")
        ));
        let script = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > {}\ncat > {}\nexit 0\n",
            args_file.display(),
            stdin_file.display()
        );
        let (config, dir) = fake_ssh_config(&script);
        fs::create_dir_all(&config.data_dir).expect("data dir");
        let response = exec_ssh(
            &config,
            "service.example",
            None,
            22,
            "admin",
            &["systemctl".into(), "restart".into(), "my service".into()],
            "login-secret",
            AuthKind::Password,
            None,
            Some("sudo-secret"),
            10,
            &[],
        );
        assert_eq!(response.status, Some(0), "error: {:?}", response.error);
        let args = fs::read_to_string(&args_file).expect("args");
        assert!(
            args.lines()
                .any(|line| line == "sudo -S -k -p '' -- systemctl restart 'my service'"),
            "args: {args}"
        );
        assert!(!args.contains("sudo-secret"));
        let stdin = fs::read_to_string(&stdin_file).expect("stdin");
        assert_eq!(stdin, "sudo-secret\n");
        let _ = fs::remove_dir_all(dir);
        let _ = fs::remove_file(args_file);
        let _ = fs::remove_file(stdin_file);
    }
}
