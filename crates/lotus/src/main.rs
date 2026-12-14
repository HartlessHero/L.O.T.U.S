#![forbid(unsafe_code)]

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

use lotus_core::{AuditLog, Store, create_bundle, restore_bundle, restore_bundle_with_key};
use zeroize::Zeroizing;

fn main() {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("mcp-stdio") => {
            if let Err(error) = mcp_stdio(args) {
                eprintln!("lotus mcp-stdio: {error}");
                std::process::exit(1);
            }
        }
        Some("backup") => {
            if let Err(error) = backup(args) {
                eprintln!("lotus backup: {error}");
                std::process::exit(1);
            }
        }
        Some("restore") => {
            if let Err(error) = restore(args) {
                eprintln!("lotus restore: {error}");
                std::process::exit(1);
            }
        }
        Some("doctor") => {
            if let Err(error) = doctor(args) {
                eprintln!("lotus doctor: {error}");
                std::process::exit(1);
            }
        }
        Some("agent-keygen") => {
            if let Err(error) = agent_keygen(args) {
                eprintln!("lotus agent-keygen: {error}");
                std::process::exit(1);
            }
        }
        Some("--version") | Some("-V") => println!("lotus {}", lotus_core::VERSION),
        Some("--help") | Some("-h") | None => usage(),
        Some(other) => {
            eprintln!("lotus: unknown command {other}");
            usage();
            std::process::exit(2);
        }
    }
}

fn usage() {
    println!("lotus {}", lotus_core::VERSION);
    println!("usage:");
    println!(
        "  lotus mcp-stdio --agent <id> [--socket <path>] [--url https://host:port --ca <pem>]"
    );
    println!("  lotus backup --data-dir <path> --out <bundle> --passphrase-file <file>");
    println!("  lotus restore --data-dir <path> --bundle <bundle> [--passphrase-file <file>]");
    println!("  lotus doctor [--data-dir <path>] [--socket <path>]");
    println!("  lotus agent-keygen --out <seed-file>");
    println!();
    println!(
        "mcp-stdio reads JSON-RPC lines on stdin and forwards them to the local agent MCP endpoint."
    );
    println!("The agent id may also come from LOTUS_AGENT_ID; the socket from LOTUS_AGENT_SOCKET.");
}

fn mcp_stdio(mut args: impl Iterator<Item = String>) -> Result<(), String> {
    let mut agent = std::env::var("LOTUS_AGENT_ID").ok();
    let mut socket = std::env::var_os("LOTUS_AGENT_SOCKET")
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("LOTUS_DATA_DIR")
                .map(PathBuf::from)
                .map(|dir| dir.join("agent.sock"))
        })
        .unwrap_or_else(|| PathBuf::from("/run/lotus-bearer/agent.sock"));
    let mut url = std::env::var("LOTUS_AGENT_URL").ok();
    let mut ca = std::env::var_os("LOTUS_AGENT_CA").map(PathBuf::from);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--agent" => agent = args.next(),
            "--socket" => {
                socket = args
                    .next()
                    .map(PathBuf::from)
                    .ok_or_else(|| "--socket needs a path".to_owned())?;
            }
            "--url" => url = Some(args.next().ok_or_else(|| "--url needs a URL".to_owned())?),
            "--ca" => {
                ca = Some(PathBuf::from(
                    args.next()
                        .ok_or_else(|| "--ca needs a PEM path".to_owned())?,
                ))
            }
            "--help" | "-h" => {
                usage();
                return Ok(());
            }
            other => return Err(format!("unknown argument {other}")),
        }
    }
    let agent = agent
        .filter(|value| !value.is_empty() && value.len() <= 64)
        .ok_or_else(|| "an agent id is required (--agent or LOTUS_AGENT_ID)".to_owned())?;

    let stdin = std::io::stdin();
    let mut line = String::new();
    loop {
        line.clear();
        let read = stdin
            .read_line(&mut line)
            .map_err(|error| format!("stdin: {error}"))?;
        if read == 0 {
            return Ok(());
        }
        let request = line.trim();
        if request.is_empty() {
            continue;
        }
        let response = forward(&socket, url.as_deref(), ca.as_deref(), &agent, request)?;
        if !response.is_empty() {
            println!("{response}");
            let _ = std::io::stdout().flush();
        }
    }
}

fn backup(mut args: impl Iterator<Item = String>) -> Result<(), String> {
    let mut data_dir = std::env::var_os("LOTUS_DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/var/lib/lotus-bearer"));
    let mut out: Option<PathBuf> = None;
    let mut passphrase_file: Option<PathBuf> = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--data-dir" => data_dir = PathBuf::from(args.next().ok_or("--data-dir needs a path")?),
            "--out" => out = Some(PathBuf::from(args.next().ok_or("--out needs a path")?)),
            "--passphrase-file" => {
                passphrase_file = Some(PathBuf::from(
                    args.next().ok_or("--passphrase-file needs a path")?,
                ))
            }
            other => return Err(format!("unknown argument {other}")),
        }
    }
    let out = out.ok_or("--out is required")?;
    let passphrase_file = passphrase_file.ok_or("--passphrase-file is required")?;
    if !data_dir.join("vault.db").exists() {
        return Err(format!("no vault at {}", data_dir.display()));
    }
    if let Some(parent) = out.parent() {
        std::fs::create_dir_all(parent).map_err(|error| error.to_string())?;
    }

    let passphrase = Zeroizing::new(
        std::fs::read_to_string(&passphrase_file).map_err(|error| error.to_string())?,
    );
    let passphrase = passphrase.trim_end_matches(['\n', '\r']).as_bytes();
    let store = Store::open(data_dir.join("vault.db")).map_err(|error| error.to_string())?;
    let vault = store
        .unlock(passphrase)
        .map_err(|_| "authentication failed".to_owned())?;
    let audit_key = store.audit_key(&vault).map_err(|error| error.to_string())?;
    let signing_key = store.audit_key(&vault).map_err(|error| error.to_string())?;
    let mut audit =
        AuditLog::open(data_dir.join("audit"), audit_key).map_err(|error| error.to_string())?;
    let manifest =
        create_bundle(&store, &mut audit, &out, &signing_key).map_err(|error| error.to_string())?;
    println!(
        "backup written: {}\nvault: {}\naudit head: {:?} {}",
        out.display(),
        manifest.vault_id,
        manifest.audit_head_seq,
        manifest.audit_head_hash
    );
    Ok(())
}

fn restore(mut args: impl Iterator<Item = String>) -> Result<(), String> {
    let mut data_dir = std::env::var_os("LOTUS_DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/var/lib/lotus-bearer"));
    let mut bundle: Option<PathBuf> = None;
    let mut passphrase_file: Option<PathBuf> = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--data-dir" => data_dir = PathBuf::from(args.next().ok_or("--data-dir needs a path")?),
            "--bundle" => bundle = Some(PathBuf::from(args.next().ok_or("--bundle needs a path")?)),
            "--passphrase-file" => {
                passphrase_file = Some(PathBuf::from(
                    args.next().ok_or("--passphrase-file needs a path")?,
                ))
            }
            other => return Err(format!("unknown argument {other}")),
        }
    }
    let bundle = bundle.ok_or("--bundle is required")?;
    let audit_key = match passphrase_file {
        Some(passphrase_file) => {
            let passphrase = Zeroizing::new(
                std::fs::read_to_string(&passphrase_file).map_err(|error| error.to_string())?,
            );
            let passphrase = passphrase.trim_end_matches(['\n', '\r']).as_bytes();
            let store = Store::open(bundle.join("vault.db"))
                .map_err(|error| format!("open bundle vault: {error}"))?;
            let vault = store
                .unlock(passphrase)
                .map_err(|_| "authentication failed".to_owned())?;
            Some(store.audit_key(&vault).map_err(|error| error.to_string())?)
        }
        None => None,
    };
    let manifest = match audit_key.as_ref() {
        Some(audit_key) => restore_bundle_with_key(&bundle, &data_dir, false, audit_key)
            .map_err(|error| error.to_string())?,
        None => restore_bundle(&bundle, &data_dir, false).map_err(|error| error.to_string())?,
    };
    println!(
        "restored vault {} at audit head {:?} {}",
        manifest.vault_id, manifest.audit_head_seq, manifest.audit_head_hash
    );
    Ok(())
}

fn doctor(mut args: impl Iterator<Item = String>) -> Result<(), String> {
    let mut data_dir = std::env::var_os("LOTUS_DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/var/lib/lotus-bearer"));
    let mut socket = std::env::var_os("LOTUS_AGENT_SOCKET")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/run/lotus-bearer/agent.sock"));
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--data-dir" => data_dir = PathBuf::from(args.next().ok_or("--data-dir needs a path")?),
            "--socket" => socket = PathBuf::from(args.next().ok_or("--socket needs a path")?),
            other => return Err(format!("unknown argument {other}")),
        }
    }

    let mut problems = Vec::new();
    println!("data directory: {}", data_dir.display());
    check_mode(&data_dir, 0o700, "data directory", &mut problems)?;
    println!("agent socket: {}", socket.display());
    check_mode(&socket, 0o660, "agent socket", &mut problems)?;

    let limits = std::fs::read_to_string("/proc/self/limits")
        .map_err(|error| format!("read /proc/self/limits: {error}"))?;
    let core = limits
        .lines()
        .find(|line| line.starts_with("Max core file size"))
        .ok_or("core limit missing from /proc/self/limits")?;
    println!("{core}");
    let core_value = core
        .split_whitespace()
        .find(|value| *value == "unlimited" || value.parse::<u64>().is_ok())
        .unwrap_or("unlimited");
    if core_value != "0" {
        problems.push("core dumps are not limited to 0".to_owned());
    }

    let locked = limits
        .lines()
        .find(|line| line.starts_with("Max locked memory"))
        .ok_or("memlock limit missing from /proc/self/limits")?;
    println!("{locked}");
    let locked_value = locked
        .split_whitespace()
        .find(|value| *value == "unlimited" || value.parse::<u64>().is_ok())
        .unwrap_or("0");
    if locked_value == "0" {
        problems.push("memlock limit is 0; mlockall will fail".to_owned());
    }

    let swaps = std::fs::read_to_string("/proc/swaps").unwrap_or_default();
    if swaps.lines().count() > 1 {
        problems.push("swap is active; use encrypted swap or none".to_owned());
    } else {
        println!("swap: none");
    }

    if problems.is_empty() {
        println!("doctor: ok");
        Ok(())
    } else {
        for problem in &problems {
            eprintln!("doctor: {problem}");
        }
        Err(format!("{} problem(s)", problems.len()))
    }
}

fn agent_keygen(mut args: impl Iterator<Item = String>) -> Result<(), String> {
    use std::os::unix::fs::OpenOptionsExt;

    let mut out: Option<PathBuf> = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--out" => out = Some(PathBuf::from(args.next().ok_or("--out needs a path")?)),
            "--help" | "-h" => {
                usage();
                return Ok(());
            }
            other => return Err(format!("unknown argument {other}")),
        }
    }
    let out = out.ok_or("--out is required")?;
    let key = lotus_core::AgentKey::generate();
    let seed = Zeroizing::new(key.seed_hex());
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&out)
        .map_err(|error| format!("create {}: {error}", out.display()))?;
    file.write_all(seed.as_bytes())
        .map_err(|error| format!("write {}: {error}", out.display()))?;
    file.sync_all()
        .map_err(|error| format!("sync {}: {error}", out.display()))?;
    println!("public_key={}", key.verifying_key_hex());
    println!("seed_file={}", out.display());
    println!("Keep the seed file on this host, mode 0600. Give only the public key to the Bearer.");
    Ok(())
}

fn check_mode(
    path: &Path,
    expected: u32,
    label: &str,
    problems: &mut Vec<String>,
) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if !path.exists() {
            println!("{label}: absent ({})", path.display());
            return Ok(());
        }
        let mode = std::fs::metadata(path)
            .map_err(|error| format!("stat {}: {error}", path.display()))?
            .permissions()
            .mode()
            & 0o777;
        println!("{label}: {:04o} ({})", mode, path.display());
        if mode != expected {
            problems.push(format!(
                "{label} mode is {mode:04o}, expected {expected:04o}"
            ));
        }
    }
    Ok(())
}

fn forward_https(base: &str, ca: Option<&Path>, agent: &str, body: &str) -> Result<String, String> {
    if !base.starts_with("https://") {
        return Err("--url must be https://".into());
    }
    let endpoint = format!("{}/agent/mcp", base.trim_end_matches('/'));
    let mut builder = reqwest::blocking::Client::builder()
        .https_only(true)
        .timeout(std::time::Duration::from_secs(30));
    if let Some(path) = ca {
        let pem =
            std::fs::read(path).map_err(|error| format!("read CA {}: {error}", path.display()))?;
        let certificate = reqwest::Certificate::from_pem(&pem)
            .map_err(|error| format!("parse CA {}: {error}", path.display()))?;
        builder = builder.add_root_certificate(certificate);
    }
    let client = builder
        .build()
        .map_err(|error| format!("https client: {error}"))?;
    let response = client
        .post(&endpoint)
        .header("X-Lotus-Agent", agent)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header(
            reqwest::header::ACCEPT,
            "application/json, text/event-stream",
        )
        .body(body.to_owned())
        .send()
        .map_err(|error| format!("post {endpoint}: {error:?}"))?;
    let status = response.status();
    let text = response
        .text()
        .map_err(|error| format!("read response: {error}"))?;
    if status.as_u16() >= 400 {
        return Err(format!("agent endpoint returned {status}: {text}"));
    }
    Ok(text)
}

fn forward(
    socket: &PathBuf,
    url: Option<&str>,
    ca: Option<&Path>,
    agent: &str,
    body: &str,
) -> Result<String, String> {
    if let Some(base) = url {
        return forward_https(base, ca, agent, body);
    }
    let mut stream = UnixStream::connect(socket)
        .map_err(|error| format!("connect {}: {error}", socket.display()))?;
    let request = format!(
        "POST /agent/mcp HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nX-Lotus-Agent: {agent}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    stream
        .write_all(request.as_bytes())
        .map_err(|error| format!("write: {error}"))?;
    stream
        .shutdown(std::net::Shutdown::Write)
        .map_err(|error| format!("shutdown: {error}"))?;

    let mut response = Vec::new();
    stream
        .read_to_end(&mut response)
        .map_err(|error| format!("read: {error}"))?;
    let split = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or_else(|| "malformed HTTP response".to_owned())?;
    let header = String::from_utf8_lossy(&response[..split]);
    let status = header
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|value| value.parse::<u16>().ok())
        .ok_or_else(|| "malformed HTTP status".to_owned())?;
    let body = String::from_utf8_lossy(&response[split + 4..]).into_owned();
    if status >= 400 {
        return Err(format!("agent endpoint returned {status}: {body}"));
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;
    use std::sync::mpsc;

    #[test]
    fn core_version_is_available() {
        assert!(!lotus_core::VERSION.is_empty());
    }

    #[test]
    fn bridge_forwards_agent_and_body() {
        let path = std::env::temp_dir().join(format!("lotus-stdio-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).expect("bind");
        let (sender, receiver) = mpsc::channel();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut request = Vec::new();
            stream.read_to_end(&mut request).expect("read");
            let request = String::from_utf8_lossy(&request).into_owned();
            sender.send(request).expect("send");
            let body = r#"{"jsonrpc":"2.0","id":1,"result":{}}"#;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            );
            stream.write_all(response.as_bytes()).expect("write");
        });
        let response =
            forward(&path, None, None, "agent-1", r#"{"jsonrpc":"2.0","id":1}"#).expect("forward");
        assert_eq!(response, r#"{"jsonrpc":"2.0","id":1,"result":{}}"#);
        let request = receiver.recv().expect("request");
        assert!(request.starts_with("POST /agent/mcp HTTP/1.1\r\n"));
        assert!(request.contains("X-Lotus-Agent: agent-1\r\n"));
        assert!(request.ends_with(r#"{"jsonrpc":"2.0","id":1}"#));
        server.join().expect("server");
        let _ = std::fs::remove_file(&path);
    }
}
