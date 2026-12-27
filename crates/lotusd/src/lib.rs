#![deny(unsafe_code)]

mod backup_target;
mod gui_access;
pub mod harden;
mod proposals;
mod tls;
mod updater;

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::body::{Body, to_bytes};
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path as AxumPath, Query, Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use axum_server::accept::Accept;
use axum_server::tls_rustls::{RustlsAcceptor, RustlsConfig};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use getrandom::{SysRng, rand_core::UnwrapErr};
use ipnet::IpNet;
use rustls::RootCertStore;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use ssh_key::{Algorithm, LineEnding, PrivateKey};
use std::future::Future;
use std::pin::Pin;
use subtle::ConstantTimeEq;
use time::{
    Duration as TimeDuration, OffsetDateTime, PrimitiveDateTime, Time, UtcOffset,
    format_description::well_known::Rfc3339,
};
use time_tz::{OffsetError, PrimitiveDateTimeExt, ToTimezone, timezones};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::net::{TcpListener, UnixStream, lookup_host};
use tokio_rustls::server::TlsStream;
use tower::ServiceExt;

use lotus_core::{
    ActorType, AgentAccessMode, AgentAuthProof, AgentKey, AgentStatus, AgentUnlockMode, AssetKind,
    AuditLog, BackupConfig, BackupFrequency, BackupStatus, Decision, EventInput, FormLogin, Grant,
    GrantMode, GrantStatus, GroupAccessMode, GroupLayoutInput, GroupSeason, ItemId, ItemPayload,
    ItemType, KdfParams, ProposalStatus, ProxyAuth, ProxyPolicy, Season, SeasonMode,
    SignedAgentRequest, SignedCertificateRequest, SignedExecRequest, SignedProposalRequest,
    SignedProxyRequest, SignedSnmpRequest, SnmpOperation, Store, StoreError, Surface, UseMode,
    VaultKey, create_bundle, verify_agent_signature, verify_bundle_with_key,
};

const CSRF_HEADER: &str = "x-lotus-csrf";
const SESSION_COOKIE: &str = "lotus_session";
const CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";
const INDEX_HTML: &str = include_str!("../../../ui/index.html");
const APP_JS: &str = include_str!("../../../ui/app.js");
const STYLE_CSS: &str = include_str!("../../../ui/style.css");
const EMBLEM_PNG: &[u8] = include_bytes!("../../../ui/assets/emblem.png");
const FAVICON_ICO: &[u8] = include_bytes!("../../../ui/assets/favicon.ico");

type ApiError = (StatusCode, Json<Value>);

#[derive(Clone)]
pub struct Config {
    pub data_dir: PathBuf,
    pub agent_socket: PathBuf,
    pub agent_tls_bind: Option<SocketAddr>,
    pub agent_tls_cert: Option<PathBuf>,
    pub agent_tls_key: Option<PathBuf>,
    pub agent_mtls: bool,
    pub exec_socket: PathBuf,
    pub bind: SocketAddr,
    pub idle: Duration,
    pub kdf: KdfParams,
}

impl Config {
    pub fn from_args() -> Result<Self, String> {
        let mut data_dir = std::env::var_os("LOTUS_DATA_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("data"));
        let mut agent_socket: Option<PathBuf> =
            std::env::var_os("LOTUS_AGENT_SOCKET").map(PathBuf::from);
        let mut agent_tls_bind: Option<SocketAddr> = std::env::var("LOTUS_AGENT_TLS_BIND")
            .ok()
            .and_then(|value| value.parse().ok());
        let mut agent_tls_cert: Option<PathBuf> =
            std::env::var_os("LOTUS_AGENT_TLS_CERT").map(PathBuf::from);
        let mut agent_tls_key: Option<PathBuf> =
            std::env::var_os("LOTUS_AGENT_TLS_KEY").map(PathBuf::from);
        let mut agent_mtls = std::env::var("LOTUS_AGENT_MTLS")
            .map(|value| matches!(value.as_str(), "1" | "true" | "yes"))
            .unwrap_or(false);
        let mut exec_socket: PathBuf = std::env::var_os("LOTUS_EXEC_SOCKET")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/run/lotus-exec/exec.sock"));
        let mut bind: SocketAddr = "127.0.0.1:8710"
            .parse()
            .map_err(|_| "bad default bind".to_owned())?;
        let mut idle = Duration::from_secs(15 * 60);
        let mut kdf = KdfParams::DEFAULT;

        let raw_args: Vec<String> = std::env::args().skip(1).collect();
        if let Some(position) = raw_args.iter().position(|arg| arg == "--config") {
            let path = raw_args
                .get(position + 1)
                .ok_or_else(|| "--config needs a value".to_owned())?;
            apply_config(
                Path::new(path),
                &mut data_dir,
                &mut agent_socket,
                &mut agent_tls_bind,
                &mut agent_tls_cert,
                &mut agent_tls_key,
                &mut agent_mtls,
                &mut exec_socket,
                &mut bind,
                &mut idle,
                &mut kdf,
            )?;
        }

        let mut args = raw_args.into_iter();
        while let Some(arg) = args.next() {
            let value = |args: &mut std::vec::IntoIter<String>| {
                args.next().ok_or_else(|| format!("{arg} needs a value"))
            };
            match arg.as_str() {
                "--config" => {
                    let _ = value(&mut args)?;
                }
                "--data-dir" => data_dir = PathBuf::from(value(&mut args)?),
                "--agent-socket" => agent_socket = Some(PathBuf::from(value(&mut args)?)),
                "--agent-tls-bind" => {
                    agent_tls_bind = Some(
                        value(&mut args)?
                            .parse()
                            .map_err(|_| "bad --agent-tls-bind address".to_owned())?,
                    )
                }
                "--agent-tls-cert" => agent_tls_cert = Some(PathBuf::from(value(&mut args)?)),
                "--agent-tls-key" => agent_tls_key = Some(PathBuf::from(value(&mut args)?)),
                "--agent-mtls" => agent_mtls = true,
                "--exec-socket" => exec_socket = PathBuf::from(value(&mut args)?),
                "--bind" => {
                    bind = value(&mut args)?
                        .parse()
                        .map_err(|_| "bad --bind address".to_owned())?
                }
                "--idle-seconds" => {
                    let seconds = value(&mut args)?
                        .parse::<u64>()
                        .map_err(|_| "bad --idle-seconds".to_owned())?;
                    idle = Duration::from_secs(seconds.max(1));
                }
                "--kdf-m" => {
                    let m = value(&mut args)?
                        .parse::<u32>()
                        .map_err(|_| "bad --kdf-m".to_owned())?;
                    kdf = KdfParams::new(m, kdf.t_cost, kdf.p_cost)
                        .map_err(|_| "bad --kdf-m".to_owned())?;
                }
                "--kdf-t" => {
                    let t = value(&mut args)?
                        .parse::<u32>()
                        .map_err(|_| "bad --kdf-t".to_owned())?;
                    kdf = KdfParams::new(kdf.m_cost, t, kdf.p_cost)
                        .map_err(|_| "bad --kdf-t".to_owned())?;
                }
                "--kdf-p" => {
                    let p = value(&mut args)?
                        .parse::<u32>()
                        .map_err(|_| "bad --kdf-p".to_owned())?;
                    kdf = KdfParams::new(kdf.m_cost, kdf.t_cost, p)
                        .map_err(|_| "bad --kdf-p".to_owned())?;
                }
                "--help" | "-h" => {
                    return Err(
                        "usage: lotusd [--config FILE] [--data-dir DIR] [--agent-socket PATH] [--agent-tls-bind ADDR] [--agent-tls-cert FILE] [--agent-tls-key FILE] [--agent-mtls] [--exec-socket PATH] [--bind ADDR] [--idle-seconds N]"
                            .into(),
                    );
                }
                other => return Err(format!("unknown argument: {other}")),
            }
        }

        Ok(Self {
            agent_socket: agent_socket.unwrap_or_else(|| data_dir.join("agent.sock")),
            agent_tls_bind,
            agent_tls_cert,
            agent_tls_key,
            agent_mtls,
            exec_socket,
            data_dir,
            bind,
            idle,
            kdf,
        })
    }

    pub fn for_test(data_dir: PathBuf, idle: Duration) -> Self {
        Self {
            agent_socket: data_dir.join("agent.sock"),
            agent_tls_bind: None,
            agent_tls_cert: None,
            agent_tls_key: None,
            agent_mtls: false,
            exec_socket: data_dir.join("exec.sock"),
            data_dir,
            bind: "127.0.0.1:8710".parse().expect("test bind"),
            idle,
            kdf: KdfParams::new(256, 2, 1).expect("test KDF"),
        }
    }
}

/// Minimal `key = value` configuration. Unknown keys are errors; quoted
/// strings are unquoted. Command-line flags are applied after this file.
#[allow(clippy::too_many_arguments)]
fn apply_config(
    path: &Path,
    data_dir: &mut PathBuf,
    agent_socket: &mut Option<PathBuf>,
    agent_tls_bind: &mut Option<SocketAddr>,
    agent_tls_cert: &mut Option<PathBuf>,
    agent_tls_key: &mut Option<PathBuf>,
    agent_mtls: &mut bool,
    exec_socket: &mut PathBuf,
    bind: &mut SocketAddr,
    idle: &mut Duration,
    kdf: &mut KdfParams,
) -> Result<(), String> {
    let text = fs::read_to_string(path)
        .map_err(|error| format!("read config {}: {error}", path.display()))?;
    let mut m = kdf.m_cost;
    let mut t = kdf.t_cost;
    let mut p = kdf.p_cost;
    for (number, raw) in text.lines().enumerate() {
        let line = raw.split('#').next().unwrap_or_default().trim();
        if line.is_empty() {
            continue;
        }
        let (key, value) = line
            .split_once('=')
            .ok_or_else(|| format!("config line {}: expected key = value", number + 1))?;
        let key = key.trim();
        let value = value.trim().trim_matches('"');
        match key {
            "data_dir" => *data_dir = PathBuf::from(value),
            "agent_socket" => *agent_socket = Some(PathBuf::from(value)),
            "agent_tls_bind" => {
                *agent_tls_bind = Some(
                    value
                        .parse()
                        .map_err(|_| format!("config line {}: bad agent_tls_bind", number + 1))?,
                )
            }
            "agent_tls_cert" => *agent_tls_cert = Some(PathBuf::from(value)),
            "agent_tls_key" => *agent_tls_key = Some(PathBuf::from(value)),
            "agent_mtls" => {
                *agent_mtls = match value {
                    "true" | "1" | "yes" => true,
                    "false" | "0" | "no" => false,
                    _ => {
                        return Err(format!("config line {}: bad agent_mtls", number + 1));
                    }
                }
            }
            "exec_socket" => *exec_socket = PathBuf::from(value),
            "bind" => {
                *bind = value
                    .parse()
                    .map_err(|_| format!("config line {}: bad bind", number + 1))?
            }
            "idle_seconds" => {
                *idle = Duration::from_secs(
                    value
                        .parse::<u64>()
                        .map_err(|_| format!("config line {}: bad idle_seconds", number + 1))?
                        .max(1),
                )
            }
            "kdf_m" => {
                m = value
                    .parse::<u32>()
                    .map_err(|_| format!("config line {}: bad kdf_m", number + 1))?
            }
            "kdf_t" => {
                t = value
                    .parse::<u32>()
                    .map_err(|_| format!("config line {}: bad kdf_t", number + 1))?
            }
            "kdf_p" => {
                p = value
                    .parse::<u32>()
                    .map_err(|_| format!("config line {}: bad kdf_p", number + 1))?
            }
            other => {
                return Err(format!("config line {}: unknown key {other}", number + 1));
            }
        }
    }
    *kdf = KdfParams::new(m, t, p).map_err(|_| "config: invalid KDF parameters".to_owned())?;
    Ok(())
}

struct Session {
    token: String,
    csrf: String,
}

struct Inner {
    store: Store,
    vault: Option<VaultKey>,
    audit: Option<AuditLog>,
    signing_key: Option<lotus_core::AuditKey>,
    session: Option<Session>,
    login_csrf: String,
    initialized: bool,
    idle: Duration,
    last_activity: Instant,
    data_dir: PathBuf,
    agent_mtls: bool,
    kdf: KdfParams,
    attempts: HashMap<String, Vec<Instant>>,
    seen_nonces: HashMap<String, Instant>,
    canary_alerts: u64,
    tls_bind: Option<SocketAddr>,
    tls_handle: Option<axum_server::Handle<std::net::SocketAddr>>,
    gui_network_handle: Option<axum_server::Handle<std::net::SocketAddr>>,
    backup_running: bool,
}

#[derive(Clone)]
pub struct AppState {
    inner: Arc<Mutex<Inner>>,
    allowed_hosts: Arc<RwLock<Vec<String>>>,
    allowed_origins: Arc<RwLock<Vec<String>>>,
    gui_access: Arc<RwLock<gui_access::GuiAccess>>,
    update_settings: Arc<RwLock<updater::UpdateSettings>>,
    local_bind: SocketAddr,
    exec_socket: Arc<PathBuf>,
    internal_token: Arc<String>,
}

impl AppState {
    pub fn new(config: Config) -> Result<Self, String> {
        if !config.bind.ip().is_loopback() {
            return Err("the local GUI listener must bind to loopback".into());
        }
        std::fs::create_dir_all(&config.data_dir).map_err(|error| error.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&config.data_dir, std::fs::Permissions::from_mode(0o700))
                .map_err(|error| error.to_string())?;
        }
        let store =
            Store::open(config.data_dir.join("vault.db")).map_err(|error| error.to_string())?;
        let initialized = store.is_initialized().map_err(|error| error.to_string())?;
        let gui = gui_access::load(&config.data_dir, config.bind);
        let update_settings = updater::load_settings(&config.data_dir);
        let (allowed_hosts, allowed_origins) = gui_host_lists(&gui, config.bind);
        let exec_socket = config.exec_socket.clone();

        Ok(Self {
            inner: Arc::new(Mutex::new(Inner {
                store,
                vault: None,
                audit: None,
                signing_key: None,
                session: None,
                login_csrf: random_token(32),
                initialized,
                idle: config.idle,
                last_activity: Instant::now(),
                data_dir: config.data_dir,
                agent_mtls: config.agent_mtls,
                kdf: config.kdf,
                attempts: HashMap::new(),
                seen_nonces: HashMap::new(),
                canary_alerts: 0,
                tls_bind: None,
                tls_handle: None,
                gui_network_handle: None,
                backup_running: false,
            })),
            allowed_hosts: Arc::new(RwLock::new(allowed_hosts)),
            allowed_origins: Arc::new(RwLock::new(allowed_origins)),
            gui_access: Arc::new(RwLock::new(gui)),
            update_settings: Arc::new(RwLock::new(update_settings)),
            local_bind: config.bind,
            exec_socket: Arc::new(exec_socket),
            internal_token: Arc::new(random_token(32)),
        })
    }

    pub fn gui_access(&self) -> gui_access::GuiAccess {
        self.gui_access
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    pub fn set_gui_access(&self, access: gui_access::GuiAccess) {
        let (hosts, origins) = gui_host_lists(&access, self.local_bind);
        *self
            .allowed_hosts
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = hosts;
        *self
            .allowed_origins
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = origins;
        *self
            .gui_access
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = access;
    }

    pub fn local_bind(&self) -> SocketAddr {
        self.local_bind
    }

    pub fn data_dir(&self) -> PathBuf {
        self.lock_inner().data_dir.clone()
    }

    fn lock_inner(&self) -> MutexGuard<'_, Inner> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn idle_seconds(&self) -> u64 {
        self.lock_inner().idle.as_secs()
    }
}

fn gui_host_lists(
    access: &gui_access::GuiAccess,
    local_bind: SocketAddr,
) -> (Vec<String>, Vec<String>) {
    use std::net::IpAddr;

    let mut names: Vec<String> = vec![
        "localhost".to_owned(),
        "127.0.0.1".to_owned(),
        "[::1]".to_owned(),
    ];
    let mut addresses: Vec<IpAddr> = vec![
        "127.0.0.1".parse().expect("loopback IPv4"),
        "::1".parse().expect("loopback IPv6"),
    ];
    if let Ok(interfaces) = get_if_addrs::get_if_addrs() {
        addresses.extend(interfaces.into_iter().map(|interface| interface.addr.ip()));
    }
    if !access.bind.ip().is_unspecified() {
        addresses.push(access.bind.ip());
    }
    addresses.sort();
    addresses.dedup();
    for address in addresses {
        names.push(address.to_string());
    }
    if let Ok(hostname) = fs::read_to_string("/etc/hostname")
        && !hostname.trim().is_empty()
    {
        names.push(hostname.trim().to_owned());
    }
    if let Ok(extra) = std::env::var("LOTUS_TLS_NAMES") {
        names.extend(
            extra
                .split(',')
                .map(str::trim)
                .filter(|name| !name.is_empty())
                .map(str::to_owned),
        );
    }
    names.sort();
    names.dedup();

    let mut ports = vec![local_bind.port()];
    if access.enabled {
        ports.push(access.bind.port());
    }
    ports.sort_unstable();
    ports.dedup();

    let mut hosts = Vec::new();
    let mut origins = Vec::new();
    for port in ports {
        for name in &names {
            hosts.push(format!("{name}:{port}"));
            origins.push(format!("http://{name}:{port}"));
            origins.push(format!("https://{name}:{port}"));
        }
        hosts.extend(names.iter().cloned());
    }
    hosts.sort();
    hosts.dedup();
    origins.sort();
    origins.dedup();
    (hosts, origins)
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/app.js", get(app_js))
        .route("/style.css", get(style_css))
        .route("/assets/emblem.png", get(emblem))
        .route("/assets/favicon.ico", get(favicon))
        .route("/api/status", get(status))
        .route("/api/session", get(session_info))
        .route("/api/setup", post(setup))
        .route("/api/unlock", post(unlock))
        .route("/api/recover", post(recover))
        .route("/api/lock", post(lock))
        .route("/api/backup", post(backup))
        .route("/api/backups", get(get_backups).post(save_backups))
        .route("/api/backups/run", post(run_backup))
        .route("/api/tls", get(tls_status))
        .route("/api/tls/enable", post(enable_tls))
        .route("/api/tls/disable", post(disable_tls))
        .route("/api/tls/ca.pem", get(tls_ca))
        .route("/api/gui", get(gui_status).post(update_gui))
        .route("/api/updates", get(get_updates).post(save_updates))
        .route("/api/updates/check", post(check_updates))
        .route("/api/updates/install", post(install_update))
        .route("/api/items", get(list_items).post(create_item))
        .route("/api/items/{id}", post(update_item))
        .route("/api/items/{id}/rename", post(rename_item))
        .route("/api/items/{id}/delete", post(delete_item))
        .route("/api/items/{id}/reveal", post(reveal_item))
        .route(
            "/api/items/{id}/assets",
            get(get_item_assets).post(set_item_assets),
        )
        .route("/api/assets", get(list_assets).post(create_asset))
        .route("/api/assets/{id}", post(update_asset))
        .route("/api/assets/{id}/delete", post(delete_asset))
        .route(
            "/api/asset-groups",
            get(list_asset_groups).post(create_asset_group),
        )
        .route("/api/asset-groups/{id}", post(update_asset_group))
        .route("/api/asset-groups/{id}/delete", post(delete_asset_group))
        .route(
            "/api/credential-groups",
            get(list_credential_groups).post(create_credential_group),
        )
        .route("/api/credential-groups/{id}", post(update_credential_group))
        .route(
            "/api/credential-groups/{id}/delete",
            post(delete_credential_group),
        )
        .route("/api/ssh/generate", post(generate_ssh_key))
        .route("/api/agents", get(list_agents).post(enroll_agent))
        .route("/api/enrollments", get(list_enrollments))
        .route("/api/enrollments/{id}/approve", post(approve_enrollment))
        .route("/api/enrollments/{id}/deny", post(deny_enrollment))
        .route("/api/agents/{id}", post(rename_agent))
        .route("/api/agents/{id}/access", post(set_agent_access))
        .route("/api/agents/{id}/revoke", post(revoke_agent))
        .route("/api/agents/{id}/enabled", post(set_agent_enabled))
        .route("/api/agents/{id}/delete", post(delete_agent))
        .route("/api/agents/{id}/season", post(set_agent_season))
        .route("/api/agents/{id}/season/delete", post(delete_agent_season))
        .route("/api/seasons", get(list_seasons))
        .route("/api/events", get(list_events))
        .route("/api/audit/verify", post(verify_audit))
        .route("/api/groups", get(list_groups).post(create_group))
        .route(
            "/api/agent-groups",
            get(list_agent_groups).post(create_agent_group),
        )
        .route("/api/agent-groups/{id}", post(update_agent_group))
        .route("/api/agent-groups/{id}/delete", post(delete_agent_group))
        .route("/api/groups/{id}", post(update_group))
        .route("/api/groups/{id}/delete", post(delete_group))
        .route("/api/groups/{id}/unlink", post(unlink_group_member))
        .route("/api/groups/{id}/scopes", post(add_graft_scope))
        .route("/api/groups/{id}/exclude", post(exclude_graft_member))
        .route("/api/groups/{id}/include", post(include_graft_member))
        .route("/api/groups/{id}/layout", post(set_group_layout))
        .route("/api/groups/{id}/refs", post(add_group_ref))
        .route("/api/groups/{id}/refs/delete", post(remove_group_ref))
        .route("/api/layouts", get(list_graft_layouts))
        .route("/api/groups/{id}/apply", post(apply_group))
        .route("/api/groups/{id}/season", post(set_group_season))
        .route("/api/groups/{id}/season/delete", post(delete_group_season))
        .route("/api/group-seasons", get(list_group_seasons))
        .route("/api/policies", get(list_policies).post(set_policy))
        .route("/api/policies/delete", post(delete_policy))
        .route("/api/grants", get(list_grants))
        .route("/api/grants/{id}/approve", post(approve_grant))
        .route("/api/grants/{id}/deny", post(deny_grant))
        .route("/api/grants/{id}/revoke", post(revoke_grant))
        .route("/api/proposals", get(list_proposals))
        .route("/api/proposals/pending-count", get(pending_proposal_count))
        .route("/api/proposals/{id}", get(get_proposal))
        .route("/api/proposals/{id}/approve", post(approve_proposal))
        .route("/api/proposals/{id}/reject", post(reject_proposal))
        .route("/api/proposals/{id}/delete", post(delete_proposal))
        .layer(DefaultBodyLimit::max(16 * 1024))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            security_headers,
        ))
        .with_state(state)
}

async fn security_headers(State(state): State<AppState>, request: Request, next: Next) -> Response {
    if let Some(peer) = request.extensions().get::<ConnectInfo<SocketAddr>>() {
        let access = state
            .gui_access
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        if !access.permits(peer.0.ip()) {
            return (StatusCode::FORBIDDEN, "source address not allowed").into_response();
        }
    }
    // HTTP/2 carries :authority rather than a Host header. Accept either so
    // the TLS network GUI and the loopback HTTP GUI use the same host gate.
    let host = request
        .headers()
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
        .or_else(|| request.uri().authority().map(ToString::to_string))
        .unwrap_or_default();
    if !state
        .allowed_hosts
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .iter()
        .any(|allowed| allowed == &host)
    {
        return (StatusCode::BAD_REQUEST, "bad host").into_response();
    }

    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(
        HeaderName::from_static("content-security-policy"),
        HeaderValue::from_static(CSP),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

async fn index() -> Response {
    (
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        INDEX_HTML,
    )
        .into_response()
}

async fn app_js() -> Response {
    (
        [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
        APP_JS,
    )
        .into_response()
}

async fn style_css() -> Response {
    (
        [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
        STYLE_CSS,
    )
        .into_response()
}

async fn emblem() -> Response {
    ([(header::CONTENT_TYPE, "image/png")], EMBLEM_PNG.to_vec()).into_response()
}

async fn favicon() -> Response {
    (
        [(header::CONTENT_TYPE, "image/x-icon")],
        FAVICON_ICO.to_vec(),
    )
        .into_response()
}

async fn status(State(state): State<AppState>) -> Response {
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    let item_count = if inner.vault.is_some() {
        inner.store.count().ok()
    } else {
        None
    };
    Json(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "initialized": inner.initialized,
        "locked": inner.vault.is_none(),
        "items": item_count,
        "audit_head": inner.audit.as_ref().and_then(|log| log.head().0),
        "canary_alerts": inner.canary_alerts,
        "login_csrf": inner.login_csrf,
        "idle_seconds": inner.idle.as_secs(),
    }))
    .into_response()
}

async fn session_info(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    check_session(&inner, &headers, &state, false)?;
    inner.last_activity = Instant::now();
    let session = inner
        .session
        .as_ref()
        .ok_or_else(|| api_error(StatusCode::UNAUTHORIZED, "authentication required"))?;
    Ok(Json(json!({
        "csrf_token": session.csrf,
        "idle_seconds": inner.idle.as_secs(),
    }))
    .into_response())
}

#[derive(Deserialize)]
struct PassphraseRequest {
    passphrase: String,
}

#[derive(Deserialize)]
struct SetupRequest {
    passphrase: String,
    confirm: String,
}

async fn setup(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<SetupRequest>,
) -> Result<Response, ApiError> {
    check_login(&headers, &state)?;
    if request.passphrase.chars().count() < 12 {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "passphrase must be at least 12 characters",
        ));
    }
    if request.passphrase != request.confirm {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "passphrases do not match",
        ));
    }

    let mut inner = state.lock_inner();
    if !allow_attempt(&mut inner, "gui:setup") {
        return Err(api_error(StatusCode::TOO_MANY_REQUESTS, "rate limited"));
    }
    if inner.initialized {
        return Err(api_error(StatusCode::CONFLICT, "vault already initialized"));
    }

    let kdf = inner.kdf;
    let (vault, recovery_phrase) = inner
        .store
        .initialize_with_recovery(request.passphrase.as_bytes(), kdf)
        .map_err(|error| internal(&error))?;
    inner.initialized = true;

    let audit_key = inner
        .store
        .audit_key(&vault)
        .map_err(|error| internal(&error))?;
    let signing_key = inner
        .store
        .audit_key(&vault)
        .map_err(|error| internal(&error))?;
    let mut audit = open_audit(&inner.data_dir, audit_key)?;
    audit_event(
        &mut audit,
        "config.change",
        Decision::Allow,
        Some("vault.created"),
        None,
    )?;
    inner.audit = Some(audit);
    inner.signing_key = Some(signing_key);
    let token = random_token(32);
    let csrf = random_token(32);
    inner.session = Some(Session {
        token: token.clone(),
        csrf: csrf.clone(),
    });
    inner.vault = Some(vault);
    inner.last_activity = Instant::now();
    inner.attempts.remove("gui:setup");

    let mut response = (
        StatusCode::CREATED,
        Json(json!({
            "ok": true,
            "initialized": true,
            "recovery_phrase": recovery_phrase,
            "csrf_token": csrf,
            "idle_seconds": inner.idle.as_secs()
        })),
    )
        .into_response();
    set_session_cookie(&mut response, &token, inner.idle);
    Ok(response)
}

async fn unlock(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<PassphraseRequest>,
) -> Result<Response, ApiError> {
    check_login(&headers, &state)?;

    let mut inner = state.lock_inner();
    if !allow_attempt(&mut inner, "gui:unlock") {
        record_preauth_failure(&inner.data_dir, "rate_limit");
        return Err(api_error(StatusCode::TOO_MANY_REQUESTS, "rate limited"));
    }
    if !inner.initialized {
        return Err(api_error(StatusCode::CONFLICT, "vault is not initialized"));
    }

    let vault = match inner.store.unlock(request.passphrase.as_bytes()) {
        Ok(vault) => vault,
        Err(_) => {
            record_preauth_failure(&inner.data_dir, "bad_passphrase");
            if let Some(audit) = inner.audit.as_mut() {
                let _ = audit_event(
                    audit,
                    "auth.failure",
                    Decision::Deny,
                    Some("passphrase"),
                    None,
                );
            }
            return Err(api_error(StatusCode::UNAUTHORIZED, "authentication failed"));
        }
    };

    let audit_key = inner
        .store
        .audit_key(&vault)
        .map_err(|error| internal(&error))?;
    let signing_key = inner
        .store
        .audit_key(&vault)
        .map_err(|error| internal(&error))?;
    let mut audit = open_audit(&inner.data_dir, audit_key)?;
    audit_event(&mut audit, "vault.unlock", Decision::Allow, None, None)?;

    let token = random_token(32);
    let csrf = random_token(32);
    inner.audit = Some(audit);
    inner.signing_key = Some(signing_key);
    inner.session = Some(Session {
        token: token.clone(),
        csrf: csrf.clone(),
    });
    inner.vault = Some(vault);
    inner.last_activity = Instant::now();
    inner.attempts.remove("gui:unlock");

    let mut response = Json(json!({
        "ok": true,
        "csrf_token": csrf,
        "idle_seconds": inner.idle.as_secs(),
    }))
    .into_response();
    set_session_cookie(&mut response, &token, inner.idle);
    Ok(response)
}

#[derive(Deserialize)]
struct RecoverRequest {
    phrase: String,
    passphrase: String,
    confirm: String,
}

async fn recover(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<RecoverRequest>,
) -> Result<Response, ApiError> {
    check_login(&headers, &state)?;
    if request.passphrase.chars().count() < 12 {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "passphrase must be at least 12 characters",
        ));
    }
    if request.passphrase != request.confirm {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "passphrases do not match",
        ));
    }

    let mut inner = state.lock_inner();
    if !inner.initialized {
        return Err(api_error(StatusCode::CONFLICT, "vault is not initialized"));
    }
    if inner.vault.is_some() {
        return Err(api_error(StatusCode::CONFLICT, "lock the vault first"));
    }
    let kdf = inner.kdf;
    let vault = match inner
        .store
        .recover(request.phrase.trim(), request.passphrase.as_bytes(), kdf)
    {
        Ok(vault) => vault,
        Err(_) => {
            return Err(api_error(StatusCode::UNAUTHORIZED, "authentication failed"));
        }
    };

    let audit_key = inner
        .store
        .audit_key(&vault)
        .map_err(|error| internal(&error))?;
    let signing_key = inner
        .store
        .audit_key(&vault)
        .map_err(|error| internal(&error))?;
    let mut audit = open_audit(&inner.data_dir, audit_key)?;
    audit_event(
        &mut audit,
        "recovery.use",
        Decision::Allow,
        Some("recovery_phrase"),
        None,
    )?;

    let token = random_token(32);
    let csrf = random_token(32);
    inner.audit = Some(audit);
    inner.signing_key = Some(signing_key);
    inner.session = Some(Session {
        token: token.clone(),
        csrf: csrf.clone(),
    });
    inner.vault = Some(vault);
    inner.last_activity = Instant::now();
    inner.attempts.remove("gui:unlock");

    let mut response = Json(json!({
        "ok": true,
        "csrf_token": csrf,
        "idle_seconds": inner.idle.as_secs(),
    }))
    .into_response();
    set_session_cookie(&mut response, &token, inner.idle);
    Ok(response)
}

async fn lock(State(state): State<AppState>, headers: HeaderMap) -> Result<Response, ApiError> {
    let mut inner = state.lock_inner();
    check_session(&inner, &headers, &state, true)?;
    lock_now(&mut inner, "gui");
    let mut response = Json(json!({"ok": true, "locked": true})).into_response();
    clear_session_cookie(&mut response);
    Ok(response)
}

fn create_local_backup(inner: &mut Inner, actor: &'static str) -> Result<PathBuf, ApiError> {
    if inner.vault.is_none() {
        return Err(api_error(StatusCode::LOCKED, "locked"));
    }
    let audit_key = {
        let vault = inner
            .vault
            .as_ref()
            .ok_or_else(|| api_error(StatusCode::LOCKED, "locked"))?;
        inner
            .store
            .audit_key(vault)
            .map_err(|error| internal(&error))?
    };
    let signing_key = inner
        .signing_key
        .take()
        .ok_or_else(|| api_error(StatusCode::INTERNAL_SERVER_ERROR, "audit key unavailable"))?;
    let mut audit = inner
        .audit
        .take()
        .ok_or_else(|| api_error(StatusCode::INTERNAL_SERVER_ERROR, "audit unavailable"))?;

    let backups = backup_target::local_backup_dir(&inner.data_dir);
    std::fs::create_dir_all(&backups).map_err(|error| internal(&error))?;
    let stamp = now_rfc3339()?.replace([':', '-'], "");
    let destination = backups.join(format!("{stamp}-{}.lotus", random_token(3)));
    let result = create_bundle(&inner.store, &mut audit, &destination, &signing_key);
    inner.signing_key = Some(signing_key);

    let reopened = AuditLog::open(inner.data_dir.join("audit"), audit_key);
    match reopened {
        Ok(log) => inner.audit = Some(log),
        Err(error) => {
            inner.audit = None;
            return Err(internal(&error));
        }
    }
    if let Err(error) = result {
        return Err(internal(&error));
    }
    audit_optional(
        inner,
        "backup.create",
        Decision::Allow,
        Some(actor),
        Some(format!(
            "backup:{}",
            destination
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
        )),
    )?;
    Ok(destination)
}

async fn backup(State(state): State<AppState>, headers: HeaderMap) -> Result<Response, ApiError> {
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    check_session(&inner, &headers, &state, true)?;
    inner.last_activity = Instant::now();
    let destination = create_local_backup(&mut inner, "gui")?;
    let path = destination.to_string_lossy().into_owned();
    Ok(Json(json!({
        "ok": true,
        "path": path,
        "audit_head": inner.audit.as_ref().and_then(|log| log.head().0),
    }))
    .into_response())
}

async fn get_backups(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    check_session(&inner, &headers, &state, false)?;
    inner.last_activity = Instant::now();
    let vault = inner
        .vault
        .as_ref()
        .ok_or_else(|| api_error(StatusCode::LOCKED, "locked"))?;
    let config = inner
        .store
        .backup_config(vault)
        .map_err(|error| internal(&error))?
        .unwrap_or_default();
    let status = inner
        .store
        .backup_status()
        .map_err(|error| internal(&error))?;
    let mut local = Vec::new();
    if let Ok(entries) = fs::read_dir(backup_target::local_backup_dir(&inner.data_dir)) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|value| value.to_str()) != Some("lotus") {
                continue;
            }
            local.push(json!({
                "name": entry.file_name().to_string_lossy(),
                "bytes": backup_target::bundle_size(&path),
            }));
        }
    }
    local.sort_by(|left, right| {
        right["name"]
            .as_str()
            .unwrap_or_default()
            .cmp(left["name"].as_str().unwrap_or_default())
    });
    let next_run = next_backup_run(&config.schedule, OffsetDateTime::now_utc())
        .and_then(|value| value.format(&Rfc3339).ok());
    let disk = backup_target::disk_usage(&inner.data_dir).map(|usage| {
        json!({
            "total_bytes": usage.total_bytes,
            "free_bytes": usage.free_bytes,
            "used_percent": usage.used_percent,
        })
    });
    Ok(Json(json!({
        "config": backup_config_json(&config),
        "status": status,
        "next_run": next_run,
        "local": local,
        "disk": disk,
    }))
    .into_response())
}

async fn save_backups(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(mut request): Json<BackupConfig>,
) -> Result<Response, ApiError> {
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    check_session(&inner, &headers, &state, true)?;
    inner.last_activity = Instant::now();
    let vault = inner
        .vault
        .as_ref()
        .ok_or_else(|| api_error(StatusCode::LOCKED, "locked"))?;
    if let Some(existing) = inner
        .store
        .backup_config(vault)
        .map_err(|error| internal(&error))?
        && request.destination.password.is_empty()
    {
        request.destination.password = existing.destination.password;
    }
    validate_backup_config(&mut request)?;
    inner
        .store
        .set_backup_config(vault, &request)
        .map_err(|error| internal(&error))?;
    audit_optional(
        &mut inner,
        "backup.config",
        Decision::Allow,
        Some("gui"),
        Some(format!("backup:{}", request.destination.kind.as_str())),
    )?;
    Ok(Json(json!({"config": backup_config_json(&request)})).into_response())
}

async fn run_backup(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let config = {
        let mut inner = state.lock_inner();
        maybe_autolock(&mut inner);
        check_session(&inner, &headers, &state, true)?;
        inner.last_activity = Instant::now();
        if inner.backup_running {
            return Err(api_error(
                StatusCode::CONFLICT,
                "a backup is already running",
            ));
        }
        let vault = inner
            .vault
            .as_ref()
            .ok_or_else(|| api_error(StatusCode::LOCKED, "locked"))?;
        inner
            .store
            .backup_config(vault)
            .map_err(|error| internal(&error))?
            .unwrap_or_default()
    };
    perform_backup(state.clone(), config, "gui")
        .await
        .map(Json)
        .map(IntoResponse::into_response)
        .map_err(|error| api_error_owned(StatusCode::BAD_GATEWAY, error))
}

async fn perform_backup(
    state: AppState,
    config: BackupConfig,
    actor: &'static str,
) -> Result<Value, String> {
    let destination = {
        let mut inner = state.lock_inner();
        if inner.backup_running {
            return Err("a backup is already running".to_owned());
        }
        inner.backup_running = true;
        let result = create_local_backup(&mut inner, actor);
        if result.is_err() {
            inner.backup_running = false;
        }
        result.map_err(|_| "backup failed".to_owned())?
    };
    let remote = backup_target::upload(&config, &destination).await;
    let mut inner = state.lock_inner();
    inner.backup_running = false;
    let over_ratio = config.prune.enabled
        && backup_target::disk_usage(&inner.data_dir)
            .is_some_and(|usage| usage.used_percent >= config.prune.prune_at_percent);
    let mut prune_allowed = true;
    if over_ratio {
        prune_allowed = audit_optional(
            &mut inner,
            "backup.prune",
            Decision::Allow,
            Some(actor),
            Some(format!(
                "backup:prune:threshold:{}",
                config.prune.prune_at_percent
            )),
        )
        .is_ok();
    }
    let prune = if prune_allowed {
        backup_target::prune_local_backups(&inner.data_dir, &config.prune)
    } else {
        backup_target::PruneResult::default()
    };
    let mut message = match &remote {
        Ok(label) => format!("Backup uploaded to {label}"),
        Err(error) => error.clone(),
    };
    if prune.deleted > 0 {
        message.push_str(&format!(
            " Pruned {} old local backup{} using {:.1} MB at the {}% threshold.",
            prune.deleted,
            if prune.deleted == 1 { "" } else { "s" },
            prune.bytes as f64 / 1_048_576.0,
            config.prune.prune_at_percent
        ));
    }
    let status = BackupStatus {
        last_run: now_rfc3339().ok(),
        last_ok: remote.is_ok(),
        message: message.clone(),
    };
    let _ = inner.store.set_backup_status(&status);
    let action = if remote.is_ok() {
        "backup.remote"
    } else {
        "backup.remote_failed"
    };
    let _ = audit_optional(
        &mut inner,
        action,
        Decision::Allow,
        Some(actor),
        Some(format!(
            "backup:{}",
            destination
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
        )),
    );
    match remote {
        Ok(label) => Ok(json!({
            "ok": true,
            "path": destination.to_string_lossy(),
            "remote": label,
            "status": status,
            "pruned": prune.deleted,
            "pruned_bytes": prune.bytes,
        })),
        Err(error) => Err(error),
    }
}

fn backup_config_json(config: &BackupConfig) -> Value {
    let destination = &config.destination;
    json!({
        "destination": {
            "kind": destination.kind,
            "server": destination.server,
            "export": destination.export,
            "share": destination.share,
            "folder": destination.folder,
            "username": destination.username,
            "domain": destination.domain,
            "password_set": !destination.password.is_empty(),
        },
        "schedule": config.schedule,
        "prune": config.prune.clone(),
    })
}

fn validate_backup_config(config: &mut BackupConfig) -> Result<(), ApiError> {
    config.destination.server = config.destination.server.trim().to_owned();
    config.destination.export = config.destination.export.trim().to_owned();
    config.destination.share = config.destination.share.trim().to_owned();
    config.destination.username = config.destination.username.trim().to_owned();
    config.destination.domain = config.destination.domain.trim().to_owned();
    config.destination.folder = config
        .destination
        .folder
        .trim()
        .trim_matches('/')
        .to_owned();
    if config.destination.folder.is_empty() {
        config.destination.folder = "lotus".to_owned();
    }
    if config
        .destination
        .folder
        .split('/')
        .any(|part| part == "..")
    {
        return Err(api_error(StatusCode::BAD_REQUEST, "invalid backup folder"));
    }
    match config.destination.kind {
        lotus_core::BackupDestinationKind::Local => {}
        lotus_core::BackupDestinationKind::Nfs => {
            if config.destination.server.is_empty() || config.destination.export.is_empty() {
                return Err(api_error(
                    StatusCode::BAD_REQUEST,
                    "NFS server and export are required",
                ));
            }
        }
        lotus_core::BackupDestinationKind::Smb => {
            if config.destination.server.is_empty() || config.destination.share.is_empty() {
                return Err(api_error(
                    StatusCode::BAD_REQUEST,
                    "SMB server and share are required",
                ));
            }
        }
    }
    if !(50..=95).contains(&config.prune.prune_at_percent) {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "prune ratio must be between 50 and 95 percent",
        ));
    }
    parse_backup_time(&config.schedule.time)?;
    if !(1..=7).contains(&config.schedule.weekday) {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "weekday must be 1 through 7",
        ));
    }
    if timezones::get_by_name(&config.schedule.timezone).is_none() {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "unknown backup timezone",
        ));
    }
    Ok(())
}

fn parse_backup_time(value: &str) -> Result<(u32, u32), ApiError> {
    let (hour, minute) = value
        .split_once(':')
        .ok_or_else(|| api_error(StatusCode::BAD_REQUEST, "schedule time must be HH:MM"))?;
    let hour = hour
        .parse::<u32>()
        .map_err(|_| api_error(StatusCode::BAD_REQUEST, "schedule time must be HH:MM"))?;
    let minute = minute
        .parse::<u32>()
        .map_err(|_| api_error(StatusCode::BAD_REQUEST, "schedule time must be HH:MM"))?;
    if hour > 23 || minute > 59 {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "schedule time is out of range",
        ));
    }
    Ok((hour, minute))
}

fn next_backup_run(
    schedule: &lotus_core::BackupSchedule,
    after: OffsetDateTime,
) -> Option<OffsetDateTime> {
    if matches!(schedule.frequency, BackupFrequency::Off) {
        return None;
    }
    let timezone = timezones::get_by_name(&schedule.timezone)?;
    let (hour, minute) = parse_backup_time(&schedule.time).ok()?;
    let local_after = after.to_timezone(timezone);
    for offset in 0..8 {
        let date = local_after.date() + TimeDuration::days(offset);
        if matches!(schedule.frequency, BackupFrequency::Weekly)
            && date.weekday().number_from_monday() != schedule.weekday
        {
            continue;
        }
        let Ok(time) = Time::from_hms(u8::try_from(hour).ok()?, u8::try_from(minute).ok()?, 0)
        else {
            continue;
        };
        let local = PrimitiveDateTime::new(date, time);
        let local = match local.assume_timezone(timezone) {
            Ok(value) => value,
            Err(OffsetError::Ambiguous(first, _)) => first,
            Err(OffsetError::Undefined) => continue,
        };
        let utc = local.to_offset(UtcOffset::UTC);
        if utc > after {
            return Some(utc);
        }
    }
    None
}

fn maybe_schedule_backup(state: &AppState) {
    let (config, status) = {
        let inner = state.lock_inner();
        if inner.backup_running {
            return;
        }
        let Some(vault) = inner.vault.as_ref() else {
            return;
        };
        let Ok(Some(config)) = inner.store.backup_config(vault) else {
            return;
        };
        let Ok(status) = inner.store.backup_status() else {
            return;
        };
        (config, status)
    };
    if matches!(config.schedule.frequency, BackupFrequency::Off) {
        return;
    }
    let after = status
        .last_run
        .as_deref()
        .and_then(|value| OffsetDateTime::parse(value, &Rfc3339).ok())
        .unwrap_or_else(|| OffsetDateTime::now_utc() - TimeDuration::days(8));
    let Some(next) = next_backup_run(&config.schedule, after) else {
        return;
    };
    if OffsetDateTime::now_utc() < next {
        return;
    }
    let state = state.clone();
    tokio::spawn(async move {
        if let Err(error) = perform_backup(state, config, "auto").await {
            eprintln!("scheduled backup failed: {error}");
        }
    });
}

async fn tls_status(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let inner = state.lock_inner();
    check_session(&inner, &headers, &state, false)?;
    let bind = inner.tls_bind;
    let ca_available = inner.data_dir.join("tls").join("ca.pem").exists();
    let endpoint = bind.map(|addr| {
        let host = if addr.ip().is_unspecified() {
            "vault.example.com".to_owned()
        } else {
            addr.ip().to_string()
        };
        format!("https://{host}:{}", addr.port())
    });
    Ok(Json(json!({
        "enabled": bind.is_some(),
        "bind": bind.map(|addr| addr.to_string()),
        "endpoint": endpoint,
        "ca_available": ca_available,
        "ca_url": "/api/tls/ca.pem",
    }))
    .into_response())
}

async fn enable_tls(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let data_dir = {
        let mut inner = state.lock_inner();
        maybe_autolock(&mut inner);
        check_session(&inner, &headers, &state, true)?;
        inner.last_activity = Instant::now();
        inner.data_dir.clone()
    };
    let material = tls::ensure_material(&data_dir, true).map_err(|error| internal(&error))?;
    let addr: SocketAddr = "0.0.0.0:9443"
        .parse()
        .map_err(|_| internal(&"bad TLS bind"))?;
    start_tls_listener(&state, addr, &material.cert_path, &material.key_path).await?;
    tls::save_state(
        &data_dir,
        &tls::TlsState {
            enabled: true,
            bind: addr.to_string(),
        },
    )
    .map_err(|error| internal(&error))?;
    let mut inner = state.lock_inner();
    audit_optional(
        &mut inner,
        "tls.enable",
        Decision::Allow,
        Some("gui"),
        Some(format!("tls:{addr}")),
    )?;
    Ok(Json(json!({
        "enabled": true,
        "endpoint": "https://vault.example.com:9443",
        "ca": material.ca_pem,
    }))
    .into_response())
}

async fn disable_tls(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    check_session(&inner, &headers, &state, true)?;
    inner.last_activity = Instant::now();
    if let Some(handle) = inner.tls_handle.take() {
        handle.graceful_shutdown(Some(Duration::from_secs(2)));
    }
    inner.tls_bind = None;
    let data_dir = inner.data_dir.clone();
    tls::save_state(
        &data_dir,
        &tls::TlsState {
            enabled: false,
            bind: "0.0.0.0:9443".to_owned(),
        },
    )
    .map_err(|error| internal(&error))?;
    audit_optional(
        &mut inner,
        "tls.disable",
        Decision::Allow,
        Some("gui"),
        None,
    )?;
    Ok(Json(json!({"enabled": false})).into_response())
}

async fn get_updates(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    check_session(&inner, &headers, &state, false)?;
    inner.last_activity = Instant::now();
    let enabled = state
        .update_settings
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .enabled;
    Ok(Json(json!({
        "enabled": enabled,
        "current_version": updater::current_version(),
        "repository": updater::REPOSITORY,
    }))
    .into_response())
}

#[derive(Deserialize)]
struct UpdateSettingsRequest {
    enabled: bool,
}

async fn save_updates(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<UpdateSettingsRequest>,
) -> Result<Response, ApiError> {
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    check_session(&inner, &headers, &state, true)?;
    inner.last_activity = Instant::now();
    let settings = updater::UpdateSettings {
        enabled: request.enabled,
    };
    let target = if settings.enabled {
        "update:enabled"
    } else {
        "update:disabled"
    };
    audit_optional(
        &mut inner,
        "config.change",
        Decision::Allow,
        Some("gui"),
        Some(target.to_owned()),
    )?;
    updater::save_settings(&inner.data_dir, &settings).map_err(|error| internal(&error))?;
    *state
        .update_settings
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = settings.clone();
    Ok(Json(json!({
        "enabled": settings.enabled,
        "current_version": updater::current_version(),
        "repository": updater::REPOSITORY,
    }))
    .into_response())
}

async fn check_updates(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let enabled = {
        let mut inner = state.lock_inner();
        maybe_autolock(&mut inner);
        check_session(&inner, &headers, &state, true)?;
        inner.last_activity = Instant::now();
        state
            .update_settings
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .enabled
    };
    if !enabled {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "update checks are disabled",
        ));
    }
    let result = updater::check_for_update().await;
    Ok(Json(result).into_response())
}

async fn install_update(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let (data_dir, enabled) = {
        let mut inner = state.lock_inner();
        maybe_autolock(&mut inner);
        check_session(&inner, &headers, &state, true)?;
        inner.last_activity = Instant::now();
        let enabled = state
            .update_settings
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .enabled;
        (inner.data_dir.clone(), enabled)
    };
    if !enabled {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "update checks are disabled",
        ));
    }
    let check = updater::check_for_update().await;
    if !check.update_available {
        return Err(api_error(
            StatusCode::CONFLICT,
            "Lotus is already up to date",
        ));
    }
    if !check.signed_update {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "the newest version has no signed release assets yet",
        ));
    }
    let version = check
        .latest_version
        .clone()
        .ok_or_else(|| api_error(StatusCode::BAD_REQUEST, "no update version"))?;
    if !version
        .chars()
        .all(|value| value.is_ascii_alphanumeric() || matches!(value, '.' | '-' | '_'))
        || version.is_empty()
        || version.len() > 32
    {
        return Err(api_error(StatusCode::BAD_REQUEST, "invalid update version"));
    }
    {
        let mut inner = state.lock_inner();
        maybe_autolock(&mut inner);
        check_session(&inner, &headers, &state, true)?;
        inner.last_activity = Instant::now();
        audit_optional(
            &mut inner,
            "update.install",
            Decision::Allow,
            Some("gui"),
            Some(format!("version:{version}")),
        )?;
    }
    let result = updater::install_update(&check, &data_dir)
        .await
        .map_err(|error| api_error_owned(StatusCode::BAD_REQUEST, error))?;
    Ok(Json(result).into_response())
}

async fn tls_ca(State(state): State<AppState>, headers: HeaderMap) -> Result<Response, ApiError> {
    let inner = state.lock_inner();
    check_session(&inner, &headers, &state, false)?;
    let ca = tls::read_ca(&inner.data_dir)
        .map_err(|_| api_error(StatusCode::NOT_FOUND, "CA certificate not found"))?;
    let mut response = ([(header::CONTENT_TYPE, "application/x-pem-file")], ca).into_response();
    response.headers_mut().insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_static("attachment; filename=\"lotus-ca.pem\""),
    );
    Ok(response)
}

#[derive(Deserialize)]
struct GuiRequest {
    enabled: bool,
    #[serde(default)]
    bind: Option<String>,
    #[serde(default)]
    port: Option<u16>,
    #[serde(default)]
    allowed_ips: Vec<String>,
}

async fn gui_status(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let inner = state.lock_inner();
    check_session(&inner, &headers, &state, false)?;
    let ca_available = inner.data_dir.join("tls").join("ca.pem").exists();
    drop(inner);
    let access = state.gui_access();
    Ok(Json(json!({
        "enabled": access.enabled,
        "bind": access.bind.to_string(),
        "allowed_ips": access.allowed_strings(),
        "endpoint": access.endpoint(),
        "ca_available": ca_available,
        "ca_url": "/api/tls/ca.pem",
        "local_bind": state.local_bind().to_string(),
    }))
    .into_response())
}

async fn update_gui(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<GuiRequest>,
) -> Result<Response, ApiError> {
    {
        let mut inner = state.lock_inner();
        maybe_autolock(&mut inner);
        check_session(&inner, &headers, &state, true)?;
        inner.last_activity = Instant::now();
    }

    let previous = state.gui_access();
    let data_dir = state.data_dir();
    let port = request.port.unwrap_or_else(|| state.local_bind().port());

    if !request.enabled {
        if let Some(handle) = state.lock_inner().gui_network_handle.take() {
            handle.graceful_shutdown(Some(Duration::from_secs(2)));
        }
        let access = gui_access::GuiAccess {
            enabled: false,
            bind: previous.bind,
            allowed: gui_access::parse_allowed(&[])
                .map_err(|error| api_error_owned(StatusCode::BAD_REQUEST, error))?,
        };
        state.set_gui_access(access.clone());
        gui_access::save(&data_dir, &access)
            .map_err(|error| api_error_owned(StatusCode::INTERNAL_SERVER_ERROR, error))?;
        let mut inner = state.lock_inner();
        audit_optional(
            &mut inner,
            "config.change",
            Decision::Allow,
            Some("gui"),
            Some("gui:local-only".to_owned()),
        )?;
        return Ok(Json(json!({
            "enabled": false,
            "bind": access.bind.to_string(),
            "allowed_ips": access.allowed_strings(),
            "endpoint": Value::Null,
        }))
        .into_response());
    }

    let bind = gui_access::parse_bind(request.bind.as_deref().unwrap_or(""), port)
        .map_err(|error| api_error_owned(StatusCode::BAD_REQUEST, error))?;
    let allowed = gui_access::parse_allowed(&request.allowed_ips)
        .map_err(|error| api_error_owned(StatusCode::BAD_REQUEST, error))?;
    gui_access::validate(true, bind, &allowed)
        .map_err(|error| api_error_owned(StatusCode::BAD_REQUEST, error))?;

    let bind_changed = !previous.enabled || previous.bind != bind;
    if bind_changed {
        if let Some(handle) = state.lock_inner().gui_network_handle.take() {
            handle.graceful_shutdown(Some(Duration::from_secs(2)));
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }

    let next = gui_access::GuiAccess {
        enabled: true,
        bind,
        allowed,
    };
    state.set_gui_access(next.clone());
    if bind_changed {
        let handle = match start_network_gui(&state, bind).await {
            Ok(handle) => handle,
            Err(error) => {
                state.set_gui_access(previous.clone());
                if previous.enabled
                    && let Ok(handle) = start_network_gui(&state, previous.bind).await
                {
                    state.lock_inner().gui_network_handle = Some(handle);
                }
                return Err(internal(&error));
            }
        };
        state.lock_inner().gui_network_handle = Some(handle);
    }
    if let Err(error) = gui_access::save(&data_dir, &next) {
        state.set_gui_access(previous.clone());
        if bind_changed {
            if let Some(handle) = state.lock_inner().gui_network_handle.take() {
                handle.graceful_shutdown(Some(Duration::from_secs(2)));
            }
            if previous.enabled
                && let Ok(handle) = start_network_gui(&state, previous.bind).await
            {
                state.lock_inner().gui_network_handle = Some(handle);
            }
        }
        return Err(internal(&error));
    }
    let mut inner = state.lock_inner();
    audit_optional(
        &mut inner,
        "config.change",
        Decision::Allow,
        Some("gui"),
        Some(format!("gui:{bind}")),
    )?;
    Ok(Json(json!({
        "enabled": true,
        "bind": bind.to_string(),
        "allowed_ips": next.allowed_strings(),
        "endpoint": next.endpoint(),
        "ca_url": "/api/tls/ca.pem",
    }))
    .into_response())
}

async fn start_network_gui(
    state: &AppState,
    bind: SocketAddr,
) -> Result<axum_server::Handle<SocketAddr>, String> {
    if bind.ip().is_loopback() || bind.ip().is_unspecified() {
        return Err("network GUI requires a concrete, non-loopback address".to_owned());
    }
    let material = tls::ensure_material_with_ips(&state.data_dir(), true, &[bind.ip()])?;
    let tls = axum_server::tls_rustls::RustlsConfig::from_pem_file(
        &material.cert_path,
        &material.key_path,
    )
    .await
    .map_err(|error| format!("GUI TLS config: {error}"))?;
    let listener =
        std::net::TcpListener::bind(bind).map_err(|error| format!("GUI bind {bind}: {error}"))?;
    listener
        .set_nonblocking(true)
        .map_err(|error| format!("GUI listener: {error}"))?;
    let handle = axum_server::Handle::new();
    let server = axum_server::from_tcp_rustls(listener, tls)
        .map_err(|error| format!("GUI listener: {error}"))?
        .handle(handle.clone())
        .serve(router(state.clone()).into_make_service_with_connect_info::<SocketAddr>());
    tokio::spawn(async move {
        if let Err(error) = server.await {
            eprintln!("network GUI listener stopped: {error}");
        }
    });
    Ok(handle)
}

#[derive(Clone, Debug)]
struct PeerCertificate(Option<Vec<u8>>);

#[derive(Clone)]
struct PeerCertService<S> {
    inner: S,
    certificate: Option<Vec<u8>>,
}

impl<S> tower::Service<axum::http::Request<hyper::body::Incoming>> for PeerCertService<S>
where
    S: tower::Service<axum::http::Request<hyper::body::Incoming>>,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = S::Future;

    fn poll_ready(
        &mut self,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(context)
    }

    fn call(&mut self, mut request: axum::http::Request<hyper::body::Incoming>) -> Self::Future {
        request
            .extensions_mut()
            .insert(PeerCertificate(self.certificate.clone()));
        self.inner.call(request)
    }
}

#[derive(Clone)]
struct ClientCertAcceptor {
    inner: RustlsAcceptor,
}

impl<S> Accept<TcpStream, S> for ClientCertAcceptor
where
    S: tower::Service<axum::http::Request<hyper::body::Incoming>> + Clone + Send + 'static,
    S::Future: Send + 'static,
{
    type Stream = TlsStream<TcpStream>;
    type Service = PeerCertService<S>;
    type Future =
        Pin<Box<dyn Future<Output = std::io::Result<(Self::Stream, Self::Service)>> + Send>>;

    fn accept(&self, stream: TcpStream, service: S) -> Self::Future {
        let inner = self.inner.clone();
        Box::pin(async move {
            let (tls, service) = inner.accept(stream, service).await?;
            {
                let connection = tls.get_ref().1;
                if let Some(group) = connection.negotiated_key_exchange_group() {
                    let negotiated = format!("{:?}", group.name());
                    if !negotiated.contains("MLKEM") {
                        eprintln!(
                            "agent TLS: post-quantum key exchange not negotiated; peer used {negotiated} ({:?})",
                            connection.protocol_version()
                        );
                    }
                }
            }
            let certificate = tls
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|certificates| certificates.first())
                .map(|certificate| certificate.as_ref().to_vec());
            Ok((
                tls,
                PeerCertService {
                    inner: service,
                    certificate,
                },
            ))
        })
    }
}

fn client_ca_roots(path: &Path) -> Result<RootCertStore, String> {
    let pem = fs::read(path).map_err(|error| format!("read client CA: {error}"))?;
    let mut roots = RootCertStore::empty();
    for certificate in CertificateDer::pem_slice_iter(&pem) {
        let certificate = certificate.map_err(|error| format!("client CA: {error}"))?;
        roots
            .add(certificate)
            .map_err(|error| format!("client CA: {error}"))?;
    }
    if roots.is_empty() {
        return Err("client CA has no certificates".to_owned());
    }
    Ok(roots)
}

#[allow(deprecated)]
async fn mtls_config(cert: &Path, key: &Path, ca: &Path) -> Result<RustlsConfig, String> {
    let roots = client_ca_roots(ca)?;
    let verifier = WebPkiClientVerifier::builder(Arc::new(roots))
        .allow_unauthenticated()
        .build()
        .map_err(|error| format!("client verifier: {error}"))?;
    let cert_pem = fs::read(cert).map_err(|error| format!("read TLS certificate: {error}"))?;
    let key_pem = fs::read(key).map_err(|error| format!("read TLS key: {error}"))?;
    let certificates: Vec<_> = CertificateDer::pem_slice_iter(&cert_pem)
        .collect::<Result<_, _>>()
        .map_err(|error| format!("TLS certificate: {error}"))?;
    let key =
        PrivateKeyDer::from_pem_slice(&key_pem).map_err(|error| format!("TLS key: {error}"))?;
    let config = rustls::ServerConfig::builder()
        .with_client_cert_verifier(verifier)
        .with_single_cert(certificates, key)
        .map_err(|error| format!("TLS config: {error}"))?;
    Ok(RustlsConfig::from_config(Arc::new(config)))
}

async fn require_client_certificate(request: Request, next: Next) -> Response {
    let path = request.uri().path().to_owned();
    if path.starts_with("/agent/enroll/") || path == "/agent/certificate" {
        return next.run(request).await;
    }
    let presented = request
        .extensions()
        .get::<PeerCertificate>()
        .is_some_and(|certificate| certificate.0.is_some());
    if presented {
        return next.run(request).await;
    }
    (
        StatusCode::FORBIDDEN,
        Json(json!({"error": "client certificate required"})),
    )
        .into_response()
}

async fn start_tls_listener(
    state: &AppState,
    addr: SocketAddr,
    cert: &Path,
    key: &Path,
) -> Result<(), ApiError> {
    let mtls = state.lock_inner().agent_mtls;
    let tls = if mtls {
        let ca_path = tls::default_paths(&state.lock_inner().data_dir).0;
        mtls_config(cert, key, &ca_path)
            .await
            .map_err(|error| internal(&format!("agent TLS config: {error}")))?
    } else {
        RustlsConfig::from_pem_file(cert, key)
            .await
            .map_err(|error| internal(&format!("agent TLS config: {error}")))?
    };
    let listener = std::net::TcpListener::bind(addr)
        .map_err(|error| internal(&format!("TLS bind {addr}: {error}")))?;
    listener
        .set_nonblocking(true)
        .map_err(|error| internal(&format!("TLS listener: {error}")))?;
    let handle = axum_server::Handle::new();
    let acceptor = ClientCertAcceptor {
        inner: RustlsAcceptor::new(tls),
    };
    let app = if mtls {
        agent_router(state.clone()).layer(middleware::from_fn(require_client_certificate))
    } else {
        agent_router(state.clone())
    };
    let server = axum_server::from_tcp(listener)
        .map_err(|error| internal(&format!("TLS listener: {error}")))?
        .acceptor(acceptor)
        .handle(handle.clone())
        .serve(app.into_make_service());
    tokio::spawn(async move {
        if let Err(error) = server.await {
            eprintln!("agent TLS listener stopped: {error}");
        }
    });
    let mut inner = state.lock_inner();
    if let Some(previous) = inner.tls_handle.take() {
        previous.graceful_shutdown(Some(Duration::from_secs(2)));
    }
    inner.tls_bind = Some(addr);
    inner.tls_handle = Some(handle);
    Ok(())
}

async fn list_items(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    check_session(&inner, &headers, &state, false)?;
    inner.last_activity = Instant::now();
    audit_optional(
        &mut inner,
        "item.metadata_read",
        Decision::Allow,
        Some("gui"),
        None,
    )?;

    let summaries = inner.store.list_items().map_err(|error| internal(&error))?;
    let vault = inner
        .vault
        .as_ref()
        .ok_or_else(|| api_error(StatusCode::LOCKED, "locked"))?;
    let items: Vec<Value> = summaries
        .into_iter()
        .map(|item| {
            let (name, host, has_asset_alignment, asset_ids, asset_group_ids) = inner
                .store
                .get_item(vault, &item.id)
                .map(|stored| {
                    let (asset_ids, asset_group_ids) = inner
                        .store
                        .credential_asset_links(&item.id)
                        .unwrap_or_default();
                    (
                        stored.payload.name,
                        item_host(stored.payload.url.as_deref()),
                        inner
                            .store
                            .item_has_asset_alignment(&item.id)
                            .unwrap_or(false),
                        asset_ids,
                        asset_group_ids,
                    )
                })
                .unwrap_or_default();
            json!({
                "id": item.id.to_hex(),
                "name": name,
                "type": item.item_type.as_str(),
                "use_modes": item.item_type.use_modes(),
                "has_asset_alignment": has_asset_alignment,
                "asset_ids": asset_ids,
                "asset_group_ids": asset_group_ids,
                "host": host,
                "version": item.version,
                "created_at": item.created_at,
                "updated_at": item.updated_at,
            })
        })
        .collect();
    Ok(Json(json!({ "items": items })).into_response())
}

/// Return only the host name for the environment tree. The full URL remains
/// behind the audited reveal path.
fn item_host(raw: Option<&str>) -> Option<String> {
    let raw = raw?.trim();
    if raw.is_empty() {
        return None;
    }
    let parsed = reqwest::Url::parse(raw)
        .or_else(|_| reqwest::Url::parse(&format!("https://{raw}")))
        .ok()?;
    parsed.host_str().map(str::to_owned)
}

/// A URL asset's path is a prefix boundary, not a string prefix: `/v1` allows
/// `/v1` and `/v1/items`, but not `/v10`.
fn proxy_path_in_scope(prefix: &str, path: &str) -> bool {
    let prefix = prefix.trim_end_matches('/');
    if prefix.is_empty() {
        return true;
    }
    path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn asset_matches_proxy_url(asset: &lotus_core::Asset, url: &reqwest::Url) -> bool {
    let host = url.host_str().unwrap_or_default();
    match asset.kind {
        AssetKind::Network => network_allows_host(&asset.address, host),
        AssetKind::Domain => domain_scope_matches(&asset.address, host),
        AssetKind::Url => {
            let Ok(base) = reqwest::Url::parse(&asset.address) else {
                return false;
            };
            url.scheme() == base.scheme()
                && url.host_str() == base.host_str()
                && url.port_or_known_default() == base.port_or_known_default()
                && proxy_path_in_scope(base.path(), url.path())
        }
        AssetKind::Host => {
            host.eq_ignore_ascii_case(&asset.address)
                && (asset.port == 0 || url.port_or_known_default() == Some(asset.port))
        }
    }
}

/// Build an ephemeral proxy route from the credential's effective asset
/// alignment. This is deliberately not persisted: the route exists only for
/// the signed request that needed it, and every request is re-checked against
/// the current group, credential and asset graph.
fn auto_proxy_policy(
    store: &Store,
    agent_id: &str,
    item_id: &ItemId,
    item: &lotus_core::StoredItem,
    url: &reqwest::Url,
    method: &str,
) -> Result<ProxyPolicy, ApiError> {
    let item_type = item.item_type;
    let assets = store
        .assets_for_agent_item(agent_id, item_id)
        .map_err(|error| internal(&error))?;
    let Some(asset) = assets
        .into_iter()
        .find(|asset| asset_matches_proxy_url(asset, url))
    else {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "no authorized target for this proxy URL",
        ));
    };
    let (auth, form, header) = match item_type {
        ItemType::Password => (
            ProxyAuth::Form,
            Some(FormLogin {
                login_path: "/login".to_owned(),
                username_field: "username".to_owned(),
                password_field: "password".to_owned(),
                extra_fields: [("rememberMe".to_owned(), "true".to_owned())]
                    .into_iter()
                    .collect(),
            }),
            "authorization".to_owned(),
        ),
        ItemType::Token => (
            ProxyAuth::Header,
            None,
            item.payload
                .header
                .as_deref()
                .unwrap_or("authorization")
                .to_owned(),
        ),
        _ => {
            return Err(api_error(
                StatusCode::FORBIDDEN,
                "this credential cannot be proxied",
            ));
        }
    };
    Ok(ProxyPolicy {
        asset_id: Some(asset.id),
        allowed_hosts: Vec::new(),
        allowed_paths: Vec::new(),
        allowed_methods: vec![method.to_ascii_uppercase()],
        auth,
        form,
        header,
        prefix: item.payload.prefix.clone(),
    })
}

#[derive(Deserialize)]
struct ItemRequest {
    #[serde(rename = "type")]
    item_type: String,
    name: String,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    notes: Option<String>,
    secret: String,
    #[serde(default)]
    public_key: Option<String>,
    #[serde(default)]
    header: Option<String>,
    #[serde(default)]
    prefix: Option<String>,
    #[serde(default)]
    canary: Option<bool>,
    #[serde(default)]
    fields: Option<BTreeMap<String, String>>,
}

impl ItemRequest {
    fn payload(&self) -> Result<ItemPayload, ApiError> {
        if self.name.trim().is_empty() {
            return Err(api_error(StatusCode::BAD_REQUEST, "name is required"));
        }
        let item_type = self.kind()?;
        let header = self
            .header
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned);
        let prefix = self
            .prefix
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned);
        if item_type != ItemType::Token && (header.is_some() || prefix.is_some()) {
            return Err(api_error(
                StatusCode::BAD_REQUEST,
                "header and prefix are only valid for API tokens",
            ));
        }
        if let Some(header) = header.as_deref()
            && HeaderName::from_bytes(header.as_bytes()).is_err()
        {
            return Err(api_error(
                StatusCode::BAD_REQUEST,
                "invalid API token header name",
            ));
        }
        if prefix
            .as_deref()
            .is_some_and(|value| value.contains('\r') || value.contains('\n') || value.len() > 64)
        {
            return Err(api_error(
                StatusCode::BAD_REQUEST,
                "invalid API token prefix",
            ));
        }
        Ok(ItemPayload {
            name: self.name.clone(),
            username: self.username.clone(),
            url: self.url.clone(),
            notes: self.notes.clone(),
            secret: self.secret.as_bytes().to_vec(),
            public_key: self.public_key.clone(),
            header,
            prefix,
            canary: self.canary.unwrap_or(false),
            fields: credential_fields(item_type, self.fields.as_ref())?,
        })
    }

    fn kind(&self) -> Result<ItemType, ApiError> {
        ItemType::parse(&self.item_type)
            .map_err(|_| api_error(StatusCode::BAD_REQUEST, "unknown item type"))
    }
}

pub(crate) fn credential_fields(
    item_type: ItemType,
    fields: Option<&BTreeMap<String, String>>,
) -> Result<BTreeMap<String, String>, ApiError> {
    let fields = fields.cloned().unwrap_or_default();
    let allowed: &[&str] = match item_type {
        ItemType::Cisco => &[
            "enable_password",
            "snmp_version",
            "snmp_community",
            "snmp_username",
            "snmp_auth_protocol",
            "snmp_auth_password",
            "snmp_priv_protocol",
            "snmp_priv_password",
        ],
        ItemType::Snmp => &[
            "snmp_version",
            "snmp_community",
            "snmp_username",
            "snmp_auth_protocol",
            "snmp_auth_password",
            "snmp_priv_protocol",
            "snmp_priv_password",
        ],
        ItemType::Password | ItemType::SshKey => &["sudo_password"],
        _ => &[],
    };
    if !fields.is_empty() && allowed.is_empty() {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "type-specific fields are only valid for password, SSH, Cisco and SNMP credentials",
        ));
    }
    if fields.len() > allowed.len() {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "too many credential fields",
        ));
    }
    let mut normalized = BTreeMap::new();
    for (key, value) in fields {
        if !allowed.contains(&key.as_str()) {
            return Err(api_error(
                StatusCode::BAD_REQUEST,
                "unknown credential field",
            ));
        }
        if value.len() > 1024 {
            return Err(api_error(
                StatusCode::BAD_REQUEST,
                "credential field is too long",
            ));
        }
        if value.trim().is_empty() {
            continue;
        }
        if key == "snmp_version" {
            if !matches!(value.as_str(), "v1" | "v2c" | "v3") {
                return Err(api_error(
                    StatusCode::BAD_REQUEST,
                    "SNMP version must be v1, v2c, or v3",
                ));
            }
            if item_type == ItemType::Snmp && value != "v3" {
                return Err(api_error(
                    StatusCode::BAD_REQUEST,
                    "SNMP credentials must use version 3",
                ));
            }
            normalized.insert(key, value.clone());
            continue;
        }
        if key == "snmp_auth_protocol" || key == "snmp_priv_protocol" {
            let canonical =
                normalize_snmp_protocol(key.as_str(), value.as_str()).ok_or_else(|| {
                    api_error(
                        StatusCode::BAD_REQUEST,
                        "unsupported SNMP authentication or privacy protocol",
                    )
                })?;
            normalized.insert(key, canonical.to_owned());
            continue;
        }
        if key == "sudo_password" && (value.len() > 256 || value.contains(['\n', '\r', '\0'])) {
            return Err(api_error(StatusCode::BAD_REQUEST, "invalid sudo password"));
        }
        normalized.insert(key, value.clone());
    }
    Ok(normalized)
}

fn normalize_snmp_protocol(key: &str, value: &str) -> Option<&'static str> {
    let compact = value.to_ascii_lowercase().replace(['-', '_', ' '], "");
    match (key, compact.as_str()) {
        ("snmp_auth_protocol", "md5") => Some("md5"),
        ("snmp_auth_protocol", "sha" | "sha1") => Some("sha1"),
        ("snmp_auth_protocol", "sha224") => Some("sha224"),
        ("snmp_auth_protocol", "sha256") => Some("sha256"),
        ("snmp_auth_protocol", "sha384") => Some("sha384"),
        ("snmp_auth_protocol", "sha512") => Some("sha512"),
        ("snmp_priv_protocol", "des") => Some("des"),
        ("snmp_priv_protocol", "aes" | "aes128") => Some("aes128"),
        ("snmp_priv_protocol", "aes192") => Some("aes192"),
        ("snmp_priv_protocol", "aes256") => Some("aes256"),
        _ => None,
    }
}

fn new_ssh_keypair() -> Result<(String, String), String> {
    let mut rng = UnwrapErr(SysRng);
    let key = PrivateKey::random(&mut rng, Algorithm::Ed25519)
        .map_err(|error| format!("ssh key generation failed: {error}"))?;
    let private_key = key
        .to_openssh(LineEnding::LF)
        .map_err(|error| format!("ssh key encoding failed: {error}"))?;
    let public_key = key
        .public_key()
        .to_openssh()
        .map_err(|error| format!("ssh public key encoding failed: {error}"))?;
    Ok((private_key.to_string(), format!("{public_key} lotus")))
}

async fn generate_ssh_key(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    check_session(&inner, &headers, &state, true)?;
    inner.last_activity = Instant::now();

    let (private_key, public_key) = new_ssh_keypair().map_err(|error| internal(&error))?;

    Ok(Json(json!({
        "algorithm": "ssh-ed25519",
        "private_key": private_key,
        "public_key": public_key,
    }))
    .into_response())
}

async fn create_item(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<ItemRequest>,
) -> Result<Response, ApiError> {
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    check_session(&inner, &headers, &state, true)?;
    inner.last_activity = Instant::now();

    let item_type = request.kind()?;
    let payload = request.payload()?;
    let id = ItemId::random().map_err(|error| internal(&error))?;
    let target = format!("item:{}", id.to_hex());
    audit_optional(
        &mut inner,
        "item.create",
        Decision::Allow,
        Some("gui"),
        Some(target),
    )?;
    let vault = inner
        .vault
        .as_ref()
        .ok_or_else(|| api_error(StatusCode::LOCKED, "locked"))?;
    inner
        .store
        .insert_item_with_id(vault, &id, item_type, &payload)
        .map_err(|error| internal(&error))?;

    Ok((
        StatusCode::CREATED,
        Json(json!({"id": id.to_hex(), "version": 1})),
    )
        .into_response())
}

async fn rename_item(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
    Json(request): Json<AgentRenameRequest>,
) -> Result<Response, ApiError> {
    let id =
        ItemId::from_hex(&id).map_err(|_| api_error(StatusCode::BAD_REQUEST, "bad item id"))?;
    let name = request.name.trim();
    if name.is_empty() || name.chars().count() > 128 {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "credential name must be 1 to 128 characters",
        ));
    }
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    check_session(&inner, &headers, &state, true)?;
    inner.last_activity = Instant::now();
    audit_optional(
        &mut inner,
        "item.rename",
        Decision::Allow,
        Some("gui"),
        Some(format!("item:{}", id.to_hex())),
    )?;
    let vault = inner
        .vault
        .take()
        .ok_or_else(|| api_error(StatusCode::LOCKED, "locked"))?;
    let result = inner.store.rename_item(&vault, &id, name);
    inner.vault = Some(vault);
    let item = result.map_err(|error| internal(&error))?;
    Ok(Json(json!({"ok": true, "name": item.payload.name})).into_response())
}

async fn update_item(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
    Json(request): Json<ItemRequest>,
) -> Result<Response, ApiError> {
    let id =
        ItemId::from_hex(&id).map_err(|_| api_error(StatusCode::BAD_REQUEST, "bad item id"))?;
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    check_session(&inner, &headers, &state, true)?;
    inner.last_activity = Instant::now();

    let payload = request.payload()?;
    let target = format!("item:{}", id.to_hex());
    audit_optional(
        &mut inner,
        "item.update",
        Decision::Allow,
        Some("gui"),
        Some(target),
    )?;
    let vault = inner
        .vault
        .take()
        .ok_or_else(|| api_error(StatusCode::LOCKED, "locked"))?;
    let result = inner.store.update_item(&vault, &id, &payload);
    inner.vault = Some(vault);
    let version = result.map_err(|error| internal(&error))?;
    Ok(Json(json!({"ok": true, "version": version})).into_response())
}

async fn delete_item(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let id =
        ItemId::from_hex(&id).map_err(|_| api_error(StatusCode::BAD_REQUEST, "bad item id"))?;
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    check_session(&inner, &headers, &state, true)?;
    inner.last_activity = Instant::now();

    let target = format!("item:{}", id.to_hex());
    audit_optional(
        &mut inner,
        "item.delete",
        Decision::Allow,
        Some("gui"),
        Some(target),
    )?;
    inner
        .store
        .delete_item(&id)
        .map_err(|error| internal(&error))?;
    Ok(Json(json!({"ok": true})).into_response())
}

async fn reveal_item(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let id =
        ItemId::from_hex(&id).map_err(|_| api_error(StatusCode::BAD_REQUEST, "bad item id"))?;
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    check_session(&inner, &headers, &state, true)?;
    inner.last_activity = Instant::now();

    let target = format!("item:{}", id.to_hex());
    audit_optional(
        &mut inner,
        "item.reveal",
        Decision::Allow,
        Some("gui"),
        Some(target),
    )?;
    let vault = inner
        .vault
        .as_ref()
        .ok_or_else(|| api_error(StatusCode::LOCKED, "locked"))?;
    let stored = inner
        .store
        .get_item(vault, &id)
        .map_err(|error| internal(&error))?;
    let (asset_ids, asset_group_ids) = inner
        .store
        .credential_asset_links(&id)
        .map_err(|error| internal(&error))?;

    let (secret, encoding) = match String::from_utf8(stored.payload.secret.clone()) {
        Ok(text) => (text, "utf8"),
        Err(_) => (URL_SAFE_NO_PAD.encode(&stored.payload.secret), "base64"),
    };
    Ok(Json(json!({
        "item": {
            "id": stored.id.to_hex(),
            "type": stored.item_type.as_str(),
            "use_modes": stored.item_type.use_modes(),
            "version": stored.version,
            "created_at": stored.created_at,
            "updated_at": stored.updated_at,
            "name": stored.payload.name,
            "username": stored.payload.username,
            "url": stored.payload.url,
            "notes": stored.payload.notes,
            "public_key": stored.payload.public_key,
            "header": stored.payload.header,
            "prefix": stored.payload.prefix,
            "fields": stored.payload.fields,
            "asset_ids": asset_ids,
            "asset_group_ids": asset_group_ids,
        },
        "secret": secret,
        "secret_encoding": encoding,
    }))
    .into_response())
}

#[derive(Deserialize)]
struct AgentEnrollRequest {
    name: String,
    #[serde(default)]
    public_key: Option<String>,
}

#[derive(Deserialize)]
struct EnrollmentRequest {
    name: String,
    public_key: String,
    kem_public_key: String,
    nonce: String,
    #[serde(default)]
    csr_pem: Option<String>,
}

#[derive(Deserialize)]
struct EnrollmentDecision {
    #[serde(default)]
    agent_group_ids: Vec<String>,
    #[serde(default)]
    group_ids: Vec<String>,
}

#[derive(Deserialize)]
struct AgentUnlockRequest {
    #[serde(default)]
    group_id: Option<String>,
    #[serde(default)]
    group_key: Option<String>,
    #[serde(default)]
    agent_key: Option<String>,
}

#[derive(Deserialize)]
struct ClaimSeedRequest {
    token: String,
}

#[derive(Deserialize)]
struct AgentEnabledRequest {
    enabled: bool,
}

#[derive(Deserialize)]
struct AgentRenameRequest {
    name: String,
}

#[derive(Deserialize)]
struct AgentAccessRequest {
    #[serde(default)]
    access_mode: Option<String>,
    unlock_mode: String,
}

#[derive(Deserialize)]
struct UnlinkGroupMemberRequest {
    kind: String,
    id: String,
}

#[derive(Deserialize)]
struct GraftScopeRequest {
    item_id: String,
    target_kind: String,
    target_id: String,
    #[serde(default)]
    agent_id: Option<String>,
    #[serde(default)]
    agent_group_id: Option<String>,
}

#[derive(Deserialize)]
struct GroupLayoutRequest {
    #[serde(default)]
    entries: Vec<GroupLayoutInput>,
    #[serde(default)]
    order: Option<Value>,
}

#[derive(Deserialize)]
struct GroupRefRequest {
    child_group_id: String,
}

#[derive(Deserialize)]
struct GraftExcludeRequest {
    kind: String,
    id: String,
}

#[derive(Deserialize)]
struct GroupRequest {
    name: String,
    #[serde(default)]
    high_risk: bool,
    #[serde(default)]
    can_unlock: bool,
    #[serde(default)]
    access_mode: Option<String>,
    #[serde(default)]
    item_ids: Vec<String>,
    #[serde(default)]
    credential_group_ids: Vec<String>,
    #[serde(default)]
    agent_ids: Vec<String>,
    #[serde(default)]
    agent_group_ids: Option<Vec<String>>,
    #[serde(default)]
    asset_ids: Vec<String>,
    #[serde(default)]
    asset_group_ids: Vec<String>,
}

#[derive(Deserialize)]
struct AgentGroupRequest {
    name: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    can_unlock: Option<bool>,
    #[serde(default)]
    agent_ids: Vec<String>,
}

#[derive(Deserialize)]
struct AssetRequest {
    name: String,
    kind: String,
    address: String,
    #[serde(default)]
    port: u16,
    #[serde(default)]
    allow_private: bool,
    #[serde(default)]
    notes: Option<String>,
}

#[derive(Deserialize)]
struct AssetGroupRequest {
    name: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    asset_ids: Vec<String>,
}

#[derive(Deserialize)]
struct CredentialGroupRequest {
    name: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    item_ids: Vec<String>,
}

#[derive(Deserialize)]
struct ItemAssetsRequest {
    #[serde(default)]
    asset_ids: Vec<String>,
    #[serde(default)]
    asset_group_ids: Vec<String>,
}

#[derive(Deserialize)]
struct SeasonRequest {
    #[serde(default = "default_season_mode")]
    mode: String,
    #[serde(default)]
    days: Vec<u8>,
    #[serde(default)]
    start: String,
    #[serde(default)]
    end: String,
    #[serde(default)]
    timezone: Option<String>,
    #[serde(default)]
    expires_at: Option<String>,
    #[serde(default)]
    auto_delete_at: Option<String>,
}

fn default_season_mode() -> String {
    "always".to_owned()
}

#[derive(Deserialize)]
struct PolicyRequest {
    agent_id: String,
    item_id: String,
    mode: String,
    #[serde(default)]
    high_risk: bool,
    #[serde(default)]
    asset_id: Option<String>,
    #[serde(default)]
    allowed_hosts: Vec<String>,
    #[serde(default)]
    allowed_paths: Vec<String>,
    #[serde(default)]
    allowed_methods: Vec<String>,
    #[serde(default)]
    proxy_header: Option<String>,
    #[serde(default)]
    proxy_auth: Option<String>,
    #[serde(default)]
    form_login_path: Option<String>,
    #[serde(default)]
    form_username_field: Option<String>,
    #[serde(default)]
    form_password_field: Option<String>,
    #[serde(default)]
    form_extra_fields: Option<String>,
}

#[derive(Deserialize)]
struct PolicyDeleteRequest {
    agent_id: String,
    item_id: String,
}

fn parse_form_extra_fields(raw: Option<&str>) -> Result<BTreeMap<String, String>, ApiError> {
    let mut fields = BTreeMap::new();
    let Some(raw) = raw else {
        return Ok(fields);
    };
    for line in raw.split(['\n', '\r', ',']) {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            return Err(api_error(
                StatusCode::BAD_REQUEST,
                "form extra fields must be key=value pairs",
            ));
        };
        let key = key.trim();
        if key.is_empty() || key.len() > 128 {
            return Err(api_error(StatusCode::BAD_REQUEST, "bad form field name"));
        }
        fields.insert(key.to_owned(), value.trim().to_owned());
    }
    Ok(fields)
}

async fn list_agents(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    check_session(&inner, &headers, &state, false)?;
    inner.last_activity = Instant::now();
    let agents = inner
        .store
        .list_agents()
        .map_err(|error| internal(&error))?;
    let agents: Vec<Value> = agents
        .into_iter()
        .map(|agent| {
            let seed_status = inner
                .store
                .agent_seed_status(&agent.id)
                .unwrap_or_else(|_| "none".into());
            json!({
                "id": agent.id,
                "name": agent.name,
                "public_key": agent.public_key,
                "status": agent.status,
                "access_mode": agent.access_mode,
                "unlock_mode": agent.unlock_mode,
                "seed_status": seed_status,
                "created_at": agent.created_at,
                "revoked_at": agent.revoked_at,
            })
        })
        .collect();
    Ok(Json(json!({"agents": agents})).into_response())
}

fn parse_clock(value: &str, fallback: u32) -> Result<u32, ApiError> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(fallback);
    }
    let (hour, minute) = value
        .split_once(':')
        .ok_or_else(|| api_error(StatusCode::BAD_REQUEST, "time must be HH:MM"))?;
    let hour = hour
        .parse::<u32>()
        .map_err(|_| api_error(StatusCode::BAD_REQUEST, "time must be HH:MM"))?;
    let minute = minute
        .parse::<u32>()
        .map_err(|_| api_error(StatusCode::BAD_REQUEST, "time must be HH:MM"))?;
    if hour > 23 || minute > 59 {
        return Err(api_error(StatusCode::BAD_REQUEST, "time is out of range"));
    }
    Ok(hour * 60 + minute)
}

fn parse_optional_timestamp(value: Option<String>) -> Result<Option<String>, ApiError> {
    let Some(value) = value else {
        return Ok(None);
    };
    let value = value.trim();
    if value.is_empty() {
        return Ok(None);
    }
    let parsed = OffsetDateTime::parse(value, &Rfc3339)
        .map_err(|_| api_error(StatusCode::BAD_REQUEST, "date must be RFC 3339"))?;
    let normalized = parsed
        .to_offset(time::UtcOffset::UTC)
        .replace_nanosecond(0)
        .map_err(|_| api_error(StatusCode::BAD_REQUEST, "date must be RFC 3339"))?
        .format(&Rfc3339)
        .map_err(|_| api_error(StatusCode::BAD_REQUEST, "date must be RFC 3339"))?;
    Ok(Some(normalized))
}

fn schedule_summary(
    mode: SeasonMode,
    days_mask: u8,
    start_minute: u32,
    end_minute: u32,
    timezone: &str,
) -> String {
    if mode == SeasonMode::Always {
        return "always open".to_owned();
    }
    const NAMES: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
    let days = NAMES
        .iter()
        .enumerate()
        .filter(|(index, _)| days_mask & (1 << index) != 0)
        .map(|(_, name)| *name)
        .collect::<Vec<_>>()
        .join(", ");
    let clock = |minute: u32| format!("{:02}:{:02}", minute / 60, minute % 60);
    format!(
        "{} {}–{} {}",
        days,
        clock(start_minute),
        clock(end_minute),
        timezone
    )
}

fn season_summary(season: &Season) -> String {
    schedule_summary(
        season.mode,
        season.days,
        season.start_minute,
        season.end_minute,
        &season.timezone,
    )
}

fn group_season_summary(season: &GroupSeason) -> String {
    schedule_summary(
        season.mode,
        season.days,
        season.start_minute,
        season.end_minute,
        &season.timezone,
    )
}

async fn list_seasons(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    check_session(&inner, &headers, &state, false)?;
    inner.last_activity = Instant::now();
    let agents = inner
        .store
        .list_agents()
        .map_err(|error| internal(&error))?;
    let seasons = inner
        .store
        .list_agent_seasons()
        .map_err(|error| internal(&error))?;
    let rows: Vec<Value> = seasons
        .iter()
        .map(|season| {
            let name = agents
                .iter()
                .find(|agent| agent.id == season.agent_id)
                .map(|agent| agent.name.clone())
                .unwrap_or_else(|| season.agent_id.clone());
            json!({
                "agent_id": season.agent_id,
                "agent_name": name,
                "mode": season.mode,
                "days": season.days,
                "start_minute": season.start_minute,
                "end_minute": season.end_minute,
                "timezone": season.timezone,
                "expires_at": season.expires_at,
                "auto_delete_at": season.auto_delete_at,
                "updated_at": season.updated_at,
                "summary": season_summary(season),
                "active_now": season.allows_now(),
            })
        })
        .collect();
    Ok(Json(json!({"seasons": rows})).into_response())
}

async fn set_agent_season(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(agent_id): AxumPath<String>,
    Json(request): Json<SeasonRequest>,
) -> Result<Response, ApiError> {
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    check_session(&inner, &headers, &state, true)?;
    inner.last_activity = Instant::now();
    let agent = inner
        .store
        .get_agent(&agent_id)
        .map_err(|error| match error {
            StoreError::NotFound => api_error(StatusCode::NOT_FOUND, "agent not found"),
            other => internal(&other),
        })?;
    if agent.status == AgentStatus::Revoked {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "revoked agents cannot have a season",
        ));
    }
    let mode = SeasonMode::parse(&request.mode)
        .map_err(|_| api_error(StatusCode::BAD_REQUEST, "mode must be always or window"))?;
    let timezone = request
        .timezone
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("America/New_York")
        .to_owned();
    if !Season::valid_timezone(&timezone) {
        return Err(api_error(StatusCode::BAD_REQUEST, "unknown timezone"));
    }
    let mut days = 0u8;
    if mode == SeasonMode::Window {
        for day in &request.days {
            if !(1..=7).contains(day) {
                return Err(api_error(
                    StatusCode::BAD_REQUEST,
                    "days must be numbers 1 (Monday) through 7 (Sunday)",
                ));
            }
            days |= 1 << (day - 1);
        }
        if days == 0 {
            return Err(api_error(
                StatusCode::BAD_REQUEST,
                "choose at least one day",
            ));
        }
    } else {
        days = 0b0111_1111;
    }
    let start_minute = parse_clock(&request.start, 0)?;
    let end_minute = parse_clock(&request.end, 23 * 60 + 59)?;
    let season = Season {
        agent_id: agent_id.clone(),
        mode,
        days,
        start_minute,
        end_minute,
        timezone,
        expires_at: parse_optional_timestamp(request.expires_at)?,
        auto_delete_at: parse_optional_timestamp(request.auto_delete_at)?,
        updated_at: now_rfc3339()?,
    };
    inner
        .store
        .set_agent_season(&season)
        .map_err(|error| internal(&error))?;
    audit_optional(
        &mut inner,
        "season.set",
        Decision::Allow,
        Some("gui"),
        Some(format!("agent:{agent_id}")),
    )?;
    Ok(Json(json!({
        "agent_id": season.agent_id,
        "summary": season_summary(&season),
        "active_now": season.allows_now(),
    }))
    .into_response())
}

async fn delete_agent_season(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(agent_id): AxumPath<String>,
) -> Result<Response, ApiError> {
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    check_session(&inner, &headers, &state, true)?;
    inner.last_activity = Instant::now();
    inner
        .store
        .delete_agent_season(&agent_id)
        .map_err(|error| internal(&error))?;
    audit_optional(
        &mut inner,
        "season.delete",
        Decision::Allow,
        Some("gui"),
        Some(format!("agent:{agent_id}")),
    )?;
    Ok(Json(json!({"deleted": true})).into_response())
}

async fn list_group_seasons(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    check_session(&inner, &headers, &state, false)?;
    inner.last_activity = Instant::now();
    let groups = inner
        .store
        .list_groups()
        .map_err(|error| internal(&error))?;
    let seasons = inner
        .store
        .list_group_seasons()
        .map_err(|error| internal(&error))?;
    let rows: Vec<Value> = seasons
        .iter()
        .map(|season| {
            let name = groups
                .iter()
                .find(|group| group.id == season.group_id)
                .map(|group| group.name.clone())
                .unwrap_or_else(|| season.group_id.clone());
            json!({
                "group_id": season.group_id,
                "group_name": name,
                "mode": season.mode,
                "days": season.days,
                "start_minute": season.start_minute,
                "end_minute": season.end_minute,
                "timezone": season.timezone,
                "expires_at": season.expires_at,
                "auto_delete_at": season.auto_delete_at,
                "updated_at": season.updated_at,
                "summary": group_season_summary(season),
                "active_now": season.allows_now(),
            })
        })
        .collect();
    Ok(Json(json!({"seasons": rows})).into_response())
}

async fn set_group_season(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(group_id): AxumPath<String>,
    Json(request): Json<SeasonRequest>,
) -> Result<Response, ApiError> {
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    check_session(&inner, &headers, &state, true)?;
    inner.last_activity = Instant::now();
    inner
        .store
        .get_group(&group_id)
        .map_err(|error| match error {
            StoreError::NotFound => api_error(StatusCode::NOT_FOUND, "group not found"),
            other => internal(&other),
        })?;
    let mode = SeasonMode::parse(&request.mode)
        .map_err(|_| api_error(StatusCode::BAD_REQUEST, "mode must be always or window"))?;
    let timezone = request
        .timezone
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("America/New_York")
        .to_owned();
    if !GroupSeason::valid_timezone(&timezone) {
        return Err(api_error(StatusCode::BAD_REQUEST, "unknown timezone"));
    }
    let mut days = 0u8;
    if mode == SeasonMode::Window {
        for day in &request.days {
            if !(1..=7).contains(day) {
                return Err(api_error(
                    StatusCode::BAD_REQUEST,
                    "days must be numbers 1 (Monday) through 7 (Sunday)",
                ));
            }
            days |= 1 << (day - 1);
        }
        if days == 0 {
            return Err(api_error(
                StatusCode::BAD_REQUEST,
                "choose at least one day",
            ));
        }
    } else {
        days = 0b0111_1111;
    }
    let start_minute = parse_clock(&request.start, 0)?;
    let end_minute = parse_clock(&request.end, 23 * 60 + 59)?;
    let season = GroupSeason {
        group_id: group_id.clone(),
        mode,
        days,
        start_minute,
        end_minute,
        timezone,
        expires_at: parse_optional_timestamp(request.expires_at)?,
        auto_delete_at: parse_optional_timestamp(request.auto_delete_at)?,
        updated_at: now_rfc3339()?,
    };
    inner
        .store
        .set_group_season(&season)
        .map_err(|error| internal(&error))?;
    audit_optional(
        &mut inner,
        "group.season.set",
        Decision::Allow,
        Some("gui"),
        Some(format!("group:{group_id}")),
    )?;
    Ok(Json(json!({
        "group_id": season.group_id,
        "summary": group_season_summary(&season),
        "active_now": season.allows_now(),
    }))
    .into_response())
}

async fn delete_group_season(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(group_id): AxumPath<String>,
) -> Result<Response, ApiError> {
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    check_session(&inner, &headers, &state, true)?;
    inner.last_activity = Instant::now();
    inner
        .store
        .delete_group_season(&group_id)
        .map_err(|error| internal(&error))?;
    audit_optional(
        &mut inner,
        "group.season.delete",
        Decision::Allow,
        Some("gui"),
        Some(format!("group:{group_id}")),
    )?;
    Ok(Json(json!({"deleted": true})).into_response())
}

async fn enroll_agent(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<AgentEnrollRequest>,
) -> Result<Response, ApiError> {
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    check_session(&inner, &headers, &state, true)?;
    inner.last_activity = Instant::now();

    let (agent, agent_seed, claim_token, seed_expires_at) =
        if let Some(public_key) = request.public_key.as_deref() {
            if !lotus_core::agent::valid_public_key_hex(public_key) {
                return Err(api_error(
                    StatusCode::BAD_REQUEST,
                    "invalid agent public key",
                ));
            }
            (
                inner
                    .store
                    .create_agent(&request.name, public_key)
                    .map_err(|error| internal(&error))?,
                None,
                None,
                None,
            )
        } else {
            let key = AgentKey::generate();
            let seed = key.seed_hex();
            let agent = inner
                .store
                .create_agent(&request.name, &key.verifying_key_hex())
                .map_err(|error| internal(&error))?;
            let vault = inner
                .vault
                .as_ref()
                .ok_or_else(|| api_error(StatusCode::LOCKED, "locked"))?;
            let (token, expires) = inner
                .store
                .store_agent_seed(vault, &agent.id, &seed)
                .map_err(|error| internal(&error))?;
            (agent, Some(seed), Some(token), Some(expires))
        };
    audit_optional(
        &mut inner,
        "agent.enroll",
        Decision::Allow,
        Some("gui"),
        Some(format!("agent:{}", agent.id)),
    )?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "id": agent.id,
            "name": agent.name,
            "public_key": agent.public_key,
            "agent_seed": agent_seed,
            "claim_token": claim_token,
            "seed_expires_at": seed_expires_at,
        })),
    )
        .into_response())
}

async fn rename_agent(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
    Json(request): Json<AgentRenameRequest>,
) -> Result<Response, ApiError> {
    let name = request.name.trim();
    if name.is_empty() || name.chars().count() > 128 {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "agent name must be 1 to 128 characters",
        ));
    }
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    check_session(&inner, &headers, &state, true)?;
    inner.last_activity = Instant::now();
    audit_optional(
        &mut inner,
        "agent.update",
        Decision::Allow,
        Some("gui"),
        Some(format!("agent:{id}")),
    )?;
    let agent = inner
        .store
        .rename_agent(&id, name)
        .map_err(|error| match error {
            StoreError::NotFound => api_error(StatusCode::NOT_FOUND, "agent not found"),
            other => internal(&other),
        })?;
    Ok(Json(json!({"agent": agent})).into_response())
}

async fn set_agent_access(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
    Json(request): Json<AgentAccessRequest>,
) -> Result<Response, ApiError> {
    let unlock_mode = AgentUnlockMode::parse(&request.unlock_mode)
        .map_err(|_| api_error(StatusCode::BAD_REQUEST, "invalid unlock mode"))?;
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    check_session(&inner, &headers, &state, true)?;
    inner.last_activity = Instant::now();
    let current = inner.store.get_agent(&id).map_err(|error| match error {
        StoreError::NotFound => api_error(StatusCode::NOT_FOUND, "agent not found"),
        other => internal(&other),
    })?;
    let access_mode = match request.access_mode.as_deref() {
        Some(value) => AgentAccessMode::parse(value)
            .map_err(|_| api_error(StatusCode::BAD_REQUEST, "invalid access mode"))?,
        None => current.access_mode,
    };
    if current.status == AgentStatus::Revoked {
        return Err(api_error(StatusCode::FORBIDDEN, "agent is revoked"));
    }
    let enable_direct = unlock_mode == AgentUnlockMode::Allowed;
    if enable_direct && current.kem_public_key.is_none() {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "agent has no ML-KEM-768 public key",
        ));
    }
    if enable_direct && inner.vault.is_none() {
        return Err(api_error(
            StatusCode::LOCKED,
            "unlock the vault to enable agent unlock",
        ));
    }
    audit_optional(
        &mut inner,
        "agent.access",
        Decision::Allow,
        Some("gui"),
        Some(format!("agent:{id}")),
    )?;
    if enable_direct {
        let vault = inner.vault.as_ref().ok_or_else(|| {
            api_error(
                StatusCode::LOCKED,
                "unlock the vault to enable agent unlock",
            )
        })?;
        inner
            .store
            .set_agent_unlock(vault, &id, true)
            .map_err(|error| match error {
                StoreError::Conflict => api_error(
                    StatusCode::BAD_REQUEST,
                    "agent has no ML-KEM-768 public key",
                ),
                other => internal(&other),
            })?;
    } else if current.unlock_mode == AgentUnlockMode::Allowed {
        inner
            .store
            .clear_agent_unlock(&id)
            .map_err(|error| internal(&error))?;
    }
    let agent = inner
        .store
        .set_agent_access(&id, access_mode, unlock_mode)
        .map_err(|error| match error {
            StoreError::NotFound => api_error(StatusCode::NOT_FOUND, "agent not found"),
            other => internal(&other),
        })?;
    Ok(Json(json!({"agent": agent})).into_response())
}

async fn revoke_agent(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    check_session(&inner, &headers, &state, true)?;
    inner.last_activity = Instant::now();
    audit_optional(
        &mut inner,
        "agent.revoke",
        Decision::Allow,
        Some("gui"),
        Some(format!("agent:{id}")),
    )?;
    inner
        .store
        .revoke_agent(&id)
        .map_err(|error| internal(&error))?;
    Ok(Json(json!({"ok": true})).into_response())
}

async fn set_agent_enabled(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
    Json(request): Json<AgentEnabledRequest>,
) -> Result<Response, ApiError> {
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    check_session(&inner, &headers, &state, true)?;
    inner.last_activity = Instant::now();
    audit_optional(
        &mut inner,
        if request.enabled {
            "agent.enable"
        } else {
            "agent.disable"
        },
        Decision::Allow,
        Some("gui"),
        Some(format!("agent:{id}")),
    )?;
    let agent = inner
        .store
        .set_agent_enabled(&id, request.enabled)
        .map_err(|error| match error {
            StoreError::AgentRevoked => {
                api_error(StatusCode::BAD_REQUEST, "revoked agents cannot be enabled")
            }
            StoreError::NotFound => api_error(StatusCode::NOT_FOUND, "agent not found"),
            other => internal(&other),
        })?;
    Ok(Json(json!({"agent": agent})).into_response())
}

async fn delete_agent(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    check_session(&inner, &headers, &state, true)?;
    inner.last_activity = Instant::now();
    audit_optional(
        &mut inner,
        "agent.delete",
        Decision::Allow,
        Some("gui"),
        Some(format!("agent:{id}")),
    )?;
    inner.store.delete_agent(&id).map_err(|error| match error {
        StoreError::NotFound => api_error(StatusCode::NOT_FOUND, "agent not found"),
        other => internal(&other),
    })?;
    Ok(Json(json!({"ok": true})).into_response())
}

fn parse_group_items(ids: &[String]) -> Result<Vec<ItemId>, ApiError> {
    ids.iter()
        .map(|id| {
            ItemId::from_hex(id).map_err(|_| api_error(StatusCode::BAD_REQUEST, "bad item id"))
        })
        .collect()
}

fn group_store_error(error: StoreError) -> ApiError {
    match error {
        StoreError::GroupExists => api_error(StatusCode::BAD_REQUEST, "group name already exists"),
        StoreError::NotFound => api_error(StatusCode::NOT_FOUND, "group not found"),
        other => internal(&other),
    }
}

fn asset_store_error(error: StoreError) -> ApiError {
    match error {
        StoreError::InvalidAsset(reason) => api_error(
            StatusCode::BAD_REQUEST,
            format_static("invalid asset: ", reason),
        ),
        StoreError::AssetExists => api_error(StatusCode::CONFLICT, "asset already exists"),
        StoreError::NotFound => api_error(StatusCode::NOT_FOUND, "asset not found"),
        other => internal(&other),
    }
}

fn credential_group_store_error(error: StoreError) -> ApiError {
    match error {
        StoreError::InvalidCredentialGroup(_) => {
            api_error(StatusCode::BAD_REQUEST, "invalid credential group name")
        }
        StoreError::CredentialGroupExists => {
            api_error(StatusCode::CONFLICT, "credential group already exists")
        }
        StoreError::NotFound => api_error(
            StatusCode::NOT_FOUND,
            "credential group or credential not found",
        ),
        other => internal(&other),
    }
}

fn format_static(prefix: &'static str, value: &'static str) -> &'static str {
    match (prefix, value) {
        ("invalid asset: ", "name") => "invalid asset name",
        ("invalid asset: ", "group name") => "invalid asset group name",
        ("invalid asset: ", "host address") => "invalid host address",
        ("invalid asset: ", "network CIDR") => "invalid network CIDR",
        ("invalid asset: ", "domain") => "invalid domain",
        ("invalid asset: ", "URL address") => "invalid URL address",
        _ => "invalid asset",
    }
}

async fn list_assets(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    check_session(&inner, &headers, &state, false)?;
    inner.last_activity = Instant::now();
    let assets = inner.store.list_assets().map_err(asset_store_error)?;
    Ok(Json(json!({ "assets": assets })).into_response())
}

async fn create_asset(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<AssetRequest>,
) -> Result<Response, ApiError> {
    let kind = AssetKind::parse(&request.kind)
        .map_err(|_| api_error(StatusCode::BAD_REQUEST, "invalid asset kind"))?;
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    check_session(&inner, &headers, &state, true)?;
    inner.last_activity = Instant::now();
    let asset = inner
        .store
        .create_asset_with_private(
            &request.name,
            kind,
            &request.address,
            request.port,
            request.notes.as_deref(),
            request.allow_private,
        )
        .map_err(asset_store_error)?;
    audit_optional(
        &mut inner,
        "asset.create",
        Decision::Allow,
        Some("gui"),
        Some(format!("asset:{}", asset.id)),
    )?;
    Ok((StatusCode::CREATED, Json(json!({ "asset": asset }))).into_response())
}

async fn update_asset(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
    Json(request): Json<AssetRequest>,
) -> Result<Response, ApiError> {
    let kind = AssetKind::parse(&request.kind)
        .map_err(|_| api_error(StatusCode::BAD_REQUEST, "invalid asset kind"))?;
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    check_session(&inner, &headers, &state, true)?;
    inner.last_activity = Instant::now();
    let asset = inner
        .store
        .update_asset_with_private(
            &id,
            &request.name,
            kind,
            &request.address,
            request.port,
            request.notes.as_deref(),
            request.allow_private,
        )
        .map_err(asset_store_error)?;
    audit_optional(
        &mut inner,
        "asset.update",
        Decision::Allow,
        Some("gui"),
        Some(format!("asset:{}", asset.id)),
    )?;
    Ok(Json(json!({ "asset": asset })).into_response())
}

async fn delete_asset(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    check_session(&inner, &headers, &state, true)?;
    inner.last_activity = Instant::now();
    inner.store.delete_asset(&id).map_err(asset_store_error)?;
    audit_optional(
        &mut inner,
        "asset.delete",
        Decision::Allow,
        Some("gui"),
        Some(format!("asset:{id}")),
    )?;
    Ok(Json(json!({ "ok": true })).into_response())
}

async fn list_asset_groups(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    check_session(&inner, &headers, &state, false)?;
    inner.last_activity = Instant::now();
    let groups = inner.store.list_asset_groups().map_err(asset_store_error)?;
    Ok(Json(json!({ "asset_groups": groups })).into_response())
}

async fn create_asset_group(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<AssetGroupRequest>,
) -> Result<Response, ApiError> {
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    check_session(&inner, &headers, &state, true)?;
    inner.last_activity = Instant::now();
    let group = inner
        .store
        .create_asset_group(
            &request.name,
            request.description.as_deref(),
            &request.asset_ids,
        )
        .map_err(asset_store_error)?;
    audit_optional(
        &mut inner,
        "asset.group.create",
        Decision::Allow,
        Some("gui"),
        Some(format!("assetgroup:{}", group.id)),
    )?;
    Ok((StatusCode::CREATED, Json(json!({ "asset_group": group }))).into_response())
}

async fn update_asset_group(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
    Json(request): Json<AssetGroupRequest>,
) -> Result<Response, ApiError> {
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    check_session(&inner, &headers, &state, true)?;
    inner.last_activity = Instant::now();
    let group = inner
        .store
        .update_asset_group(
            &id,
            &request.name,
            request.description.as_deref(),
            &request.asset_ids,
        )
        .map_err(asset_store_error)?;
    audit_optional(
        &mut inner,
        "asset.group.update",
        Decision::Allow,
        Some("gui"),
        Some(format!("assetgroup:{}", group.id)),
    )?;
    Ok(Json(json!({ "asset_group": group })).into_response())
}

async fn delete_asset_group(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    check_session(&inner, &headers, &state, true)?;
    inner.last_activity = Instant::now();
    inner
        .store
        .delete_asset_group(&id)
        .map_err(asset_store_error)?;
    audit_optional(
        &mut inner,
        "asset.group.delete",
        Decision::Allow,
        Some("gui"),
        Some(format!("assetgroup:{id}")),
    )?;
    Ok(Json(json!({ "ok": true })).into_response())
}

async fn list_credential_groups(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    check_session(&inner, &headers, &state, false)?;
    inner.last_activity = Instant::now();
    let groups = inner
        .store
        .list_credential_groups()
        .map_err(credential_group_store_error)?;
    Ok(Json(json!({ "credential_groups": groups })).into_response())
}

async fn create_credential_group(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<CredentialGroupRequest>,
) -> Result<Response, ApiError> {
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    check_session(&inner, &headers, &state, true)?;
    inner.last_activity = Instant::now();
    let group = inner
        .store
        .create_credential_group(
            &request.name,
            request.description.as_deref(),
            &request.item_ids,
        )
        .map_err(credential_group_store_error)?;
    audit_optional(
        &mut inner,
        "credential.group.create",
        Decision::Allow,
        Some("gui"),
        Some(format!("credentialgroup:{}", group.id)),
    )?;
    Ok((
        StatusCode::CREATED,
        Json(json!({ "credential_group": group })),
    )
        .into_response())
}

async fn update_credential_group(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
    Json(request): Json<CredentialGroupRequest>,
) -> Result<Response, ApiError> {
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    check_session(&inner, &headers, &state, true)?;
    inner.last_activity = Instant::now();
    let group = inner
        .store
        .update_credential_group(
            &id,
            &request.name,
            request.description.as_deref(),
            &request.item_ids,
        )
        .map_err(credential_group_store_error)?;
    audit_optional(
        &mut inner,
        "credential.group.update",
        Decision::Allow,
        Some("gui"),
        Some(format!("credentialgroup:{}", group.id)),
    )?;
    Ok(Json(json!({ "credential_group": group })).into_response())
}

async fn delete_credential_group(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    check_session(&inner, &headers, &state, true)?;
    inner.last_activity = Instant::now();
    inner
        .store
        .delete_credential_group(&id)
        .map_err(credential_group_store_error)?;
    audit_optional(
        &mut inner,
        "credential.group.delete",
        Decision::Allow,
        Some("gui"),
        Some(format!("credentialgroup:{id}")),
    )?;
    Ok(Json(json!({ "ok": true })).into_response())
}

async fn get_item_assets(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let item_id =
        ItemId::from_hex(&id).map_err(|_| api_error(StatusCode::BAD_REQUEST, "bad item id"))?;
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    check_session(&inner, &headers, &state, false)?;
    inner.last_activity = Instant::now();
    let (asset_ids, asset_group_ids) = inner
        .store
        .credential_asset_links(&item_id)
        .map_err(asset_store_error)?;
    Ok(Json(json!({
        "item_id": item_id.to_hex(),
        "asset_ids": asset_ids,
        "asset_group_ids": asset_group_ids,
    }))
    .into_response())
}

async fn set_item_assets(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
    Json(request): Json<ItemAssetsRequest>,
) -> Result<Response, ApiError> {
    let item_id =
        ItemId::from_hex(&id).map_err(|_| api_error(StatusCode::BAD_REQUEST, "bad item id"))?;
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    check_session(&inner, &headers, &state, true)?;
    inner.last_activity = Instant::now();
    inner
        .store
        .set_credential_assets(&item_id, &request.asset_ids, &request.asset_group_ids)
        .map_err(asset_store_error)?;
    audit_optional(
        &mut inner,
        "item.assets",
        Decision::Allow,
        Some("gui"),
        Some(format!("item:{}", item_id.to_hex())),
    )?;
    Ok(Json(json!({"ok": true})).into_response())
}

async fn list_events(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<EventsQuery>,
) -> Result<Response, ApiError> {
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    check_session(&inner, &headers, &state, false)?;
    inner.last_activity = Instant::now();
    let events_snapshot = inner
        .audit
        .as_ref()
        .ok_or_else(|| api_error(StatusCode::LOCKED, "locked"))?
        .read_events()
        .map_err(|error| internal(&error))?;
    drop(inner);

    let limit = query.limit.unwrap_or(100).clamp(1, 500);
    let before = query.before;
    let mut matched = 0usize;
    let mut events: VecDeque<Value> = VecDeque::new();
    for event in events_snapshot {
        if let Some(before) = before
            && event.seq >= before
        {
            continue;
        }
        let value = json!({
            "seq": event.seq,
            "ts": event.ts,
            "actor_type": event.actor_type,
            "actor_id": event.actor_id,
            "action": event.action,
            "target": event.target,
            "decision": event.decision,
            "reason": event.reason,
            "grant_id": event.grant_id,
            "source": event.source,
        });
        events.push_back(value);
        matched += 1;
        if events.len() > limit {
            events.pop_front();
        }
    }
    let next_before = if matched > limit {
        events
            .front()
            .and_then(|event| event.get("seq"))
            .and_then(Value::as_u64)
    } else {
        None
    };
    let events: Vec<Value> = events.into_iter().rev().collect();
    Ok(Json(json!({"events": events, "next_before": next_before})).into_response())
}

async fn list_groups(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    check_session(&inner, &headers, &state, false)?;
    inner.last_activity = Instant::now();
    let groups = inner
        .store
        .list_groups()
        .map_err(|error| internal(&error))?;
    Ok(Json(json!({"groups": groups})).into_response())
}

async fn list_agent_groups(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    check_session(&inner, &headers, &state, false)?;
    inner.last_activity = Instant::now();
    let groups = inner.store.list_agent_groups().map_err(group_store_error)?;
    Ok(Json(json!({ "agent_groups": groups })).into_response())
}

async fn create_agent_group(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<AgentGroupRequest>,
) -> Result<Response, ApiError> {
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    check_session(&inner, &headers, &state, true)?;
    inner.last_activity = Instant::now();
    let can_unlock = request.can_unlock.unwrap_or(false);
    let group = inner
        .store
        .create_agent_group(
            &request.name,
            request.description.as_deref(),
            &request.agent_ids,
            can_unlock,
        )
        .map_err(group_store_error)?;
    if can_unlock {
        let vault = inner.vault.as_ref().ok_or_else(|| {
            api_error(
                StatusCode::LOCKED,
                "unlock the vault to enable agent unlock",
            )
        })?;
        inner
            .store
            .set_agent_group_unlock(vault, &group.id, true)
            .map_err(group_store_error)?;
    }
    let group = inner
        .store
        .get_agent_group(&group.id)
        .map_err(group_store_error)?;
    audit_optional(
        &mut inner,
        "agent_group.create",
        Decision::Allow,
        Some("gui"),
        Some(format!("agentgroup:{}", group.id)),
    )?;
    Ok((StatusCode::CREATED, Json(json!({ "agent_group": group }))).into_response())
}

async fn update_agent_group(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
    Json(request): Json<AgentGroupRequest>,
) -> Result<Response, ApiError> {
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    check_session(&inner, &headers, &state, true)?;
    inner.last_activity = Instant::now();
    let current = inner
        .store
        .get_agent_group(&id)
        .map_err(group_store_error)?;
    let can_unlock = request.can_unlock.unwrap_or(current.can_unlock);
    let group = inner
        .store
        .update_agent_group(
            &id,
            &request.name,
            request.description.as_deref(),
            &request.agent_ids,
        )
        .map_err(group_store_error)?;
    if can_unlock {
        let vault = inner.vault.as_ref().ok_or_else(|| {
            api_error(
                StatusCode::LOCKED,
                "unlock the vault to enable agent unlock",
            )
        })?;
        inner
            .store
            .set_agent_group_unlock(vault, &group.id, true)
            .map_err(group_store_error)?;
        let grafts = inner.store.list_groups().map_err(group_store_error)?;
        for graft in grafts {
            if graft.can_unlock && graft.agent_group_ids.iter().any(|gid| gid == &group.id) {
                inner
                    .store
                    .set_group_unlock(vault, &graft.id, true)
                    .map_err(group_store_error)?;
            }
        }
    } else if current.can_unlock {
        inner
            .store
            .clear_agent_group_unlock(&group.id)
            .map_err(group_store_error)?;
    }
    let group = inner
        .store
        .get_agent_group(&group.id)
        .map_err(group_store_error)?;
    audit_optional(
        &mut inner,
        "agent_group.update",
        Decision::Allow,
        Some("gui"),
        Some(format!("agentgroup:{}", group.id)),
    )?;
    Ok(Json(json!({ "agent_group": group })).into_response())
}

async fn delete_agent_group(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    check_session(&inner, &headers, &state, true)?;
    inner.last_activity = Instant::now();
    inner
        .store
        .delete_agent_group(&id)
        .map_err(group_store_error)?;
    audit_optional(
        &mut inner,
        "agent_group.delete",
        Decision::Allow,
        Some("gui"),
        Some(format!("agentgroup:{id}")),
    )?;
    Ok(Json(json!({ "ok": true })).into_response())
}

async fn unlink_group_member(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
    Json(request): Json<UnlinkGroupMemberRequest>,
) -> Result<Response, ApiError> {
    const KINDS: [&str; 6] = [
        "agent",
        "asset",
        "assetgroup",
        "agentgroup",
        "credentialgroup",
        "credential",
    ];
    if !KINDS.contains(&request.kind.as_str()) {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "invalid group member kind",
        ));
    }
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    check_session(&inner, &headers, &state, true)?;
    inner.last_activity = Instant::now();
    let (removed, revoked) = inner
        .store
        .unlink_group_member(&id, &request.kind, &request.id)
        .map_err(group_store_error)?;
    audit_optional(
        &mut inner,
        "group.unlink",
        Decision::Allow,
        Some("gui"),
        Some(format!("group:{}:{}:{}", id, request.kind, request.id)),
    )?;
    Ok(Json(json!({"removed": removed, "revoked": revoked})).into_response())
}

async fn add_graft_scope(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
    Json(request): Json<GraftScopeRequest>,
) -> Result<Response, ApiError> {
    if !["asset", "assetgroup"].contains(&request.target_kind.as_str()) {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "invalid scope target kind",
        ));
    }
    let item_id = ItemId::from_hex(&request.item_id)
        .map_err(|_| api_error(StatusCode::BAD_REQUEST, "bad item id"))?;
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    check_session(&inner, &headers, &state, true)?;
    inner.last_activity = Instant::now();
    inner
        .store
        .add_graft_scope(
            &id,
            &item_id,
            &request.target_kind,
            &request.target_id,
            request
                .agent_id
                .as_deref()
                .filter(|value| !value.is_empty()),
            request
                .agent_group_id
                .as_deref()
                .filter(|value| !value.is_empty()),
        )
        .map_err(group_store_error)?;
    audit_optional(
        &mut inner,
        "group.scope",
        Decision::Allow,
        Some("gui"),
        Some(format!(
            "group:{}:item:{}:{}:{}",
            id, request.item_id, request.target_kind, request.target_id
        )),
    )?;
    Ok(Json(json!({"scoped": true})).into_response())
}

async fn exclude_graft_member(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
    Json(request): Json<GraftExcludeRequest>,
) -> Result<Response, ApiError> {
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    check_session(&inner, &headers, &state, false)?;
    inner.last_activity = Instant::now();
    let revoked = inner
        .store
        .exclude_graft_member(&id, &request.kind, &request.id)
        .map_err(group_store_error)?;
    audit_optional(
        &mut inner,
        "group.exclude",
        Decision::Allow,
        Some("gui"),
        Some(format!("group:{id}:{}:{}", request.kind, request.id)),
    )?;
    Ok(Json(json!({"removed": true, "revoked": revoked})).into_response())
}

async fn include_graft_member(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
    Json(request): Json<GraftExcludeRequest>,
) -> Result<Response, ApiError> {
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    check_session(&inner, &headers, &state, false)?;
    inner.last_activity = Instant::now();
    let included = inner
        .store
        .clear_graft_exclusion(&id, &request.kind, &request.id)
        .map_err(group_store_error)?;
    audit_optional(
        &mut inner,
        "group.include",
        Decision::Allow,
        Some("gui"),
        Some(format!("group:{id}:{}:{}", request.kind, request.id)),
    )?;
    Ok(Json(json!({"included": included})).into_response())
}

async fn list_graft_layouts(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    check_session(&inner, &headers, &state, false)?;
    let entries = inner
        .store
        .list_graft_layouts()
        .map_err(group_store_error)?;
    let orders = inner.store.list_graft_orders().map_err(group_store_error)?;
    let mut layouts: std::collections::BTreeMap<String, Vec<lotus_core::GroupLayoutEntry>> =
        std::collections::BTreeMap::new();
    for entry in entries {
        layouts
            .entry(entry.group_id.clone())
            .or_default()
            .push(entry);
    }
    let orders: std::collections::BTreeMap<String, Value> = orders.into_iter().collect();
    Ok(Json(json!({"layouts": layouts, "orders": orders})))
}

async fn set_group_layout(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
    Json(request): Json<GroupLayoutRequest>,
) -> Result<Response, ApiError> {
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    check_session(&inner, &headers, &state, true)?;
    inner.last_activity = Instant::now();
    inner
        .store
        .set_graft_layout(&id, &request.entries)
        .map_err(group_store_error)?;
    if let Some(order) = &request.order {
        inner
            .store
            .set_graft_order(&id, order)
            .map_err(group_store_error)?;
    }
    audit_optional(
        &mut inner,
        "group.layout",
        Decision::Allow,
        Some("gui"),
        Some(format!("group:{}:nodes:{}", id, request.entries.len())),
    )?;
    Ok(Json(json!({"saved": true})).into_response())
}

async fn add_group_ref(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
    Json(request): Json<GroupRefRequest>,
) -> Result<Response, ApiError> {
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    check_session(&inner, &headers, &state, false)?;
    inner.last_activity = Instant::now();
    inner
        .store
        .add_group_ref(&id, &request.child_group_id)
        .map_err(group_store_error)?;
    audit_optional(
        &mut inner,
        "group.ref",
        Decision::Allow,
        Some("gui"),
        Some(format!("group:{id}:child:{}", request.child_group_id)),
    )?;
    Ok(Json(json!({"added": true})).into_response())
}

async fn remove_group_ref(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
    Json(request): Json<GroupRefRequest>,
) -> Result<Response, ApiError> {
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    check_session(&inner, &headers, &state, false)?;
    inner.last_activity = Instant::now();
    let (removed, revoked) = inner
        .store
        .remove_group_ref(&id, &request.child_group_id)
        .map_err(group_store_error)?;
    audit_optional(
        &mut inner,
        "group.ref",
        Decision::Allow,
        Some("gui"),
        Some(format!(
            "group:{id}:remove-child:{}",
            request.child_group_id
        )),
    )?;
    Ok(Json(json!({"removed": removed, "revoked": revoked})).into_response())
}

async fn create_group(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<GroupRequest>,
) -> Result<Response, ApiError> {
    let item_ids = parse_group_items(&request.item_ids)?;
    let access_mode = match request.access_mode.as_deref() {
        Some(value) => GroupAccessMode::parse(value)
            .map_err(|_| api_error(StatusCode::BAD_REQUEST, "invalid group access mode"))?,
        None => GroupAccessMode::Inherit,
    };
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    check_session(&inner, &headers, &state, true)?;
    inner.last_activity = Instant::now();
    let group = inner
        .store
        .create_group_with_agent_groups(
            &request.name,
            request.high_risk,
            request.can_unlock,
            access_mode,
            &item_ids,
            &request.credential_group_ids,
            &request.agent_ids,
            &request.agent_group_ids.clone().unwrap_or_default(),
            &request.asset_ids,
            &request.asset_group_ids,
        )
        .map_err(group_store_error)?;
    if request.can_unlock {
        let vault = inner.vault.as_ref().ok_or_else(|| {
            api_error(
                StatusCode::LOCKED,
                "unlock the vault to enable agent unlock",
            )
        })?;
        inner
            .store
            .set_group_unlock(vault, &group.id, true)
            .map_err(group_store_error)?;
    }
    let group = inner
        .store
        .get_group(&group.id)
        .map_err(group_store_error)?;
    let auto_aligned = inner
        .store
        .align_group_credentials_to_targets(&group.id)
        .map_err(group_store_error)?;
    if auto_aligned > 0 {
        audit_optional(
            &mut inner,
            "group.align",
            Decision::Allow,
            Some("gui"),
            Some(format!("group:{}", group.id)),
        )?;
    }
    audit_optional(
        &mut inner,
        "group.create",
        Decision::Allow,
        Some("gui"),
        Some(format!("group:{}", group.id)),
    )?;
    Ok((
        StatusCode::CREATED,
        Json(json!({"group": group, "auto_aligned": auto_aligned})),
    )
        .into_response())
}

async fn update_group(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
    Json(request): Json<GroupRequest>,
) -> Result<Response, ApiError> {
    let item_ids = parse_group_items(&request.item_ids)?;
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    check_session(&inner, &headers, &state, true)?;
    inner.last_activity = Instant::now();
    let current = inner.store.get_group(&id).map_err(group_store_error)?;
    let access_mode = match request.access_mode.as_deref() {
        Some(value) => GroupAccessMode::parse(value)
            .map_err(|_| api_error(StatusCode::BAD_REQUEST, "invalid group access mode"))?,
        None => current.access_mode,
    };
    let group = inner
        .store
        .update_group_with_agent_groups(
            &id,
            &request.name,
            request.high_risk,
            access_mode,
            &item_ids,
            &request.credential_group_ids,
            &request.agent_ids,
            &request
                .agent_group_ids
                .clone()
                .unwrap_or_else(|| current.agent_group_ids.clone()),
            &request.asset_ids,
            &request.asset_group_ids,
        )
        .map_err(group_store_error)?;
    if request.can_unlock {
        let vault = inner.vault.as_ref().ok_or_else(|| {
            api_error(
                StatusCode::LOCKED,
                "unlock the vault to enable agent unlock",
            )
        })?;
        inner
            .store
            .set_group_unlock(vault, &group.id, true)
            .map_err(group_store_error)?;
    } else {
        let vault = inner
            .vault
            .as_ref()
            .ok_or_else(|| api_error(StatusCode::LOCKED, "locked"))?;
        inner
            .store
            .set_group_unlock(vault, &group.id, false)
            .map_err(group_store_error)?;
    }
    let group = inner
        .store
        .get_group(&group.id)
        .map_err(group_store_error)?;
    let auto_aligned = inner
        .store
        .align_group_credentials_to_targets(&group.id)
        .map_err(group_store_error)?;
    if auto_aligned > 0 {
        audit_optional(
            &mut inner,
            "group.align",
            Decision::Allow,
            Some("gui"),
            Some(format!("group:{}", group.id)),
        )?;
    }
    audit_optional(
        &mut inner,
        "group.update",
        Decision::Allow,
        Some("gui"),
        Some(format!("group:{}", group.id)),
    )?;
    Ok(Json(json!({"group": group, "auto_aligned": auto_aligned})).into_response())
}

async fn delete_group(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    check_session(&inner, &headers, &state, true)?;
    inner.last_activity = Instant::now();
    audit_optional(
        &mut inner,
        "group.delete",
        Decision::Allow,
        Some("gui"),
        Some(format!("group:{id}")),
    )?;
    inner.store.delete_group(&id).map_err(group_store_error)?;
    Ok(Json(json!({"ok": true})).into_response())
}

async fn apply_group(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    check_session(&inner, &headers, &state, true)?;
    inner.last_activity = Instant::now();
    if inner.vault.is_none() {
        return Err(api_error(StatusCode::LOCKED, "locked"));
    }
    let group = inner.store.get_group(&id).map_err(group_store_error)?;
    audit_optional(
        &mut inner,
        "group.apply",
        Decision::Allow,
        Some("gui"),
        Some(format!("group:{id}")),
    )?;
    let vault = inner
        .vault
        .as_ref()
        .ok_or_else(|| api_error(StatusCode::LOCKED, "locked"))?;
    let mut created = 0u32;
    let mut updated = 0u32;
    let mut skipped = 0u32;
    let mut revoked_agents = 0u32;
    for agent_id in &group.agent_ids {
        let agent = inner
            .store
            .get_agent(agent_id)
            .map_err(|error| internal(&error))?;
        if agent.status != AgentStatus::Active {
            revoked_agents += 1;
            continue;
        }
        for item_hex in &group.item_ids {
            let item_id =
                ItemId::from_hex(item_hex).map_err(|_| internal(&"bad stored item id"))?;
            if let Some(existing) = inner
                .store
                .policy_for(vault, agent_id, &item_id)
                .map_err(|error| internal(&error))?
            {
                // Group membership grants access; there is no approval tier.
                // Normalize any legacy high-risk grant policy to normal access.
                // A deny or proxy policy is not converted here.
                if existing.mode == GrantMode::Grant && existing.high_risk {
                    inner
                        .store
                        .set_policy(vault, agent_id, &item_id, GrantMode::Grant, false, None)
                        .map_err(|error| internal(&error))?;
                    updated += 1;
                } else {
                    skipped += 1;
                }
                continue;
            }
            inner
                .store
                .set_policy(vault, agent_id, &item_id, GrantMode::Grant, false, None)
                .map_err(|error| internal(&error))?;
            created += 1;
        }
    }
    let unlock_wrapped = if group.can_unlock {
        inner
            .store
            .set_group_unlock(vault, &group.id, true)
            .map_err(|error| internal(&error))?
    } else {
        0
    };
    Ok(Json(json!({
        "created": created,
        "updated": updated,
        "skipped": skipped,
        "revoked_agents": revoked_agents,
        "unlock_wrapped": unlock_wrapped,
    }))
    .into_response())
}

async fn list_policies(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    check_session(&inner, &headers, &state, false)?;
    inner.last_activity = Instant::now();
    let vault = inner
        .vault
        .as_ref()
        .ok_or_else(|| api_error(StatusCode::LOCKED, "locked"))?;
    let policies = inner
        .store
        .list_policies(vault)
        .map_err(|error| internal(&error))?;
    let policies: Vec<Value> = policies
        .into_iter()
        .map(|policy| {
            json!({
                "id": policy.id,
                "agent_id": policy.agent_id,
                "item_id": policy.item_id,
                "mode": policy.mode,
                "high_risk": policy.high_risk,
                "version": policy.version,
                "proxy": policy.proxy,
            })
        })
        .collect();
    Ok(Json(json!({"policies": policies})).into_response())
}

async fn set_policy(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<PolicyRequest>,
) -> Result<Response, ApiError> {
    let item_id = ItemId::from_hex(&request.item_id)
        .map_err(|_| api_error(StatusCode::BAD_REQUEST, "bad item id"))?;
    let mode = GrantMode::parse(&request.mode)
        .map_err(|_| api_error(StatusCode::BAD_REQUEST, "bad policy mode"))?;
    let proxy = if mode == GrantMode::Proxy {
        let auth = ProxyAuth::parse(request.proxy_auth.as_deref().unwrap_or("header"))
            .map_err(|_| api_error(StatusCode::BAD_REQUEST, "bad proxy auth mode"))?;
        let header = match auth {
            ProxyAuth::Header => request
                .proxy_header
                .clone()
                .filter(|value| !value.trim().is_empty())
                .ok_or_else(|| api_error(StatusCode::BAD_REQUEST, "proxy header required"))?,
            ProxyAuth::Basic | ProxyAuth::Form => "authorization".to_owned(),
        };
        HeaderName::from_bytes(header.as_bytes())
            .map_err(|_| api_error(StatusCode::BAD_REQUEST, "bad proxy header"))?;
        let methods = if request.allowed_methods.is_empty() {
            vec!["GET".to_owned(), "POST".to_owned()]
        } else {
            request.allowed_methods.clone()
        };
        let asset_id = request
            .asset_id
            .clone()
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty());
        if asset_id.is_none()
            && (request.allowed_hosts.is_empty() || request.allowed_paths.is_empty())
        {
            return Err(api_error(
                StatusCode::BAD_REQUEST,
                "choose a URL asset or provide a host and path allowlist",
            ));
        }
        if auth == ProxyAuth::Form && asset_id.is_none() {
            return Err(api_error(
                StatusCode::BAD_REQUEST,
                "form login requires a URL asset",
            ));
        }
        let form = if auth == ProxyAuth::Form {
            let login_path = request
                .form_login_path
                .clone()
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty())
                .ok_or_else(|| api_error(StatusCode::BAD_REQUEST, "form login path required"))?;
            if !login_path.starts_with('/') || login_path.contains("://") {
                return Err(api_error(
                    StatusCode::BAD_REQUEST,
                    "form login path must be relative to the URL asset",
                ));
            }
            Some(FormLogin {
                login_path,
                username_field: request
                    .form_username_field
                    .clone()
                    .filter(|value| !value.trim().is_empty())
                    .unwrap_or_else(|| "username".to_owned()),
                password_field: request
                    .form_password_field
                    .clone()
                    .filter(|value| !value.trim().is_empty())
                    .unwrap_or_else(|| "password".to_owned()),
                extra_fields: parse_form_extra_fields(request.form_extra_fields.as_deref())?,
            })
        } else {
            None
        };
        Some(ProxyPolicy {
            asset_id,
            allowed_hosts: request.allowed_hosts.clone(),
            allowed_paths: request.allowed_paths.clone(),
            allowed_methods: methods,
            auth,
            form,
            header,
            prefix: None,
        })
    } else {
        None
    };
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    check_session(&inner, &headers, &state, true)?;
    inner.last_activity = Instant::now();
    if mode == GrantMode::Proxy {
        let vault = inner
            .vault
            .as_ref()
            .ok_or_else(|| api_error(StatusCode::LOCKED, "locked"))?;
        let item = inner
            .store
            .get_item(vault, &item_id)
            .map_err(|error| internal(&error))?;
        if !item.item_type.supports_use_mode(UseMode::Proxy) {
            return Err(api_error(
                StatusCode::BAD_REQUEST,
                "proxy mode is not supported for this credential type",
            ));
        }
        if let Some(asset_id) = proxy.as_ref().and_then(|policy| policy.asset_id.as_deref()) {
            let asset = inner.store.get_asset(asset_id).map_err(asset_store_error)?;
            if !matches!(
                asset.kind,
                AssetKind::Url | AssetKind::Network | AssetKind::Domain
            ) {
                return Err(api_error(
                    StatusCode::BAD_REQUEST,
                    "proxy routes require a network, domain, or URL asset",
                ));
            }
        }
    }
    let action = {
        let vault = inner
            .vault
            .as_ref()
            .ok_or_else(|| api_error(StatusCode::LOCKED, "locked"))?;
        if inner
            .store
            .policy_for(vault, &request.agent_id, &item_id)
            .map_err(|error| internal(&error))?
            .is_some()
        {
            "policy.update"
        } else {
            "policy.create"
        }
    };
    audit_optional(
        &mut inner,
        action,
        Decision::Allow,
        Some("gui"),
        Some(format!("item:{}", item_id.to_hex())),
    )?;
    let vault = inner
        .vault
        .as_ref()
        .ok_or_else(|| api_error(StatusCode::LOCKED, "locked"))?;
    let policy = inner
        .store
        .set_policy(
            vault,
            &request.agent_id,
            &item_id,
            mode,
            request.high_risk,
            proxy,
        )
        .map_err(|error| internal(&error))?;
    Ok(Json(json!({
        "id": policy.id,
        "agent_id": policy.agent_id,
        "item_id": policy.item_id,
        "mode": policy.mode,
        "high_risk": policy.high_risk,
        "version": policy.version,
    }))
    .into_response())
}

async fn delete_policy(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<PolicyDeleteRequest>,
) -> Result<Response, ApiError> {
    let item_id = ItemId::from_hex(&request.item_id)
        .map_err(|_| api_error(StatusCode::BAD_REQUEST, "bad item id"))?;
    if request.agent_id.trim().is_empty() {
        return Err(api_error(StatusCode::BAD_REQUEST, "agent_id is required"));
    }
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    check_session(&inner, &headers, &state, true)?;
    if inner.vault.is_none() {
        return Err(api_error(StatusCode::LOCKED, "locked"));
    }
    inner.last_activity = Instant::now();
    let target = format!("agent:{}:item:{}", request.agent_id, item_id.to_hex());
    let inherited = {
        let vault = inner
            .vault
            .as_ref()
            .ok_or_else(|| api_error(StatusCode::LOCKED, "locked"))?;
        let policy = inner
            .store
            .policy_for(vault, &request.agent_id, &item_id)
            .map_err(|error| internal(&error))?;
        let Some(policy) = policy else {
            return Err(api_error(StatusCode::NOT_FOUND, "policy not found"));
        };
        if policy.mode != GrantMode::Grant {
            return Err(api_error(StatusCode::NOT_FOUND, "policy not found"));
        }
        inner
            .store
            .item_inherited_by_agent_group(&request.agent_id, &item_id)
            .map_err(|error| internal(&error))?
    };
    if inherited {
        return Err(api_error(
            StatusCode::CONFLICT,
            "credential is inherited from a group",
        ));
    }
    audit_optional(
        &mut inner,
        "policy.delete",
        Decision::Allow,
        Some("gui"),
        Some(target),
    )?;
    let removed = inner
        .store
        .delete_policy(&request.agent_id, &item_id)
        .map_err(|error| internal(&error))?;
    if removed == 0 {
        return Err(api_error(StatusCode::NOT_FOUND, "policy not found"));
    }
    Ok(Json(json!({"ok": true, "removed": removed})).into_response())
}

async fn list_grants(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    check_session(&inner, &headers, &state, false)?;
    inner.last_activity = Instant::now();
    let grants = inner
        .store
        .list_grants()
        .map_err(|error| internal(&error))?;
    let grants: Vec<Value> = grants
        .into_iter()
        .map(|grant| {
            json!({
                "id": grant.id,
                "agent_id": grant.agent_id,
                "item_id": grant.item_id,
                "mode": grant.mode,
                "ttl_s": grant.ttl_s,
                "uses_left": grant.uses_left,
                "issued_at": grant.issued_at,
                "expires_at": grant.expires_at,
                "status": grant.status,
                "request_id": grant.request_id,
            })
        })
        .collect();
    Ok(Json(json!({"grants": grants})).into_response())
}

async fn approve_grant(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    check_session(&inner, &headers, &state, true)?;
    inner.last_activity = Instant::now();
    let grant = inner
        .store
        .get_grant(&id)
        .map_err(|error| internal(&error))?;
    if grant.status != GrantStatus::Pending {
        return Err(api_error(StatusCode::CONFLICT, "grant is not pending"));
    }
    audit_optional(
        &mut inner,
        "grant.approve",
        Decision::Allow,
        Some("gui"),
        Some(format!("grant:{id}")),
    )?;
    inner
        .store
        .set_grant_status(&id, GrantStatus::Active)
        .map_err(|error| internal(&error))?;
    Ok(Json(json!({"ok": true, "status": "active"})).into_response())
}

async fn deny_grant(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    check_session(&inner, &headers, &state, true)?;
    inner.last_activity = Instant::now();
    audit_optional(
        &mut inner,
        "grant.deny",
        Decision::Deny,
        Some("gui"),
        Some(format!("grant:{id}")),
    )?;
    inner
        .store
        .set_grant_status(&id, GrantStatus::Denied)
        .map_err(|error| internal(&error))?;
    Ok(Json(json!({"ok": true, "status": "denied"})).into_response())
}

async fn revoke_grant(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    check_session(&inner, &headers, &state, true)?;
    inner.last_activity = Instant::now();
    audit_optional(
        &mut inner,
        "grant.revoke",
        Decision::Allow,
        Some("gui"),
        Some(format!("grant:{id}")),
    )?;
    inner
        .store
        .set_grant_status(&id, GrantStatus::Revoked)
        .map_err(|error| internal(&error))?;
    Ok(Json(json!({"ok": true, "status": "revoked"})).into_response())
}

pub fn agent_router(state: AppState) -> Router {
    Router::new()
        .route("/agent/whoami", get(agent_whoami))
        .route("/agent/enroll/request", post(agent_enroll_request))
        .route("/agent/enroll/{id}", get(agent_enroll_status))
        .route("/agent/certificate", post(agent_certificate))
        .route("/agent/unlock/groups", get(agent_unlock_groups))
        .route("/agent/unlock/{group_id}", get(agent_unlock_group))
        .route("/agent/unlock", post(agent_unlock))
        .route("/agent/items", get(agent_items))
        .route("/agent/events", get(agent_events))
        .route("/agent/mcp", post(agent_mcp))
        .route("/agent/claim-seed", post(claim_agent_seed))
        .route("/agent/request", post(agent_request))
        .route("/agent/exec", post(agent_exec))
        .route("/agent/snmp", post(agent_snmp))
        .route("/agent/proxy", post(agent_proxy))
        .route(
            "/agent/proposals",
            get(agent_list_proposals).post(agent_create_proposal),
        )
        .route("/agent/proposals/{id}", get(agent_get_proposal))
        .route(
            "/agent/proposals/{id}/withdraw",
            post(agent_withdraw_proposal),
        )
        .layer(DefaultBodyLimit::max(64 * 1024))
        .with_state(state)
}

fn active_agent(inner: &Inner, agent_id: &str) -> Result<(), ApiError> {
    let agent = inner
        .store
        .get_agent(agent_id)
        .map_err(|_| api_error(StatusCode::UNAUTHORIZED, "authentication failed"))?;
    if agent.status != AgentStatus::Active {
        return Err(api_error(StatusCode::FORBIDDEN, "agent revoked"));
    }
    if let Some(season) = inner
        .store
        .get_agent_season(agent_id)
        .map_err(|error| internal(&error))?
        && !season.allows_now()
    {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "agent is outside its season",
        ));
    }
    Ok(())
}

fn group_access_allowed(inner: &Inner, agent_id: &str, item_id: &ItemId) -> Result<(), ApiError> {
    if inner
        .store
        .group_schedule_allows(agent_id, item_id)
        .map_err(|error| internal(&error))?
    {
        return Ok(());
    }
    Err(api_error(
        StatusCode::FORBIDDEN,
        "credential is outside its group schedule",
    ))
}

fn enrollment_code(name: &str, public_key: &str, kem_public_key: &str, nonce: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"lotus-enroll-v1");
    for value in [name, public_key, kem_public_key, nonce] {
        hasher.update((value.len() as u64).to_be_bytes());
        hasher.update(value.as_bytes());
    }
    let digest = hasher.finalize();
    let number = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]) % 1_000_000;
    format!("{number:06}")
}

async fn agent_enroll_request(
    State(state): State<AppState>,
    Json(request): Json<EnrollmentRequest>,
) -> Result<Response, ApiError> {
    if request.nonce.len() < 16 || request.nonce.len() > 256 {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "invalid enrollment nonce",
        ));
    }
    let code = enrollment_code(
        &request.name,
        &request.public_key,
        &request.kem_public_key,
        &request.nonce,
    );
    let mut inner = state.lock_inner();
    if !allow_attempt(&mut inner, "enroll:request") {
        audit_optional(
            &mut inner,
            "agent.enrollment_request",
            Decision::Deny,
            Some("rate_limit"),
            None,
        )?;
        return Err(api_error(StatusCode::TOO_MANY_REQUESTS, "rate limited"));
    }
    let pending = inner
        .store
        .list_agent_enrollments()
        .map_err(|error| internal(&error))?
        .into_iter()
        .filter(|enrollment| enrollment.status == "pending")
        .count();
    if pending >= 32 {
        audit_optional(
            &mut inner,
            "agent.enrollment_request",
            Decision::Deny,
            Some("pending_cap"),
            None,
        )?;
        return Err(api_error(
            StatusCode::TOO_MANY_REQUESTS,
            "too many pending enrollments",
        ));
    }
    let enrollment = inner
        .store
        .create_agent_enrollment(
            &request.name,
            &request.public_key,
            &request.kem_public_key,
            &request.nonce,
            &code,
            request.csr_pem.as_deref(),
            600,
        )
        .map_err(|error| match error {
            StoreError::InvalidAgentKey => api_error(
                StatusCode::BAD_REQUEST,
                "invalid agent public key or ML-KEM-768 public key",
            ),
            other => internal(&other),
        })?;
    audit_optional(
        &mut inner,
        "agent.enrollment_request",
        Decision::Allow,
        Some("agent"),
        Some(format!("enrollment:{}", enrollment.id)),
    )?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "request_id": enrollment.id,
            "code": enrollment.code,
            "expires_at": enrollment.expires_at,
        })),
    )
        .into_response())
}

async fn agent_enroll_status(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
) -> Result<Response, ApiError> {
    let inner = state.lock_inner();
    let enrollment = inner
        .store
        .get_agent_enrollment(&id)
        .map_err(|error| match error {
            StoreError::NotFound => api_error(StatusCode::NOT_FOUND, "enrollment not found"),
            other => internal(&other),
        })?;
    let mut certificate_pem = Value::Null;
    let mut ca_certificate_pem = Value::Null;
    let mut certificate_expires_at = Value::Null;
    if enrollment.status == "approved"
        && let Some(agent_id) = enrollment.agent_id.as_deref()
        && let Ok(Some(certificate)) = inner.store.get_agent_certificate(agent_id)
        && certificate.revoked_at.is_none()
    {
        certificate_pem = json!(certificate.cert_pem);
        certificate_expires_at = json!(certificate.expires_at);
        if let Ok(material) = tls::ensure_material(&inner.data_dir, false) {
            ca_certificate_pem = json!(material.ca_pem);
        }
    }
    Ok(Json(json!({
        "request_id": enrollment.id,
        "status": enrollment.status,
        "agent_id": enrollment.agent_id,
        "expires_at": enrollment.expires_at,
        "certificate_pem": certificate_pem,
        "ca_certificate_pem": ca_certificate_pem,
        "certificate_expires_at": certificate_expires_at,
    }))
    .into_response())
}

async fn agent_certificate(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(signed): Json<SignedCertificateRequest>,
) -> Result<Response, ApiError> {
    let mut inner = state.lock_inner();
    let agent_id = agent_header(&headers)?;
    if agent_id != signed.request.agent_id {
        return Err(api_error(StatusCode::UNAUTHORIZED, "authentication failed"));
    }
    let agent = match inner.store.get_agent(&agent_id) {
        Ok(agent) => agent,
        Err(_) => return Err(api_error(StatusCode::UNAUTHORIZED, "authentication failed")),
    };
    if agent.status != AgentStatus::Active
        || !verify_agent_signature(&agent.public_key, &signed.request, &signed.signature)
    {
        audit_agent(
            &mut inner,
            &agent_id,
            "agent.certificate_issued",
            Decision::Deny,
            Some("authentication"),
            None,
        )?;
        return Err(api_error(StatusCode::UNAUTHORIZED, "authentication failed"));
    }
    if !allow_attempt(&mut inner, "cert:issue") {
        return Err(api_error(StatusCode::TOO_MANY_REQUESTS, "rate limited"));
    }
    if let Err(reason) = accept_agent_request(
        &mut inner,
        &agent_id,
        &signed.request.nonce,
        signed.request.issued_at,
    ) {
        audit_agent(
            &mut inner,
            &agent_id,
            "agent.certificate_issued",
            Decision::Deny,
            Some(reason),
            None,
        )?;
        return Err(api_error(StatusCode::UNAUTHORIZED, "authentication failed"));
    }
    let csr = signed.request.csr_pem.trim();
    if csr.len() < 200 || csr.len() > 8192 {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "invalid certificate signing request",
        ));
    }
    let certificate =
        tls::issue_agent_certificate(&inner.data_dir, csr, &agent_id, 90).map_err(|_| {
            api_error(
                StatusCode::BAD_REQUEST,
                "invalid certificate signing request",
            )
        })?;
    inner
        .store
        .set_agent_certificate(
            &agent_id,
            &certificate.cert_pem,
            &certificate.serial,
            &certificate.expires_at,
        )
        .map_err(|error| internal(&error))?;
    audit_agent(
        &mut inner,
        &agent_id,
        "agent.certificate_issued",
        Decision::Allow,
        Some("agent"),
        Some(format!("agent:{agent_id}:serial:{}", certificate.serial)),
    )?;
    Ok(Json(json!({
        "certificate_pem": certificate.cert_pem,
        "ca_certificate_pem": certificate.ca_pem,
        "expires_at": certificate.expires_at,
        "serial": certificate.serial,
    }))
    .into_response())
}

async fn list_enrollments(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    check_session(&inner, &headers, &state, false)?;
    inner.last_activity = Instant::now();
    let enrollments = inner
        .store
        .list_agent_enrollments()
        .map_err(|error| internal(&error))?;
    Ok(Json(json!({"enrollments": enrollments})).into_response())
}

async fn approve_enrollment(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
    Json(request): Json<EnrollmentDecision>,
) -> Result<Response, ApiError> {
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    check_session(&inner, &headers, &state, true)?;
    inner.last_activity = Instant::now();
    let enrollment = inner
        .store
        .get_agent_enrollment(&id)
        .map_err(|error| match error {
            StoreError::NotFound => api_error(StatusCode::NOT_FOUND, "enrollment not found"),
            other => internal(&other),
        })?;
    let agent = inner
        .store
        .approve_agent_enrollment(&id, &request.group_ids)
        .map_err(|error| match error {
            StoreError::Conflict => api_error(StatusCode::CONFLICT, "enrollment is not pending"),
            StoreError::NotFound => api_error(StatusCode::NOT_FOUND, "enrollment not found"),
            other => internal(&other),
        })?;
    let mut certificate_issued = false;
    if let Some(csr) = enrollment.csr_pem.as_deref() {
        match tls::issue_agent_certificate(&inner.data_dir, csr, &agent.id, 90) {
            Ok(certificate) => {
                inner
                    .store
                    .set_agent_certificate(
                        &agent.id,
                        &certificate.cert_pem,
                        &certificate.serial,
                        &certificate.expires_at,
                    )
                    .map_err(|error| internal(&error))?;
                certificate_issued = true;
                audit_optional(
                    &mut inner,
                    "agent.certificate_issued",
                    Decision::Allow,
                    Some("enrollment"),
                    Some(format!("agent:{}", agent.id)),
                )?;
            }
            Err(error) => {
                audit_optional(
                    &mut inner,
                    "agent.certificate_issued",
                    Decision::Deny,
                    Some("invalid_csr"),
                    Some(format!("agent:{}", agent.id)),
                )?;
                eprintln!("agent certificate not issued: {error}");
            }
        }
    }
    let mut access_created = 0u32;
    for group_id in &request.agent_group_ids {
        inner
            .store
            .add_agent_to_agent_group(group_id, &agent.id)
            .map_err(|error| match error {
                StoreError::NotFound => api_error(StatusCode::NOT_FOUND, "agent group not found"),
                other => internal(&other),
            })?;
    }
    let mut affected_group_ids = request.group_ids.clone();
    if !request.agent_group_ids.is_empty() {
        for group in inner
            .store
            .list_groups()
            .map_err(|error| internal(&error))?
        {
            if group
                .agent_group_ids
                .iter()
                .any(|id| request.agent_group_ids.contains(id))
            {
                affected_group_ids.push(group.id);
            }
        }
    }
    affected_group_ids.sort();
    affected_group_ids.dedup();
    if let Some(vault) = inner.vault.as_ref() {
        for group_id in &affected_group_ids {
            if let Ok(group) = inner.store.get_group(group_id) {
                for item_hex in &group.item_ids {
                    let Ok(item_id) = ItemId::from_hex(item_hex) else {
                        continue;
                    };
                    if inner
                        .store
                        .policy_for(vault, &agent.id, &item_id)
                        .map_err(|error| internal(&error))?
                        .is_none()
                    {
                        inner
                            .store
                            .set_policy(vault, &agent.id, &item_id, GrantMode::Grant, false, None)
                            .map_err(|error| internal(&error))?;
                        access_created += 1;
                    }
                }
                if group.can_unlock {
                    inner
                        .store
                        .set_group_unlock(vault, group_id, true)
                        .map_err(|error| internal(&error))?;
                }
            }
        }
    }
    audit_optional(
        &mut inner,
        "agent.enrollment_approve",
        Decision::Allow,
        Some("gui"),
        Some(format!("agent:{}", agent.id)),
    )?;
    Ok(Json(json!({
        "agent": agent,
        "request_id": id,
        "agent_group_ids": request.agent_group_ids,
        "access_created": access_created,
        "certificate_issued": certificate_issued,
    }))
    .into_response())
}

async fn deny_enrollment(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    check_session(&inner, &headers, &state, true)?;
    inner.last_activity = Instant::now();
    inner
        .store
        .deny_agent_enrollment(&id)
        .map_err(|error| match error {
            StoreError::NotFound => api_error(StatusCode::NOT_FOUND, "enrollment not found"),
            other => internal(&other),
        })?;
    audit_optional(
        &mut inner,
        "agent.enrollment_deny",
        Decision::Deny,
        Some("gui"),
        Some(format!("enrollment:{id}")),
    )?;
    Ok(Json(json!({"denied": true})).into_response())
}

async fn agent_unlock_groups(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let inner = state.lock_inner();
    let agent_id = signed_agent(&state, &inner, &headers, "GET", "/agent/unlock/groups")?;
    let agent = inner
        .store
        .get_agent(&agent_id)
        .map_err(|_| api_error(StatusCode::UNAUTHORIZED, "authentication failed"))?;
    if agent.unlock_mode == AgentUnlockMode::Denied {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "agent vault unlock is denied",
        ));
    }
    let wraps = inner
        .store
        .list_agent_unlock_wraps(&agent_id)
        .map_err(|error| internal(&error))?;
    let mut rows: Vec<Value> = wraps
        .into_iter()
        .filter(|wrap| {
            inner
                .store
                .group_allows_now(&wrap.group_id)
                .unwrap_or(false)
        })
        .map(|wrap| {
            json!({
                "kind": "group",
                "group_id": wrap.group_id,
                "group_name": wrap.group_name,
                "kem_ciphertext": hex::encode(wrap.kem_ciphertext),
                "nonce": hex::encode(wrap.nonce),
                "ciphertext": hex::encode(wrap.ciphertext),
            })
        })
        .collect();
    let agent_group_wraps = inner
        .store
        .list_agent_group_unlock_wraps(&agent_id)
        .map_err(|error| internal(&error))?;
    rows.extend(agent_group_wraps.into_iter().map(|wrap| {
        json!({
            "kind": "agent_group",
            "group_id": wrap.group_id,
            "group_name": wrap.group_name,
            "kem_ciphertext": hex::encode(wrap.kem_ciphertext),
            "nonce": hex::encode(wrap.nonce),
            "ciphertext": hex::encode(wrap.ciphertext),
        })
    }));
    let direct = if agent.unlock_mode == AgentUnlockMode::Allowed {
        inner
            .store
            .agent_direct_unlock_wrap(&agent_id)
            .map_err(|error| internal(&error))?
            .map(|wrap| {
                json!({
                    "kem_ciphertext": hex::encode(wrap.kem_ciphertext),
                    "nonce": hex::encode(wrap.nonce),
                    "ciphertext": hex::encode(wrap.ciphertext),
                })
            })
    } else {
        None
    };
    Ok(Json(json!({"groups": rows, "agent": direct})).into_response())
}

async fn agent_unlock_group(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(group_id): AxumPath<String>,
) -> Result<Response, ApiError> {
    let inner = state.lock_inner();
    let path = format!("/agent/unlock/{group_id}");
    let agent_id = signed_agent(&state, &inner, &headers, "GET", &path)?;
    let wraps = inner
        .store
        .list_agent_unlock_wraps(&agent_id)
        .map_err(|error| internal(&error))?;
    let agent = inner
        .store
        .get_agent(&agent_id)
        .map_err(|_| api_error(StatusCode::UNAUTHORIZED, "authentication failed"))?;
    if agent.unlock_mode == AgentUnlockMode::Denied {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "agent vault unlock is denied",
        ));
    }
    if let Some(wrap) = wraps.into_iter().find(|wrap| wrap.group_id == group_id) {
        if !inner
            .store
            .group_allows_now(&wrap.group_id)
            .map_err(|error| internal(&error))?
        {
            return Err(api_error(
                StatusCode::FORBIDDEN,
                "unlock group is outside its season",
            ));
        }
        return Ok(Json(json!({
            "kind": "group",
            "group_id": wrap.group_id,
            "group_name": wrap.group_name,
            "kem_ciphertext": hex::encode(wrap.kem_ciphertext),
            "nonce": hex::encode(wrap.nonce),
            "ciphertext": hex::encode(wrap.ciphertext),
        }))
        .into_response());
    }
    let agent_group_wraps = inner
        .store
        .list_agent_group_unlock_wraps(&agent_id)
        .map_err(|error| internal(&error))?;
    let wrap = agent_group_wraps
        .into_iter()
        .find(|wrap| wrap.group_id == group_id)
        .ok_or_else(|| api_error(StatusCode::FORBIDDEN, "not in an unlock group"))?;
    Ok(Json(json!({
        "kind": "agent_group",
        "group_id": wrap.group_id,
        "group_name": wrap.group_name,
        "kem_ciphertext": hex::encode(wrap.kem_ciphertext),
        "nonce": hex::encode(wrap.nonce),
        "ciphertext": hex::encode(wrap.ciphertext),
    }))
    .into_response())
}

async fn agent_unlock(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<AgentUnlockRequest>,
) -> Result<Response, ApiError> {
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    let agent_id = signed_agent(&state, &inner, &headers, "POST", "/agent/unlock")?;
    let agent = inner
        .store
        .get_agent(&agent_id)
        .map_err(|_| api_error(StatusCode::UNAUTHORIZED, "authentication failed"))?;
    if agent.unlock_mode == AgentUnlockMode::Denied {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "agent vault unlock is denied",
        ));
    }

    let (vault, audit_target, response) = if let Some(agent_key_hex) = request.agent_key {
        if agent.unlock_mode != AgentUnlockMode::Allowed {
            return Err(api_error(
                StatusCode::FORBIDDEN,
                "agent direct unlock is not enabled",
            ));
        }
        let agent_key = hex::decode(&agent_key_hex)
            .map_err(|_| api_error(StatusCode::BAD_REQUEST, "invalid agent key"))?;
        if agent_key.len() != lotus_core::aead::KEY_LEN {
            return Err(api_error(StatusCode::BAD_REQUEST, "invalid agent key"));
        }
        if inner
            .store
            .agent_direct_unlock_wrap(&agent_id)
            .map_err(|error| internal(&error))?
            .is_none()
        {
            return Err(api_error(
                StatusCode::FORBIDDEN,
                "agent has no direct unlock wrap",
            ));
        }
        let vault = inner
            .store
            .open_agent_vault(&agent_id, &agent_key)
            .map_err(|_| api_error(StatusCode::FORBIDDEN, "invalid agent key"))?;
        (
            vault,
            format!("agent:{agent_id}"),
            json!({"unlocked": true, "agent_id": agent_id.clone()}),
        )
    } else {
        let group_id = request
            .group_id
            .as_deref()
            .ok_or_else(|| api_error(StatusCode::BAD_REQUEST, "group_id is required"))?;
        let group_key_hex = request
            .group_key
            .as_deref()
            .ok_or_else(|| api_error(StatusCode::BAD_REQUEST, "group_key is required"))?;
        let group_key = hex::decode(group_key_hex)
            .map_err(|_| api_error(StatusCode::BAD_REQUEST, "invalid group key"))?;
        if group_key.len() != lotus_core::aead::KEY_LEN {
            return Err(api_error(StatusCode::BAD_REQUEST, "invalid group key"));
        }
        let wraps = inner
            .store
            .list_agent_unlock_wraps(&agent_id)
            .map_err(|error| internal(&error))?;
        if wraps.iter().any(|wrap| wrap.group_id == group_id) {
            if !inner
                .store
                .group_allows_now(group_id)
                .map_err(|error| internal(&error))?
            {
                return Err(api_error(
                    StatusCode::FORBIDDEN,
                    "unlock group is outside its season",
                ));
            }
            let vault = inner
                .store
                .open_group_vault(group_id, &group_key)
                .map_err(|_| api_error(StatusCode::FORBIDDEN, "invalid group key"))?;
            (
                vault,
                format!("group:{group_id}"),
                json!({"unlocked": true, "kind": "group", "group_id": group_id}),
            )
        } else {
            let agent_group_wraps = inner
                .store
                .list_agent_group_unlock_wraps(&agent_id)
                .map_err(|error| internal(&error))?;
            if !agent_group_wraps
                .iter()
                .any(|wrap| wrap.group_id == group_id)
            {
                return Err(api_error(StatusCode::FORBIDDEN, "not in this unlock group"));
            }
            let vault = inner
                .store
                .open_agent_group_vault(group_id, &group_key)
                .map_err(|_| api_error(StatusCode::FORBIDDEN, "invalid group key"))?;
            (
                vault,
                format!("agentgroup:{group_id}"),
                json!({"unlocked": true, "kind": "agent_group", "group_id": group_id}),
            )
        }
    };

    let signing_key = inner
        .store
        .audit_key(&vault)
        .map_err(|error| internal(&error))?;
    if inner.audit.is_none() {
        let audit_key = inner
            .store
            .audit_key(&vault)
            .map_err(|error| internal(&error))?;
        inner.audit = Some(open_audit(&inner.data_dir, audit_key)?);
    }
    let audit = inner
        .audit
        .take()
        .ok_or_else(|| api_error(StatusCode::INTERNAL_SERVER_ERROR, "audit unavailable"))?;
    inner.audit = Some(audit);
    inner.signing_key = Some(signing_key);
    inner.vault = Some(vault);
    inner.last_activity = Instant::now();
    audit_agent(
        &mut inner,
        &agent_id,
        "vault.unlock",
        Decision::Allow,
        Some("agent_unlock"),
        Some(audit_target),
    )?;
    Ok(Json(response).into_response())
}

async fn agent_items(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    let agent_id = signed_agent(&state, &inner, &headers, "GET", "/agent/items")?;
    let rows = {
        let vault = inner
            .vault
            .as_ref()
            .ok_or_else(|| api_error(StatusCode::LOCKED, "locked"))?;
        let policies = inner
            .store
            .list_policies(vault)
            .map_err(|error| internal(&error))?;
        let items = inner.store.list_items().map_err(|error| internal(&error))?;
        let mut rows = Vec::new();
        let mut seen = std::collections::HashSet::new();
        let denied: std::collections::HashSet<String> = policies
            .iter()
            .filter(|policy| policy.agent_id == agent_id && policy.mode == GrantMode::Deny)
            .map(|policy| policy.item_id.clone())
            .collect();
        for policy in policies
            .iter()
            .filter(|policy| policy.agent_id == agent_id && policy.mode != GrantMode::Deny)
        {
            let Ok(id) = ItemId::from_hex(&policy.item_id) else {
                continue;
            };
            if !seen.insert(id.to_hex()) {
                continue;
            }
            let Some(item) = items.iter().find(|item| item.id == id) else {
                continue;
            };
            if !inner
                .store
                .group_schedule_allows(&agent_id, &id)
                .map_err(|error| internal(&error))?
            {
                continue;
            }
            let assets = inner
                .store
                .assets_for_agent_item(&agent_id, &id)
                .map_err(|error| internal(&error))?;
            rows.push(json!({
                "id": item.id.to_hex(),
                "type": item.item_type.as_str(),
                "use_modes": item.item_type.use_modes(),
                "version": item.version,
                "created_at": item.created_at,
                "updated_at": item.updated_at,
                "mode": policy.mode.as_str(),
                "high_risk": policy.high_risk,
                "policy_version": policy.version,
                "assets": assets,
            }));
        }
        // Group membership is live: include effective group credentials that
        // have no materialized policy row yet, unless an explicit deny exists.
        for id in inner
            .store
            .agent_group_item_ids(&agent_id)
            .map_err(|error| internal(&error))?
        {
            let hex = id.to_hex();
            if seen.contains(&hex) || denied.contains(&hex) {
                continue;
            }
            let Some(item) = items.iter().find(|item| item.id == id) else {
                continue;
            };
            if !inner
                .store
                .group_schedule_allows(&agent_id, &id)
                .map_err(|error| internal(&error))?
            {
                continue;
            }
            let assets = inner
                .store
                .assets_for_agent_item(&agent_id, &id)
                .map_err(|error| internal(&error))?;
            rows.push(json!({
                "id": hex,
                "type": item.item_type.as_str(),
                "use_modes": item.item_type.use_modes(),
                "version": item.version,
                "created_at": item.created_at,
                "updated_at": item.updated_at,
                "mode": "grant",
                "high_risk": false,
                "policy_version": 0,
                "assets": assets,
            }));
            seen.insert(id.to_hex());
        }
        rows
    };
    audit_agent(
        &mut inner,
        &agent_id,
        "item.metadata_read",
        Decision::Allow,
        Some("agent_list"),
        None,
    )?;
    Ok(Json(json!({ "items": rows })).into_response())
}

async fn verify_audit(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    check_session(&inner, &headers, &state, true)?;
    inner.last_activity = Instant::now();
    if inner.vault.is_none() {
        return Err(api_error(StatusCode::LOCKED, "locked"));
    }
    let audit_key = {
        let vault = inner
            .vault
            .as_ref()
            .ok_or_else(|| api_error(StatusCode::LOCKED, "locked"))?;
        inner
            .store
            .audit_key(vault)
            .map_err(|error| internal(&error))?
    };
    let (head_seq, head_hash, public_key, audit_dir) = {
        let audit = inner
            .audit
            .as_ref()
            .ok_or_else(|| api_error(StatusCode::INTERNAL_SERVER_ERROR, "audit unavailable"))?;
        let (head_seq, head_hash) = audit.head();
        (
            head_seq,
            head_hash,
            audit.public_key_hex(),
            audit.dir().to_path_buf(),
        )
    };
    let mut audit = inner
        .audit
        .take()
        .ok_or_else(|| api_error(StatusCode::INTERNAL_SERVER_ERROR, "audit unavailable"))?;
    let closed = audit.close();
    drop(audit);
    let verify_dir = inner
        .data_dir
        .join(format!(".audit-verify-{}", random_token(4)));
    let _ = fs::remove_dir_all(&verify_dir);
    let build = (|| -> Result<(), ApiError> {
        fs::create_dir_all(verify_dir.join("segments")).map_err(|error| internal(&error))?;
        fs::create_dir_all(verify_dir.join("checkpoints")).map_err(|error| internal(&error))?;
        let mut segment_names = Vec::new();
        let mut checkpoint_names = Vec::new();
        for (directory, names) in [
            ("segments", &mut segment_names),
            ("checkpoints", &mut checkpoint_names),
        ] {
            let source = audit_dir.join(directory);
            if !source.exists() {
                continue;
            }
            for entry in fs::read_dir(source).map_err(|error| internal(&error))? {
                let entry = entry.map_err(|error| internal(&error))?;
                if !entry
                    .file_type()
                    .map_err(|error| internal(&error))?
                    .is_file()
                {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().into_owned();
                fs::copy(entry.path(), verify_dir.join(directory).join(&name))
                    .map_err(|error| internal(&error))?;
                names.push(name);
            }
            names.sort();
        }
        let public_key = json!({
            "v": 1,
            "algorithm": "ml-dsa-65",
            "public_key": public_key,
        });
        fs::write(
            verify_dir.join("pubkey.json"),
            serde_json::to_vec(&public_key).map_err(|error| internal(&error))?,
        )
        .map_err(|error| internal(&error))?;
        let manifest = json!({
            "v": 1,
            "format": "lotus-audit-bundle",
            "head_seq": head_seq,
            "head_hash": head_hash,
            "segments": segment_names,
            "checkpoints": checkpoint_names,
        });
        fs::write(
            verify_dir.join("manifest.json"),
            serde_json::to_vec(&manifest).map_err(|error| internal(&error))?,
        )
        .map_err(|error| internal(&error))?;
        Ok(())
    })();
    let report = if build.is_ok() {
        verify_bundle_with_key(&verify_dir, &audit_key)
    } else {
        Ok(lotus_core::VerifyReport {
            ok: false,
            events: 0,
            segments: 0,
            first_bad_seq: None,
            error: Some("audit export failed".to_owned()),
        })
    };
    let reopened = AuditLog::open(inner.data_dir.join("audit"), audit_key);
    let _ = fs::remove_dir_all(&verify_dir);
    match reopened {
        Ok(log) => inner.audit = Some(log),
        Err(error) => return Err(internal(&error)),
    }
    closed.map_err(|error| internal(&error))?;
    build?;
    let report = report.map_err(|error| internal(&error))?;
    audit_optional(
        &mut inner,
        "audit.verify",
        Decision::Allow,
        Some("gui"),
        Some("audit:chain".to_owned()),
    )?;
    Ok(Json(json!({
        "ok": report.ok,
        "events": report.events,
        "segments": report.segments,
        "first_bad_seq": report.first_bad_seq,
        "error": report.error,
    }))
    .into_response())
}

#[derive(Deserialize)]
struct EventsQuery {
    limit: Option<usize>,
    before: Option<u64>,
}

async fn agent_events(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<EventsQuery>,
) -> Result<Response, ApiError> {
    let inner = state.lock_inner();
    let agent_id = signed_agent(&state, &inner, &headers, "GET", "/agent/events")?;
    if inner.vault.is_none() {
        return Err(api_error(StatusCode::LOCKED, "locked"));
    }
    let events_snapshot = inner
        .audit
        .as_ref()
        .ok_or_else(|| api_error(StatusCode::LOCKED, "locked"))?
        .read_events()
        .map_err(|error| internal(&error))?;
    drop(inner);

    let limit = query.limit.unwrap_or(50).clamp(1, 200);
    let actor = format!("agent:{agent_id}");
    let mut events: VecDeque<Value> = VecDeque::new();
    for event in events_snapshot {
        if event.actor_id != actor {
            continue;
        }
        let value = json!({
            "seq": event.seq,
            "ts": event.ts,
            "actor": event.actor_id,
            "action": event.action,
            "target": event.target,
            "decision": event.decision,
            "reason": event.reason,
            "grant_id": event.grant_id,
        });
        events.push_back(value);
        if events.len() > limit {
            events.pop_front();
        }
    }
    Ok(Json(json!({ "events": events })).into_response())
}

fn scrub_proposal_secret(inner: &Inner, id: &str) -> Result<(), String> {
    let vault = inner.vault.as_ref().ok_or_else(|| "locked".to_owned())?;
    let proposal = inner
        .store
        .get_proposal(vault, id)
        .map_err(|error| format!("proposal: {error}"))?;
    let document = proposals::parse_document(&proposal)?;
    let payload = proposals::encode_document(&proposals::redact_secret(&document))?;
    inner
        .store
        .replace_proposal_payload(vault, id, &payload)
        .map_err(|error| format!("proposal scrub: {error}"))
}

fn proposal_json(inner: &Inner, vault: &VaultKey, proposal: &lotus_core::Proposal) -> Value {
    let document = proposals::parse_document(proposal);
    let (title, change) = match &document {
        Ok(document) => (document.title.clone(), Some(&document.change)),
        Err(_) => ("Invalid proposal".to_owned(), None),
    };
    let (current, proposed, changes, target_error) = match change {
        Some(change) => match proposals::current_and_proposed(&inner.store, vault, change) {
            Ok((current, proposed)) => {
                let changes = proposals::diff(&current, &proposed);
                (current, proposed, changes, Value::Null)
            }
            Err(error) => (Value::Null, Value::Null, Vec::new(), json!(error)),
        },
        None => (
            Value::Null,
            Value::Null,
            Vec::new(),
            json!("invalid proposal"),
        ),
    };
    json!({
        "id": proposal.id,
        "agent_id": proposal.agent_id,
        "agent_name": inner.store.get_agent(&proposal.agent_id).ok().map(|agent| agent.name),
        "kind": proposal.kind,
        "category": change.map(proposals::change_category),
        "title": title,
        "status": proposal.status,
        "created_at": proposal.created_at,
        "updated_at": proposal.updated_at,
        "decided_at": proposal.decided_at,
        "decided_by": proposal.decided_by,
        "applied_at": proposal.applied_at,
        "error": proposal.error,
        "current": current,
        "proposed": proposed,
        "changes": changes,
        "target_error": target_error,
        "secret_payload": match change {
            Some(proposals::ProposalChange::CredentialCreate { credential }) => credential.secret.is_some(),
            Some(proposals::ProposalChange::CredentialUpdate { changes, .. }) => changes.secret.is_some(),
            _ => false,
        },
    })
}

async fn agent_create_proposal(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(signed): Json<SignedProposalRequest>,
) -> Result<Response, ApiError> {
    let mut inner = state.lock_inner();
    let inner = &mut *inner;
    maybe_autolock(inner);
    let agent_id = agent_header(&headers)?;
    if agent_id != signed.request.agent_id {
        return Err(api_error(StatusCode::UNAUTHORIZED, "authentication failed"));
    }
    let agent = inner
        .store
        .get_agent(&agent_id)
        .map_err(|_| api_error(StatusCode::UNAUTHORIZED, "authentication failed"))?;
    if agent.status != AgentStatus::Active
        || !verify_agent_signature(&agent.public_key, &signed.request, &signed.signature)
    {
        return Err(api_error(StatusCode::UNAUTHORIZED, "authentication failed"));
    }
    if let Err(reason) = accept_agent_request(
        inner,
        &agent_id,
        &signed.request.nonce,
        signed.request.issued_at,
    ) {
        audit_agent(
            inner,
            &agent_id,
            "proposal.create",
            Decision::Deny,
            Some(reason),
            None,
        )?;
        return Err(api_error(StatusCode::UNAUTHORIZED, "authentication failed"));
    }
    active_agent(inner, &agent_id)?;
    if inner.vault.is_none() {
        return Err(api_error(StatusCode::LOCKED, "locked"));
    }
    let change = proposals::parse_change(&signed.request.kind, &signed.request.data)
        .map_err(|error| api_error_owned(StatusCode::BAD_REQUEST, error))?;
    proposals::validate(&change)
        .map_err(|error| api_error_owned(StatusCode::BAD_REQUEST, error))?;
    let title = signed.request.title.trim();
    let title = if title.is_empty() {
        format!(
            "{} proposal",
            proposals::change_kind(&change).replace('.', " ")
        )
    } else if title.len() > 160 {
        return Err(api_error(StatusCode::BAD_REQUEST, "title is too long"));
    } else {
        title.to_owned()
    };
    let document = proposals::ProposalDocument { title, change };
    let payload = proposals::encode_document(&document).map_err(|error| internal(&error))?;
    let proposal = {
        let vault = inner
            .vault
            .as_ref()
            .ok_or_else(|| api_error(StatusCode::LOCKED, "locked"))?;
        inner
            .store
            .create_proposal(
                vault,
                &agent_id,
                proposals::change_kind(&document.change),
                &payload,
            )
            .map_err(|error| internal(&error))?
    };
    audit_agent(
        inner,
        &agent_id,
        "proposal.create",
        Decision::Allow,
        Some("agent"),
        Some(format!("proposal:{}", proposal.id)),
    )?;
    let vault = inner.vault.as_ref().expect("checked");
    let body = proposal_json(inner, vault, &proposal);
    Ok((StatusCode::CREATED, Json(body)).into_response())
}

async fn agent_list_proposals(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let inner = state.lock_inner();
    let agent_id = signed_agent(&state, &inner, &headers, "GET", "/agent/proposals")?;
    if inner.vault.is_none() {
        return Err(api_error(StatusCode::LOCKED, "locked"));
    }
    let vault = inner.vault.as_ref().expect("checked");
    let proposals = inner
        .store
        .list_proposals(vault, Some(&agent_id), None)
        .map_err(|error| internal(&error))?;
    let body: Vec<Value> = proposals
        .iter()
        .map(|proposal| proposal_json(&inner, vault, proposal))
        .collect();
    Ok(Json(json!({ "proposals": body })).into_response())
}

async fn agent_get_proposal(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Result<Response, ApiError> {
    let inner = state.lock_inner();
    let path = format!("/agent/proposals/{id}");
    let agent_id = signed_agent(&state, &inner, &headers, "GET", &path)?;
    if inner.vault.is_none() {
        return Err(api_error(StatusCode::LOCKED, "locked"));
    }
    let vault = inner.vault.as_ref().expect("checked");
    let proposal = inner
        .store
        .get_proposal(vault, &id)
        .map_err(|_| api_error(StatusCode::NOT_FOUND, "proposal not found"))?;
    if proposal.agent_id != agent_id {
        return Err(api_error(StatusCode::NOT_FOUND, "proposal not found"));
    }
    Ok(Json(proposal_json(&inner, vault, &proposal)).into_response())
}

async fn agent_withdraw_proposal(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Result<Response, ApiError> {
    let mut inner = state.lock_inner();
    let inner = &mut *inner;
    maybe_autolock(inner);
    let path = format!("/agent/proposals/{id}/withdraw");
    let agent_id = signed_agent(&state, inner, &headers, "POST", &path)?;
    if inner.vault.is_none() {
        return Err(api_error(StatusCode::LOCKED, "locked"));
    }
    let proposal = {
        let vault = inner.vault.as_ref().expect("checked");
        inner
            .store
            .withdraw_proposal(vault, &id, &agent_id)
            .map_err(|_| api_error(StatusCode::NOT_FOUND, "proposal not found"))?
    };
    audit_agent(
        inner,
        &agent_id,
        "proposal.withdraw",
        Decision::Allow,
        Some("agent"),
        Some(format!("proposal:{}", proposal.id)),
    )?;
    scrub_proposal_secret(inner, &proposal.id).map_err(|error| internal(&error))?;
    let vault = inner.vault.as_ref().expect("checked");
    let proposal = inner
        .store
        .get_proposal(vault, &proposal.id)
        .map_err(|error| internal(&error))?;
    Ok(Json(proposal_json(inner, vault, &proposal)).into_response())
}

async fn list_proposals(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let inner = state.lock_inner();
    check_session(&inner, &headers, &state, false)?;
    if inner.vault.is_none() {
        return Err(api_error(StatusCode::LOCKED, "locked"));
    }
    let vault = inner.vault.as_ref().expect("checked");
    let proposals = inner
        .store
        .list_proposals(vault, None, None)
        .map_err(|error| internal(&error))?;
    let pending = proposals
        .iter()
        .filter(|proposal| proposal.status == ProposalStatus::Pending)
        .count();
    let body: Vec<Value> = proposals
        .iter()
        .map(|proposal| proposal_json(&inner, vault, proposal))
        .collect();
    Ok(Json(json!({ "proposals": body, "pending": pending })).into_response())
}

async fn pending_proposal_count(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let inner = state.lock_inner();
    check_session(&inner, &headers, &state, false)?;
    if inner.vault.is_none() {
        return Err(api_error(StatusCode::LOCKED, "locked"));
    }
    let pending = inner
        .store
        .count_proposals(ProposalStatus::Pending)
        .map_err(|error| internal(&error))?;
    Ok(Json(json!({ "pending": pending })).into_response())
}

async fn get_proposal(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Result<Response, ApiError> {
    let inner = state.lock_inner();
    check_session(&inner, &headers, &state, false)?;
    if inner.vault.is_none() {
        return Err(api_error(StatusCode::LOCKED, "locked"));
    }
    let vault = inner.vault.as_ref().expect("checked");
    let proposal = inner
        .store
        .get_proposal(vault, &id)
        .map_err(|_| api_error(StatusCode::NOT_FOUND, "proposal not found"))?;
    Ok(Json(proposal_json(&inner, vault, &proposal)).into_response())
}

async fn approve_proposal(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Result<Response, ApiError> {
    let mut inner = state.lock_inner();
    let inner = &mut *inner;
    maybe_autolock(inner);
    check_session(inner, &headers, &state, true)?;
    if inner.vault.is_none() {
        return Err(api_error(StatusCode::LOCKED, "locked"));
    }
    let proposal = inner
        .store
        .get_proposal(inner.vault.as_ref().expect("checked"), &id)
        .map_err(|_| api_error(StatusCode::NOT_FOUND, "proposal not found"))?;
    if proposal.status != ProposalStatus::Pending {
        return Err(api_error(StatusCode::CONFLICT, "proposal is not pending"));
    }
    let document = proposals::parse_document(&proposal)
        .map_err(|error| api_error_owned(StatusCode::BAD_REQUEST, error))?;
    proposals::validate(&document.change)
        .map_err(|error| api_error_owned(StatusCode::BAD_REQUEST, error))?;
    if let proposals::ProposalChange::HostKeyTrust { public_key, .. } = &document.change {
        let fingerprint = proposals::host_key_fingerprint(public_key)
            .map_err(|error| api_error_owned(StatusCode::BAD_REQUEST, error))?;
        let audit_ref: String = Sha256::digest(fingerprint.as_bytes())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
            .chars()
            .take(32)
            .collect();
        audit_optional(
            inner,
            "host_key.trust",
            Decision::Allow,
            Some("human:bearer"),
            Some(format!("hostkey:{audit_ref}")),
        )?;
    }
    audit_optional(
        inner,
        "proposal.approve",
        Decision::Allow,
        Some("gui"),
        Some(format!("proposal:{id}")),
    )?;
    {
        let vault = inner.vault.as_ref().expect("checked");
        inner
            .store
            .decide_proposal(vault, &id, ProposalStatus::Approved, "human:bearer")
            .map_err(|error| internal(&error))?;
    }
    let applied_result = {
        let vault = inner.vault.as_ref().expect("checked");
        proposals::apply(&mut inner.store, vault, &document.change)
    };
    match applied_result {
        Ok(applied) => {
            inner
                .store
                .mark_proposal_applied(&id)
                .map_err(|error| internal(&error))?;
            audit_optional(
                inner,
                "proposal.apply",
                Decision::Allow,
                Some("gui"),
                Some(format!("proposal:{id}")),
            )?;
            scrub_proposal_secret(inner, &id).map_err(|error| internal(&error))?;
            let vault = inner.vault.as_ref().expect("checked");
            let applied_proposal = inner
                .store
                .get_proposal(vault, &id)
                .map_err(|error| internal(&error))?;
            let mut body = proposal_json(inner, vault, &applied_proposal);
            body["applied"] = json!({
                "target_id": applied.target_id,
                "target_label": applied.target_label,
                "detail": applied.detail,
            });
            Ok(Json(body).into_response())
        }
        Err(error) => {
            inner
                .store
                .mark_proposal_failed(&id, "apply failed")
                .map_err(|store_error| internal(&store_error))?;
            audit_optional(
                inner,
                "proposal.apply",
                Decision::Deny,
                Some("apply_failed"),
                Some(format!("proposal:{id}")),
            )?;
            Err(api_error_owned(StatusCode::UNPROCESSABLE_ENTITY, error))
        }
    }
}

async fn reject_proposal(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Result<Response, ApiError> {
    let mut inner = state.lock_inner();
    let inner = &mut *inner;
    maybe_autolock(inner);
    check_session(inner, &headers, &state, true)?;
    if inner.vault.is_none() {
        return Err(api_error(StatusCode::LOCKED, "locked"));
    }
    audit_optional(
        inner,
        "proposal.reject",
        Decision::Deny,
        Some("gui"),
        Some(format!("proposal:{id}")),
    )?;
    let vault = inner.vault.as_ref().expect("checked");
    inner
        .store
        .decide_proposal(vault, &id, ProposalStatus::Rejected, "human:bearer")
        .map_err(|_| api_error(StatusCode::NOT_FOUND, "proposal not found"))?;
    scrub_proposal_secret(inner, &id).map_err(|error| internal(&error))?;
    let proposal = inner
        .store
        .get_proposal(vault, &id)
        .map_err(|error| internal(&error))?;
    Ok(Json(proposal_json(inner, vault, &proposal)).into_response())
}

/// Archive a proposal from the admin surface. Deletion never applies a pending
/// change and never rolls back an approved one; it marks the proposal deleted
/// and keeps its scrubbed record for the GUI's Deleted section.
async fn delete_proposal(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Result<Response, ApiError> {
    let mut inner = state.lock_inner();
    let inner = &mut *inner;
    maybe_autolock(inner);
    check_session(inner, &headers, &state, true)?;
    if inner.vault.is_none() {
        return Err(api_error(StatusCode::LOCKED, "locked"));
    }
    {
        let vault = inner.vault.as_ref().expect("checked");
        inner
            .store
            .get_proposal(vault, &id)
            .map_err(|_| api_error(StatusCode::NOT_FOUND, "proposal not found"))?;
    }
    audit_optional(
        inner,
        "proposal.delete",
        Decision::Allow,
        Some("gui"),
        Some(format!("proposal:{id}")),
    )?;
    inner
        .store
        .delete_proposal(&id)
        .map_err(|error| internal(&error))?;
    scrub_proposal_secret(inner, &id).map_err(|error| internal(&error))?;
    Ok(Json(json!({ "deleted": true, "id": id })).into_response())
}

fn mcp_tool(name: &str, description: &str, signed: bool) -> Value {
    let input_schema = if signed {
        json!({
            "type": "object",
            "properties": {
                "request": { "type": "object" },
                "signature": { "type": "string" }
            },
            "required": ["request", "signature"],
            "additionalProperties": false
        })
    } else {
        json!({
            "type": "object",
            "properties": {},
            "additionalProperties": false
        })
    };
    json!({
        "name": name,
        "description": description,
        "inputSchema": input_schema
    })
}

fn mcp_tools() -> Value {
    json!([
        mcp_tool("whoami", "Return this agent's identity and status.", false),
        mcp_tool(
            "list_items",
            "List the items this agent has a non-deny policy for. Names are not returned.",
            false
        ),
        mcp_tool(
            "request_grant",
            "Request a scoped, time-bound grant. The request object and its signature are required.",
            true
        ),
        mcp_tool(
            "proxy_request",
            "Ask the daemon to attach a secret and call an authorized destination. An explicit route is used when present; otherwise the daemon builds an ephemeral route from the credential's effective asset alignment. Password credentials use form login; API tokens use a configurable header and optional prefix, defaulting to a raw Authorization header. The secret is never returned.",
            true
        ),
        mcp_tool("my_events", "List this agent's own audit events.", false),
        json!({
            "name": "propose_change",
            "description": "Stage a change for the User to review and approve. Kinds: credential.create, credential.update, asset.create, asset.update, asset_group.create, asset_group.update, environment.create, environment.update, host_key.trust. Credential proposals may include a write-only secret and a `fields` map for SNMP or Cisco settings; secrets are encrypted at rest and never returned in a diff or list. host_key.trust stages a public SSH host key and fingerprint; approval adds it to Brokered SSH known_hosts. Unknown host-key failures from ssh_exec create this proposal automatically.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "kind": { "type": "string" },
                    "title": { "type": "string" },
                    "data": { "type": "object" }
                },
                "required": ["kind", "data"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "list_proposals",
            "description": "List this agent's staged proposals and their status.",
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
        }),
        json!({
            "name": "get_proposal",
            "description": "Read one of this agent's staged proposals, including the current/proposed diff.",
            "inputSchema": {
                "type": "object",
                "properties": { "id": { "type": "string" } },
                "required": ["id"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "withdraw_proposal",
            "description": "Withdraw a pending proposal owned by this agent.",
            "inputSchema": {
                "type": "object",
                "properties": { "id": { "type": "string" } },
                "required": ["id"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "claim_seed",
            "description": "Claim this agent's one-time vault-generated seed. Store it locally; it disappears after this call.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "token": { "type": "string" }
                },
                "required": ["token"],
                "additionalProperties": false
            }
        }),
    ])
}

fn mcp_error(id: Value, code: i64, message: &str) -> Response {
    Json(json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message }
    }))
    .into_response()
}

async fn agent_mcp(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<Value>,
) -> Result<Response, ApiError> {
    let id = payload.get("id").cloned().unwrap_or(Value::Null);
    let method = payload
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if method.starts_with("notifications/") {
        return Ok(StatusCode::ACCEPTED.into_response());
    }
    if method == "ping" {
        return Ok(Json(json!({"jsonrpc": "2.0", "id": id, "result": {}})).into_response());
    }

    let agent_id = {
        let inner = state.lock_inner();
        signed_agent(&state, &inner, &headers, "POST", "/agent/mcp")?
    };

    if method == "initialize" {
        return Ok(Json(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": "2025-06-18",
                "capabilities": { "tools": {} },
                "serverInfo": { "name": "lotus", "version": lotus_core::VERSION }
            }
        }))
        .into_response());
    }
    if method == "tools/list" {
        return Ok(Json(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": { "tools": mcp_tools() }
        }))
        .into_response());
    }
    if method != "tools/call" {
        return Ok(mcp_error(id, -32601, "method not found"));
    }

    let name = payload
        .pointer("/params/name")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let arguments = payload
        .pointer("/params/arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let (http_method, path, body) = match name {
        "whoami" => (Method::GET, "/agent/whoami".to_owned(), Value::Null),
        "list_items" => (Method::GET, "/agent/items".to_owned(), Value::Null),
        "my_events" => (Method::GET, "/agent/events".to_owned(), Value::Null),
        "request_grant" => (Method::POST, "/agent/request".to_owned(), arguments),
        "proxy_request" => (Method::POST, "/agent/proxy".to_owned(), arguments),
        "claim_seed" => (Method::POST, "/agent/claim-seed".to_owned(), arguments),
        "propose_change" => (Method::POST, "/agent/proposals".to_owned(), arguments),
        "list_proposals" => (Method::GET, "/agent/proposals".to_owned(), Value::Null),
        "get_proposal" => {
            let id = arguments
                .get("id")
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty())
                .ok_or_else(|| api_error(StatusCode::BAD_REQUEST, "missing proposal id"))?;
            (Method::GET, format!("/agent/proposals/{id}"), Value::Null)
        }
        "withdraw_proposal" => {
            let id = arguments
                .get("id")
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty())
                .ok_or_else(|| api_error(StatusCode::BAD_REQUEST, "missing proposal id"))?;
            (
                Method::POST,
                format!("/agent/proposals/{id}/withdraw"),
                Value::Null,
            )
        }
        _ => return Ok(mcp_error(id, -32602, "unknown tool")),
    };

    let mut builder = Request::builder()
        .method(http_method.clone())
        .uri(path)
        .header("x-lotus-agent", &agent_id)
        .header("x-lotus-internal", state.internal_token.as_str());
    let bytes = if http_method == Method::POST {
        builder = builder.header(header::CONTENT_TYPE, "application/json");
        serde_json::to_vec(&body).map_err(|error| internal(&error))?
    } else {
        Vec::new()
    };
    let request = builder
        .body(Body::from(bytes))
        .map_err(|error| internal(&error))?;
    let response = agent_router(state.clone())
        .oneshot(request)
        .await
        .map_err(|error| internal(&error))?;
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 256 * 1024)
        .await
        .map_err(|error| internal(&error))?;
    let value: Value = serde_json::from_slice(&bytes).unwrap_or_else(|_| json!({}));
    let text = serde_json::to_string(&value).unwrap_or_else(|_| "{}".into());
    Ok(Json(json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": {
            "content": [{ "type": "text", "text": text }],
            "structuredContent": value,
            "isError": !status.is_success()
        }
    }))
    .into_response())
}

async fn claim_agent_seed(
    State(state): State<AppState>,
    Json(request): Json<ClaimSeedRequest>,
) -> Result<Response, ApiError> {
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    if inner.vault.is_none() {
        return Err(api_error(StatusCode::LOCKED, "locked"));
    }
    let vault = inner
        .vault
        .as_ref()
        .ok_or_else(|| api_error(StatusCode::LOCKED, "locked"))?;
    let (agent_id, seed) = inner
        .store
        .claim_agent_seed(vault, &request.token)
        .map_err(|error| match error {
            StoreError::NotFound => {
                api_error(StatusCode::NOT_FOUND, "invalid or expired claim token")
            }
            other => internal(&other),
        })?;
    audit_optional(
        &mut inner,
        "agent.seed_claim",
        Decision::Allow,
        Some("api"),
        Some(format!("agent:{agent_id}")),
    )?;
    Ok(Json(json!({"agent_id": agent_id, "seed": seed})).into_response())
}

fn agent_header(headers: &HeaderMap) -> Result<String, ApiError> {
    headers
        .get("x-lotus-agent")
        .and_then(|value| value.to_str().ok())
        .filter(|value| !value.is_empty() && value.len() <= 64)
        .map(ToOwned::to_owned)
        .ok_or_else(|| api_error(StatusCode::UNAUTHORIZED, "authentication failed"))
}

const AGENT_AUTH_WINDOW_SECS: i64 = 60;

fn now_unix() -> Result<i64, ApiError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .map_err(|_| internal(&"clock"))
}

/// Authenticate an agent route that has no signed request body. The proof is
/// signed over the method, exact path, issue time and nonce, so a signature
/// captured on one route cannot be replayed on another. The daemon's own MCP
/// router uses a process-local token instead of a second signature because the
/// outer `/agent/mcp` request has already been authenticated.
fn signed_agent(
    state: &AppState,
    inner: &Inner,
    headers: &HeaderMap,
    method: &str,
    path: &str,
) -> Result<String, ApiError> {
    let agent_id = agent_header(headers)?;

    if let Some(token) = headers
        .get("x-lotus-internal")
        .and_then(|value| value.to_str().ok())
    {
        if constant_eq(token, state.internal_token.as_str()) {
            active_agent(inner, &agent_id)?;
            let _ = inner.store.touch_agent_seen(&agent_id);
            return Ok(agent_id);
        }
        return Err(api_error(StatusCode::UNAUTHORIZED, "authentication failed"));
    }

    let issued_at = headers
        .get("x-lotus-agent-issued-at")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<i64>().ok())
        .ok_or_else(|| api_error(StatusCode::UNAUTHORIZED, "authentication failed"))?;
    let now = now_unix()?;
    if (now - issued_at).abs() > AGENT_AUTH_WINDOW_SECS {
        return Err(api_error(StatusCode::UNAUTHORIZED, "authentication failed"));
    }

    let nonce = headers
        .get("x-lotus-agent-nonce")
        .and_then(|value| value.to_str().ok())
        .filter(|value| (8..=128).contains(&value.len()))
        .ok_or_else(|| api_error(StatusCode::UNAUTHORIZED, "authentication failed"))?;
    let signature = headers
        .get("x-lotus-agent-signature")
        .and_then(|value| value.to_str().ok())
        .ok_or_else(|| api_error(StatusCode::UNAUTHORIZED, "authentication failed"))?;

    let agent = inner
        .store
        .get_agent(&agent_id)
        .map_err(|_| api_error(StatusCode::UNAUTHORIZED, "authentication failed"))?;
    active_agent(inner, &agent_id)?;
    let proof = AgentAuthProof {
        agent_id: agent_id.clone(),
        method: method.to_owned(),
        path: path.to_owned(),
        issued_at,
        nonce: nonce.to_owned(),
    };
    if !verify_agent_signature(&agent.public_key, &proof, signature) {
        return Err(api_error(StatusCode::UNAUTHORIZED, "authentication failed"));
    }
    let _ = inner.store.touch_agent_seen(&agent_id);
    Ok(agent_id)
}

async fn agent_whoami(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let agent_id = agent_header(&headers)?;
    let inner = state.lock_inner();
    let agent = inner
        .store
        .get_agent(&agent_id)
        .map_err(|_| api_error(StatusCode::UNAUTHORIZED, "authentication failed"))?;
    if agent.status != AgentStatus::Active {
        return Err(api_error(StatusCode::FORBIDDEN, "agent revoked"));
    }
    let _ = inner.store.touch_agent_seen(&agent_id);
    Ok(Json(json!({
        "id": agent.id,
        "name": agent.name,
        "status": agent.status,
    }))
    .into_response())
}

async fn agent_request(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(signed): Json<SignedAgentRequest>,
) -> Result<Response, ApiError> {
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    if inner.vault.is_none() {
        return Err(api_error(StatusCode::LOCKED, "locked"));
    }
    let agent_id = agent_header(&headers)?;
    if agent_id != signed.request.agent_id {
        return Err(api_error(StatusCode::UNAUTHORIZED, "authentication failed"));
    }
    let agent = match inner.store.get_agent(&agent_id) {
        Ok(agent) => agent,
        Err(_) => return Err(api_error(StatusCode::UNAUTHORIZED, "authentication failed")),
    };
    if agent.status != AgentStatus::Active {
        audit_agent(
            &mut inner,
            &agent_id,
            "grant.request",
            Decision::Deny,
            Some("agent_revoked"),
            None,
        )?;
        return Err(api_error(StatusCode::FORBIDDEN, "request denied"));
    }
    if !verify_agent_signature(&agent.public_key, &signed.request, &signed.signature) {
        audit_agent(
            &mut inner,
            &agent_id,
            "auth.failure",
            Decision::Deny,
            Some("signature"),
            None,
        )?;
        return Err(api_error(StatusCode::UNAUTHORIZED, "authentication failed"));
    }
    let _ = inner.store.touch_agent_seen(&agent_id);
    if let Err(reason) = accept_agent_request(
        &mut inner,
        &agent_id,
        &signed.request.nonce,
        signed.request.issued_at,
    ) {
        audit_agent(
            &mut inner,
            &agent_id,
            "grant.request",
            Decision::Deny,
            Some(reason),
            None,
        )?;
        return Err(api_error(StatusCode::UNAUTHORIZED, "authentication failed"));
    }

    let request = signed.request;
    let item_id = ItemId::from_hex(&request.item_id)
        .map_err(|_| api_error(StatusCode::BAD_REQUEST, "bad request"))?;
    let vault = inner
        .vault
        .as_ref()
        .ok_or_else(|| api_error(StatusCode::LOCKED, "locked"))?;

    // Canary is checked before policy: any read is an incident.
    let item = match inner.store.get_item(vault, &item_id) {
        Ok(item) => item,
        Err(_) => {
            audit_agent(
                &mut inner,
                &agent_id,
                "grant.request",
                Decision::Deny,
                Some("item_not_found"),
                Some(format!("item:{}", item_id.to_hex())),
            )?;
            return Err(api_error(StatusCode::FORBIDDEN, "request denied"));
        }
    };
    if item.payload.canary {
        inner.canary_alerts = inner.canary_alerts.saturating_add(1);
        audit_agent(
            &mut inner,
            &agent_id,
            "item.reveal",
            Decision::Deny,
            Some("canary"),
            Some(format!("item:{}", item_id.to_hex())),
        )?;
        return Err(api_error(StatusCode::FORBIDDEN, "request denied"));
    }
    group_access_allowed(&inner, &agent_id, &item_id)?;

    let policy = inner
        .store
        .policy_for(vault, &agent_id, &item_id)
        .map_err(|error| internal(&error))?;
    let policy = match policy {
        Some(policy) => policy,
        None => {
            // Group membership is the access boundary: a credential that is
            // effective through an access group (including a credential-group
            // bucket) is usable without a prior apply pass. Materialize the
            // grant row now so the rest of the request path is unchanged.
            let allowed = inner
                .store
                .agent_group_item_allowed(&agent_id, &item_id)
                .map_err(|error| internal(&error))?;
            if !allowed {
                audit_agent(
                    &mut inner,
                    &agent_id,
                    "grant.request",
                    Decision::Deny,
                    Some("default_deny"),
                    Some(format!("item:{}", item_id.to_hex())),
                )?;
                return Err(api_error(StatusCode::FORBIDDEN, "request denied"));
            }
            inner
                .store
                .set_policy(vault, &agent_id, &item_id, GrantMode::Grant, false, None)
                .map_err(|error| internal(&error))?
        }
    };
    if policy.mode == GrantMode::Deny || policy.mode != request.mode {
        let dynamic_proxy = request.mode == GrantMode::Proxy
            && policy.mode == GrantMode::Grant
            && item.item_type.supports_use_mode(UseMode::Proxy)
            && inner
                .store
                .item_has_asset_alignment(&item_id)
                .map_err(|error| internal(&error))?;
        if !dynamic_proxy {
            audit_agent(
                &mut inner,
                &agent_id,
                "grant.request",
                Decision::Deny,
                Some("policy"),
                Some(format!("item:{}", item_id.to_hex())),
            )?;
            return Err(api_error(StatusCode::FORBIDDEN, "request denied"));
        }
    }
    if request.mode == GrantMode::Proxy && policy.proxy.is_none() {
        let dynamic_proxy = policy.mode == GrantMode::Grant
            && item.item_type.supports_use_mode(UseMode::Proxy)
            && inner
                .store
                .item_has_asset_alignment(&item_id)
                .map_err(|error| internal(&error))?;
        if !dynamic_proxy {
            audit_agent(
                &mut inner,
                &agent_id,
                "grant.request",
                Decision::Deny,
                Some("proxy_policy"),
                Some(format!("item:{}", item_id.to_hex())),
            )?;
            return Err(api_error(StatusCode::FORBIDDEN, "request denied"));
        }
    }
    if request.mode == GrantMode::Grant
        && !(item
            .item_type
            .use_modes()
            .iter()
            .any(|mode| matches!(mode, UseMode::SshExec | UseMode::Snmp))
            && inner
                .store
                .item_has_asset_alignment(&item_id)
                .map_err(|error| internal(&error))?)
    {
        audit_agent(
            &mut inner,
            &agent_id,
            "grant.request",
            Decision::Deny,
            Some("use_mode"),
            Some(format!("item:{}", item_id.to_hex())),
        )?;
        return Err(api_error(StatusCode::FORBIDDEN, "request denied"));
    }
    if request.ttl_s == 0 || request.ttl_s > lotus_core::agent::MAX_TTL_SECONDS {
        audit_agent(
            &mut inner,
            &agent_id,
            "grant.request",
            Decision::Deny,
            Some("ttl_bounds"),
            Some(format!("item:{}", item_id.to_hex())),
        )?;
        return Err(api_error(StatusCode::BAD_REQUEST, "bad ttl"));
    }
    if !allow_attempt(&mut inner, &agent_id) {
        audit_agent(
            &mut inner,
            &agent_id,
            "grant.request",
            Decision::Deny,
            Some("rate_limit"),
            None,
        )?;
        return Err(api_error(StatusCode::TOO_MANY_REQUESTS, "rate limited"));
    }

    let status = GrantStatus::Active;
    let request_id = format!("req:{}", random_token(8));
    let grant = build_grant(
        &inner,
        &agent_id,
        &item_id,
        request.mode,
        request.ttl_s,
        1,
        status,
        &request_id,
    )?;
    audit_agent(
        &mut inner,
        &agent_id,
        "grant.request",
        Decision::Allow,
        Some(if status == GrantStatus::Pending {
            "pending_approval"
        } else {
            "policy"
        }),
        Some(format!("item:{}", item_id.to_hex())),
    )?;
    if status == GrantStatus::Active {
        audit_agent(
            &mut inner,
            &agent_id,
            "grant.issue",
            Decision::Allow,
            Some("policy"),
            Some(format!("grant:{}", grant.id)),
        )?;
    }
    inner
        .store
        .create_grant(&grant)
        .map_err(|error| internal(&error))?;

    Ok(Json(json!({
        "grant_id": grant.id,
        "status": grant.status,
        "expires_at": grant.expires_at,
        "uses_left": grant.uses_left,
        "daemon_public_key": inner
            .signing_key
            .as_ref()
            .map(|key| key.verifying_key_hex())
            .unwrap_or_default(),
        "signature": grant.signature,
    }))
    .into_response())
}

#[derive(serde::Serialize)]
struct ExecutorRequest<'a> {
    host: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    host_key_alias: Option<&'a str>,
    port: u16,
    user: &'a str,
    command: &'a [String],
    secret: &'a str,
    auth: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    enable_password: Option<&'a str>,
    sudo: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    sudo_password: Option<&'a str>,
    timeout_s: u64,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    known_hosts_lines: Vec<String>,
}

#[derive(serde::Serialize)]
struct ScanExecutorRequest<'a> {
    kind: &'static str,
    host: &'a str,
    port: u16,
    timeout_s: u64,
}

/// The executor must not guess key versus password from the secret bytes. The
/// daemon knows the item type and passes an explicit authentication mode.
fn exec_auth_kind(item_type: ItemType) -> Option<&'static str> {
    match item_type {
        ItemType::SshKey => Some("ssh_key"),
        ItemType::Password | ItemType::Cisco => Some("password"),
        _ => None,
    }
}

#[derive(serde::Deserialize)]
struct ExecutorResponse {
    status: Option<i32>,
    stdout: String,
    stderr: String,
    error: Option<String>,
    #[serde(default)]
    host_keys: Option<Vec<ScannedHostKey>>,
}

#[derive(Debug, Clone, serde::Deserialize, serde::Serialize)]
struct ScannedHostKey {
    key_type: String,
    public_key: String,
}

struct PreparedExec {
    exec_socket: PathBuf,
    agent_id: String,
    asset_id: String,
    host: String,
    host_key_alias: Option<String>,
    allow_private: bool,
    port: u16,
    user: String,
    command: Vec<String>,
    secret: String,
    auth: &'static str,
    enable_password: Option<String>,
    sudo: bool,
    sudo_password: Option<String>,
    timeout_s: u64,
    grant_id: String,
    known_hosts_lines: Vec<String>,
}

#[axum::debug_handler]
async fn agent_exec(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(signed): Json<SignedExecRequest>,
) -> Result<Response, ApiError> {
    let prepared = prepare_agent_exec(&state, &headers, signed)?;
    let (host, host_key_alias) = if prepared.host.parse::<IpAddr>().is_ok() {
        (prepared.host.clone(), prepared.host_key_alias.clone())
    } else {
        match resolve_pinned_host(&prepared.host, prepared.port, prepared.allow_private).await {
            Ok(addresses) => {
                let address = addresses
                    .first()
                    .ok_or_else(|| api_error(StatusCode::BAD_GATEWAY, "upstream error"))?;
                (
                    address.ip().to_string(),
                    prepared
                        .host_key_alias
                        .clone()
                        .or_else(|| Some(prepared.host.clone())),
                )
            }
            Err(ResolveError::Blocked) => {
                let mut inner = state.lock_inner();
                audit_agent(
                    &mut inner,
                    &prepared.agent_id,
                    "exec.request",
                    Decision::Deny,
                    Some("dns_address"),
                    Some(format!("asset:{}", prepared.asset_id)),
                )?;
                return Err(api_error(StatusCode::FORBIDDEN, "request denied"));
            }
            Err(ResolveError::Lookup) => {
                let mut inner = state.lock_inner();
                audit_agent(
                    &mut inner,
                    &prepared.agent_id,
                    "exec.request",
                    Decision::Deny,
                    Some("dns_lookup"),
                    Some(format!("asset:{}", prepared.asset_id)),
                )?;
                return Err(api_error(StatusCode::BAD_GATEWAY, "upstream error"));
            }
        }
    };
    let executor_request = ExecutorRequest {
        host: &host,
        host_key_alias: host_key_alias.as_deref(),
        port: prepared.port,
        user: &prepared.user,
        command: &prepared.command,
        secret: &prepared.secret,
        auth: prepared.auth,
        enable_password: prepared.enable_password.as_deref(),
        sudo: prepared.sudo,
        sudo_password: prepared.sudo_password.as_deref(),
        timeout_s: prepared.timeout_s,
        known_hosts_lines: prepared.known_hosts_lines.clone(),
    };
    let response =
        call_executor(&prepared.exec_socket, &executor_request, prepared.timeout_s).await?;
    if let Some(error) = response.error {
        return Err(internal(&format!("executor: {error}")));
    }
    let mut body = json!({
        "grant_id": prepared.grant_id,
        "status": response.status,
        "stdout": response.stdout,
        "stderr": response.stderr,
    });
    if response.status == Some(255) && host_key_verification_failed(&response.stderr) {
        let scan_host = prepared
            .host_key_alias
            .clone()
            .unwrap_or_else(|| prepared.host.clone());
        body["host_key_unknown"] = json!(true);
        match scan_executor_host_keys(&prepared.exec_socket, &scan_host, prepared.port).await {
            Ok(keys) => {
                if let Some(key) = preferred_host_key(&keys) {
                    let fingerprint =
                        proposals::host_key_fingerprint(&key.public_key).unwrap_or_default();
                    body["host_key"] = json!({
                        "host": scan_host,
                        "port": prepared.port,
                        "key_type": key.key_type,
                        "fingerprint": fingerprint,
                    });
                    match stage_host_key_proposal(
                        &state,
                        &prepared.agent_id,
                        &scan_host,
                        prepared.port,
                        key,
                        &prepared.asset_id,
                    ) {
                        Ok(proposal_id) => {
                            body["proposal_id"] = json!(proposal_id);
                            body["next_step"] = json!(
                                "Ask the User to approve the host-key proposal in the Proposals tab, then retry ssh_exec."
                            );
                        }
                        Err(error) => {
                            body["proposal_error"] = json!(error);
                        }
                    }
                }
            }
            Err(error) => {
                body["host_key_scan_error"] = json!(error);
            }
        }
    }
    Ok(Json(body).into_response())
}

fn host_key_verification_failed(stderr: &str) -> bool {
    stderr.contains("Host key verification failed")
        || stderr.contains("REMOTE HOST IDENTIFICATION HAS CHANGED")
        || (stderr.contains("host key is known") && stderr.contains("No "))
}

fn preferred_host_key(keys: &[ScannedHostKey]) -> Option<&ScannedHostKey> {
    const PREFERENCE: [&str; 3] = ["ssh-ed25519", "ecdsa-sha2-nistp256", "ssh-rsa"];
    for preferred in PREFERENCE {
        if let Some(key) = keys.iter().find(|key| key.key_type == preferred) {
            return Some(key);
        }
    }
    keys.first()
}

async fn scan_executor_host_keys(
    socket: &Path,
    host: &str,
    port: u16,
) -> Result<Vec<ScannedHostKey>, String> {
    let request = ScanExecutorRequest {
        kind: "scan",
        host,
        port,
        timeout_s: 10,
    };
    let response = call_executor(socket, &request, 12)
        .await
        .map_err(|_| "executor unavailable".to_owned())?;
    if let Some(error) = response.error {
        return Err(format!("executor: {error}"));
    }
    response
        .host_keys
        .filter(|keys| !keys.is_empty())
        .ok_or_else(|| "no host keys returned".to_owned())
}

fn stage_host_key_proposal(
    state: &AppState,
    agent_id: &str,
    host: &str,
    port: u16,
    key: &ScannedHostKey,
    asset_id: &str,
) -> Result<String, String> {
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    if inner.vault.is_none() {
        return Err("vault is locked".into());
    }
    let change = proposals::ProposalChange::HostKeyTrust {
        host: host.to_owned(),
        port,
        key_type: key.key_type.clone(),
        public_key: key.public_key.clone(),
        asset_id: Some(asset_id.to_owned()),
    };
    proposals::validate(&change)?;
    let document = proposals::ProposalDocument {
        title: format!("Trust SSH host key for {host}:{port}"),
        change,
    };
    let payload = proposals::encode_document(&document)?;
    let proposal_id = {
        let vault = inner
            .vault
            .as_ref()
            .ok_or_else(|| "vault is locked".to_owned())?;
        let pending = inner
            .store
            .list_proposals(vault, Some(agent_id), Some(ProposalStatus::Pending))
            .map_err(|error| format!("proposal list: {error}"))?;
        let existing = pending.into_iter().find_map(|proposal| {
            let document = proposals::parse_document(&proposal).ok()?;
            match document.change {
                proposals::ProposalChange::HostKeyTrust {
                    host: existing_host,
                    port: existing_port,
                    key_type,
                    public_key,
                    ..
                } if existing_host.eq_ignore_ascii_case(host)
                    && existing_port == port
                    && key_type == key.key_type
                    && public_key == key.public_key =>
                {
                    Some(proposal.id)
                }
                _ => None,
            }
        });
        if let Some(id) = existing {
            return Ok(id);
        }
        let proposal = inner
            .store
            .create_proposal(vault, agent_id, "host_key.trust", &payload)
            .map_err(|error| format!("proposal create: {error}"))?;
        proposal.id
    };
    audit_agent(
        &mut inner,
        agent_id,
        "proposal.create",
        Decision::Allow,
        Some("agent"),
        Some(format!("proposal:{proposal_id}")),
    )
    .map_err(|_| "audit failed".to_owned())?;
    Ok(proposal_id)
}

#[derive(serde::Serialize)]
struct SnmpExecutorRequest<'a> {
    kind: &'static str,
    host: &'a str,
    port: u16,
    user: &'a str,
    timeout_s: u64,
    snmp: SnmpExecutorFields<'a>,
}

#[derive(serde::Serialize)]
struct SnmpExecutorFields<'a> {
    auth_protocol: &'a str,
    auth_password: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    priv_protocol: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    priv_password: Option<&'a str>,
    operation: &'a str,
    oids: &'a [String],
}

struct PreparedSnmp {
    exec_socket: PathBuf,
    agent_id: String,
    asset_id: String,
    host: String,
    port: u16,
    allow_private: bool,
    user: String,
    auth_protocol: String,
    auth_password: String,
    priv_protocol: Option<String>,
    priv_password: Option<String>,
    operation: &'static str,
    oids: Vec<String>,
    timeout_s: u64,
    grant_id: String,
}

fn snmp_auth_protocol_allowed(value: &str) -> bool {
    matches!(
        value.to_ascii_lowercase().as_str(),
        "md5" | "sha1" | "sha224" | "sha256" | "sha384" | "sha512"
    )
}

fn snmp_priv_protocol_allowed(value: &str) -> bool {
    matches!(
        value.to_ascii_lowercase().as_str(),
        "des" | "aes128" | "aes192" | "aes256"
    )
}

fn valid_snmp_oid(oid: &str) -> bool {
    let oid = oid.trim_start_matches('.');
    !oid.is_empty()
        && oid.len() <= 128
        && oid.split('.').count() >= 2
        && oid
            .split('.')
            .all(|arc| !arc.is_empty() && arc.len() <= 10 && arc.parse::<u32>().is_ok())
}

#[axum::debug_handler]
async fn agent_snmp(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(signed): Json<SignedSnmpRequest>,
) -> Result<Response, ApiError> {
    let prepared = prepare_agent_snmp(&state, &headers, signed)?;
    let host = if prepared.host.parse::<IpAddr>().is_ok() {
        prepared.host.clone()
    } else {
        match resolve_pinned_host(&prepared.host, prepared.port, prepared.allow_private).await {
            Ok(addresses) => addresses
                .first()
                .map(|address| address.ip().to_string())
                .ok_or_else(|| api_error(StatusCode::BAD_GATEWAY, "upstream error"))?,
            Err(ResolveError::Blocked) => {
                let mut inner = state.lock_inner();
                audit_agent(
                    &mut inner,
                    &prepared.agent_id,
                    "snmp.request",
                    Decision::Deny,
                    Some("dns_address"),
                    Some(format!("asset:{}", prepared.asset_id)),
                )?;
                return Err(api_error(StatusCode::FORBIDDEN, "request denied"));
            }
            Err(ResolveError::Lookup) => {
                let mut inner = state.lock_inner();
                audit_agent(
                    &mut inner,
                    &prepared.agent_id,
                    "snmp.request",
                    Decision::Deny,
                    Some("dns_lookup"),
                    Some(format!("asset:{}", prepared.asset_id)),
                )?;
                return Err(api_error(StatusCode::BAD_GATEWAY, "upstream error"));
            }
        }
    };
    let executor_request = SnmpExecutorRequest {
        kind: "snmp",
        host: &host,
        port: prepared.port,
        user: &prepared.user,
        timeout_s: prepared.timeout_s,
        snmp: SnmpExecutorFields {
            auth_protocol: &prepared.auth_protocol,
            auth_password: &prepared.auth_password,
            priv_protocol: prepared.priv_protocol.as_deref(),
            priv_password: prepared.priv_password.as_deref(),
            operation: prepared.operation,
            oids: &prepared.oids,
        },
    };
    let response =
        call_executor(&prepared.exec_socket, &executor_request, prepared.timeout_s).await?;
    if let Some(error) = response.error {
        return Err(internal(&format!("executor: {error}")));
    }
    let result: serde_json::Value = serde_json::from_str(&response.stdout)
        .unwrap_or_else(|_| serde_json::json!({ "raw": response.stdout }));
    Ok(Json(json!({
        "grant_id": prepared.grant_id,
        "status": response.status,
        "result": result,
    }))
    .into_response())
}

fn prepare_agent_snmp(
    state: &AppState,
    headers: &HeaderMap,
    signed: SignedSnmpRequest,
) -> Result<PreparedSnmp, ApiError> {
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    if inner.vault.is_none() {
        return Err(api_error(StatusCode::LOCKED, "locked"));
    }
    let agent_id = agent_header(headers)?;
    if agent_id != signed.request.agent_id {
        return Err(api_error(StatusCode::UNAUTHORIZED, "authentication failed"));
    }
    let agent = match inner.store.get_agent(&agent_id) {
        Ok(agent) => agent,
        Err(_) => return Err(api_error(StatusCode::UNAUTHORIZED, "authentication failed")),
    };
    if agent.status != AgentStatus::Active
        || !verify_agent_signature(&agent.public_key, &signed.request, &signed.signature)
    {
        audit_agent(
            &mut inner,
            &agent_id,
            "snmp.request",
            Decision::Deny,
            Some("authentication"),
            None,
        )?;
        return Err(api_error(StatusCode::UNAUTHORIZED, "authentication failed"));
    }
    active_agent(&inner, &agent_id)?;

    let request = signed.request;
    if let Err(reason) =
        accept_agent_request(&mut inner, &agent_id, &request.nonce, request.issued_at)
    {
        audit_agent(
            &mut inner,
            &agent_id,
            "snmp.request",
            Decision::Deny,
            Some(reason),
            None,
        )?;
        return Err(api_error(StatusCode::UNAUTHORIZED, "authentication failed"));
    }
    if request.timeout_s == 0 || request.timeout_s > 60 {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "timeout is out of range",
        ));
    }
    if request.grant_id.trim().is_empty() {
        return Err(api_error(StatusCode::BAD_REQUEST, "grant_id is required"));
    }
    if request.oids.is_empty() || request.oids.len() > 32 {
        return Err(api_error(StatusCode::BAD_REQUEST, "invalid OID list"));
    }
    if request.oids.iter().any(|oid| !valid_snmp_oid(oid)) {
        return Err(api_error(StatusCode::BAD_REQUEST, "invalid OID"));
    }
    let item_id = ItemId::from_hex(&request.item_id)
        .map_err(|_| api_error(StatusCode::BAD_REQUEST, "bad item id"))?;
    group_access_allowed(&inner, &agent_id, &item_id)?;
    let vault = inner
        .vault
        .as_ref()
        .ok_or_else(|| api_error(StatusCode::LOCKED, "locked"))?;
    let item = match inner.store.get_item(vault, &item_id) {
        Ok(item) => item,
        Err(_) => {
            audit_agent(
                &mut inner,
                &agent_id,
                "snmp.request",
                Decision::Deny,
                Some("item_not_found"),
                Some(format!("item:{}", item_id.to_hex())),
            )?;
            return Err(api_error(StatusCode::FORBIDDEN, "request denied"));
        }
    };
    if item.payload.canary {
        inner.canary_alerts = inner.canary_alerts.saturating_add(1);
        audit_agent(
            &mut inner,
            &agent_id,
            "item.reveal",
            Decision::Deny,
            Some("canary"),
            Some(format!("item:{}", item_id.to_hex())),
        )?;
        return Err(api_error(StatusCode::FORBIDDEN, "request denied"));
    }
    group_access_allowed(&inner, &agent_id, &item_id)?;
    if item.item_type != ItemType::Snmp {
        audit_agent(
            &mut inner,
            &agent_id,
            "snmp.request",
            Decision::Deny,
            Some("item_type"),
            Some(format!("item:{}", item_id.to_hex())),
        )?;
        return Err(api_error(StatusCode::FORBIDDEN, "request denied"));
    }
    let fields = &item.payload.fields;
    let version = fields
        .get("snmp_version")
        .map(String::as_str)
        .unwrap_or("v3");
    if version != "v3" {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "SNMP credential is not v3",
        ));
    }
    let auth_protocol = fields
        .get("snmp_auth_protocol")
        .map(|value| value.trim().to_ascii_lowercase())
        .filter(|value| !value.is_empty())
        .ok_or_else(|| api_error(StatusCode::BAD_REQUEST, "SNMP auth protocol is missing"))?;
    if !snmp_auth_protocol_allowed(&auth_protocol) {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "unsupported auth protocol",
        ));
    }
    let auth_password = fields
        .get("snmp_auth_password")
        .filter(|value| !value.is_empty())
        .cloned()
        .ok_or_else(|| api_error(StatusCode::BAD_REQUEST, "SNMP auth password is missing"))?;
    let priv_protocol = fields
        .get("snmp_priv_protocol")
        .map(|value| value.trim().to_ascii_lowercase())
        .filter(|value| !value.is_empty());
    let priv_password = fields
        .get("snmp_priv_password")
        .filter(|value| !value.is_empty())
        .cloned();
    if priv_protocol.is_some() != priv_password.is_some() {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "SNMP privacy protocol and password must both be set",
        ));
    }
    if let Some(protocol) = priv_protocol.as_deref()
        && !snmp_priv_protocol_allowed(protocol)
    {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "unsupported privacy protocol",
        ));
    }
    let Some(user) = item
        .payload
        .username
        .as_deref()
        .map(str::trim)
        .filter(|user| !user.is_empty())
    else {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "SNMP credential has no username",
        ));
    };
    let user = user.to_owned();
    let operation = match request.operation {
        SnmpOperation::Get => "get",
        SnmpOperation::Walk => "walk",
    };
    let oids: Vec<String> = request
        .oids
        .iter()
        .map(|oid| oid.trim_start_matches('.').to_owned())
        .collect();
    let asset_id = request.asset_id.trim().to_owned();
    if asset_id.is_empty() {
        return Err(api_error(StatusCode::BAD_REQUEST, "asset_id is required"));
    }
    if !inner
        .store
        .access_asset_allows(&agent_id, &item_id, &asset_id)
        .map_err(|error| internal(&error))?
    {
        audit_agent(
            &mut inner,
            &agent_id,
            "snmp.request",
            Decision::Deny,
            Some("asset"),
            Some(format!("asset:{asset_id}")),
        )?;
        return Err(api_error(StatusCode::FORBIDDEN, "request denied"));
    }
    let asset = inner
        .store
        .get_asset(&asset_id)
        .map_err(|_| api_error(StatusCode::FORBIDDEN, "request denied"))?;
    let port = if request.port == 0 { 161 } else { request.port };
    let (target, allow_private) = match asset.kind {
        AssetKind::Host => {
            let target = request.target.trim();
            if !target.is_empty() && target != asset.address {
                audit_agent(
                    &mut inner,
                    &agent_id,
                    "snmp.request",
                    Decision::Deny,
                    Some("asset_target"),
                    Some(format!("asset:{asset_id}")),
                )?;
                return Err(api_error(StatusCode::FORBIDDEN, "request denied"));
            }
            (asset.address.clone(), asset.allow_private)
        }
        AssetKind::Network => {
            let target = request.target.trim();
            if !valid_target_host(target) || !network_allows_host(&asset.address, target) {
                audit_agent(
                    &mut inner,
                    &agent_id,
                    "snmp.request",
                    Decision::Deny,
                    Some("network_target"),
                    Some(format!("asset:{asset_id}")),
                )?;
                return Err(api_error(StatusCode::FORBIDDEN, "request denied"));
            }
            (target.to_owned(), false)
        }
        AssetKind::Domain => {
            let target = if request.target.trim().is_empty() {
                asset.address.trim_end_matches('.')
            } else {
                request.target.trim().trim_end_matches('.')
            };
            if !valid_target_host(target) || !domain_scope_matches(&asset.address, target) {
                audit_agent(
                    &mut inner,
                    &agent_id,
                    "snmp.request",
                    Decision::Deny,
                    Some("domain_target"),
                    Some(format!("asset:{asset_id}")),
                )?;
                return Err(api_error(StatusCode::FORBIDDEN, "request denied"));
            }
            (target.to_owned(), asset.allow_private)
        }
        _ => {
            audit_agent(
                &mut inner,
                &agent_id,
                "snmp.request",
                Decision::Deny,
                Some("asset_kind"),
                Some(format!("asset:{asset_id}")),
            )?;
            return Err(api_error(StatusCode::FORBIDDEN, "request denied"));
        }
    };
    let grant = inner
        .store
        .get_grant(&request.grant_id)
        .map_err(|_| api_error(StatusCode::FORBIDDEN, "request denied"))?;
    if grant.agent_id != agent_id
        || grant.item_id != request.item_id
        || grant.status != GrantStatus::Active
        || grant.mode != GrantMode::Grant
    {
        audit_agent(
            &mut inner,
            &agent_id,
            "snmp.request",
            Decision::Deny,
            Some("grant_unavailable"),
            Some(format!("grant:{}", request.grant_id)),
        )?;
        return Err(api_error(StatusCode::FORBIDDEN, "request denied"));
    }
    let now = now_rfc3339().map_err(|_| internal(&"clock"))?;
    let expires = OffsetDateTime::parse(&grant.expires_at, &Rfc3339)
        .map_err(|_| internal(&"grant expiry"))?;
    let current = OffsetDateTime::parse(&now, &Rfc3339).map_err(|_| internal(&"clock"))?;
    if current >= expires || grant.uses_left == 0 {
        let _ = inner
            .store
            .set_grant_status(&grant.id, GrantStatus::Expired);
        audit_agent(
            &mut inner,
            &agent_id,
            "snmp.request",
            Decision::Deny,
            Some("expired"),
            Some(format!("grant:{}", grant.id)),
        )?;
        return Err(api_error(StatusCode::FORBIDDEN, "request denied"));
    }

    let oid_hash = Sha256::digest(format!("{operation}:{}", oids.join(",")).as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let asset_ref: String = asset_id.chars().take(12).collect();
    audit_agent(
        &mut inner,
        &agent_id,
        "snmp.request",
        Decision::Allow,
        Some("grant"),
        Some(format!(
            "asset:{asset_ref}:item:{}:oids:{oid_hash}",
            item_id.to_hex()
        )),
    )?;
    let grant = inner
        .store
        .consume_grant(&grant.id, &now)
        .map_err(|error| internal(&error))?;
    Ok(PreparedSnmp {
        exec_socket: state.exec_socket.as_ref().clone(),
        agent_id,
        asset_id,
        host: target,
        port,
        allow_private,
        user,
        auth_protocol,
        auth_password,
        priv_protocol,
        priv_password,
        operation,
        oids,
        timeout_s: request.timeout_s,
        grant_id: grant.id,
    })
}

fn valid_target_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && !host.starts_with('-')
        && host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
}

/// A domain asset is an exact name or a `*.parent` wildcard. Matching is
/// case-insensitive and ignores a trailing dot; ports and paths are free.
fn domain_scope_matches(scope: &str, host: &str) -> bool {
    let scope = scope.trim_end_matches('.').to_ascii_lowercase();
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if let Some(base) = scope.strip_prefix("*.") {
        host == base || host.ends_with(&format!(".{base}"))
    } else {
        host == scope
    }
}

/// A resolved address is usable only when it is a real unicast destination.
/// Private and ULA space stays reachable for homelab domains; loopback,
/// unspecified, link-local (including the cloud metadata address), multicast
/// and broadcast answers are never valid broker destinations.
fn address_is_private(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => {
            address.is_private()
                || (address.octets()[0] == 100 && (64..128).contains(&address.octets()[1]))
        }
        IpAddr::V6(address) => {
            if let Some(mapped) = address.to_ipv4() {
                return address_is_private(IpAddr::V4(mapped));
            }
            address.is_unique_local()
        }
    }
}

fn resolved_address_allowed(address: IpAddr, allow_private: bool) -> bool {
    let allowed = match address {
        IpAddr::V4(address) => {
            !address.is_unspecified()
                && !address.is_loopback()
                && !address.is_link_local()
                && !address.is_multicast()
                && address.octets() != [255, 255, 255, 255]
                && address.octets()[0] != 0
        }
        IpAddr::V6(address) => {
            if let Some(mapped) = address.to_ipv4() {
                return resolved_address_allowed(IpAddr::V4(mapped), allow_private);
            }
            !address.is_unspecified()
                && !address.is_loopback()
                && !address.is_multicast()
                && !address.is_unicast_link_local()
        }
    };
    allowed && (allow_private || !address_is_private(address))
}

#[derive(Debug)]
enum ResolveError {
    Lookup,
    Blocked,
}

/// Resolve once, validate every answer, and return the pinned socket
/// addresses. Rejecting the whole answer set avoids a round-robin bypass where
/// one private answer survives alongside a public one.
async fn resolve_pinned_host(
    host: &str,
    port: u16,
    allow_private: bool,
) -> Result<Vec<SocketAddr>, ResolveError> {
    let addresses = tokio::time::timeout(Duration::from_secs(5), lookup_host((host, port)))
        .await
        .map_err(|_| ResolveError::Lookup)?
        .map_err(|_| ResolveError::Lookup)?;
    let mut pinned = Vec::new();
    for address in addresses {
        if !resolved_address_allowed(address.ip(), allow_private) {
            return Err(ResolveError::Blocked);
        }
        pinned.push(address);
    }
    if pinned.is_empty() {
        return Err(ResolveError::Lookup);
    }
    Ok(pinned)
}

/// An IP/subnet asset authorizes literal IP addresses inside its CIDR.
/// DNS names belong to a domain asset, which avoids a second resolution
/// between the scope check and the connection.
fn network_allows_host(network: &str, host: &str) -> bool {
    let Ok(network) = network.parse::<IpNet>() else {
        return false;
    };
    let Ok(address) = host.parse::<IpAddr>() else {
        return false;
    };
    network.contains(&address)
}

fn prepare_agent_exec(
    state: &AppState,
    headers: &HeaderMap,
    signed: SignedExecRequest,
) -> Result<PreparedExec, ApiError> {
    let mut inner = state.lock_inner();
    maybe_autolock(&mut inner);
    if inner.vault.is_none() {
        return Err(api_error(StatusCode::LOCKED, "locked"));
    }
    let agent_id = agent_header(headers)?;
    if agent_id != signed.request.agent_id {
        return Err(api_error(StatusCode::UNAUTHORIZED, "authentication failed"));
    }
    let agent = match inner.store.get_agent(&agent_id) {
        Ok(agent) => agent,
        Err(_) => return Err(api_error(StatusCode::UNAUTHORIZED, "authentication failed")),
    };
    if agent.status != AgentStatus::Active
        || !lotus_core::verify_agent_signature(
            &agent.public_key,
            &signed.request,
            &signed.signature,
        )
    {
        audit_agent(
            &mut inner,
            &agent_id,
            "exec.request",
            Decision::Deny,
            Some("authentication"),
            None,
        )?;
        return Err(api_error(StatusCode::UNAUTHORIZED, "authentication failed"));
    }
    active_agent(&inner, &agent_id)?;

    let request = signed.request;
    if let Err(reason) =
        accept_agent_request(&mut inner, &agent_id, &request.nonce, request.issued_at)
    {
        audit_agent(
            &mut inner,
            &agent_id,
            "exec.request",
            Decision::Deny,
            Some(reason),
            None,
        )?;
        return Err(api_error(StatusCode::UNAUTHORIZED, "authentication failed"));
    }
    if request.timeout_s == 0 || request.timeout_s > 300 {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "timeout is out of range",
        ));
    }
    if request.grant_id.trim().is_empty() {
        return Err(api_error(StatusCode::BAD_REQUEST, "grant_id is required"));
    }
    let item_id = ItemId::from_hex(&request.item_id)
        .map_err(|_| api_error(StatusCode::BAD_REQUEST, "bad item id"))?;
    group_access_allowed(&inner, &agent_id, &item_id)?;
    let vault = inner
        .vault
        .as_ref()
        .ok_or_else(|| api_error(StatusCode::LOCKED, "locked"))?;

    let item = match inner.store.get_item(vault, &item_id) {
        Ok(item) => item,
        Err(_) => {
            audit_agent(
                &mut inner,
                &agent_id,
                "exec.request",
                Decision::Deny,
                Some("item_not_found"),
                Some(format!("item:{}", item_id.to_hex())),
            )?;
            return Err(api_error(StatusCode::FORBIDDEN, "request denied"));
        }
    };
    if item.payload.canary {
        inner.canary_alerts = inner.canary_alerts.saturating_add(1);
        audit_agent(
            &mut inner,
            &agent_id,
            "item.reveal",
            Decision::Deny,
            Some("canary"),
            Some(format!("item:{}", item_id.to_hex())),
        )?;
        return Err(api_error(StatusCode::FORBIDDEN, "request denied"));
    }
    group_access_allowed(&inner, &agent_id, &item_id)?;
    if !matches!(
        item.item_type,
        ItemType::SshKey | ItemType::Password | ItemType::Cisco
    ) {
        audit_agent(
            &mut inner,
            &agent_id,
            "exec.request",
            Decision::Deny,
            Some("item_type"),
            Some(format!("item:{}", item_id.to_hex())),
        )?;
        return Err(api_error(StatusCode::FORBIDDEN, "request denied"));
    }
    let auth = match exec_auth_kind(item.item_type) {
        Some(auth) => auth,
        None => return Err(api_error(StatusCode::FORBIDDEN, "request denied")),
    };
    let asset_id = request.asset_id.trim().to_owned();
    if asset_id.is_empty() {
        return Err(api_error(StatusCode::BAD_REQUEST, "asset_id is required"));
    }
    if !inner
        .store
        .access_asset_allows(&agent_id, &item_id, &asset_id)
        .map_err(|error| internal(&error))?
    {
        audit_agent(
            &mut inner,
            &agent_id,
            "exec.request",
            Decision::Deny,
            Some("asset"),
            Some(format!("asset:{asset_id}")),
        )?;
        return Err(api_error(StatusCode::FORBIDDEN, "request denied"));
    }
    let asset = inner
        .store
        .get_asset(&asset_id)
        .map_err(|_| api_error(StatusCode::FORBIDDEN, "request denied"))?;
    let (target, port, host_key_alias, allow_private) = match asset.kind {
        AssetKind::Host => {
            let target = request.target.trim();
            if !target.is_empty() && target != asset.address {
                audit_agent(
                    &mut inner,
                    &agent_id,
                    "exec.request",
                    Decision::Deny,
                    Some("asset_target"),
                    Some(format!("asset:{asset_id}")),
                )?;
                return Err(api_error(StatusCode::FORBIDDEN, "request denied"));
            }
            if request.port != 0 && request.port != asset.port {
                audit_agent(
                    &mut inner,
                    &agent_id,
                    "exec.request",
                    Decision::Deny,
                    Some("asset_port"),
                    Some(format!("asset:{asset_id}")),
                )?;
                return Err(api_error(StatusCode::FORBIDDEN, "request denied"));
            }
            (asset.address.clone(), asset.port, None, asset.allow_private)
        }
        AssetKind::Network => {
            let target = request.target.trim();
            if !valid_target_host(target) || !network_allows_host(&asset.address, target) {
                audit_agent(
                    &mut inner,
                    &agent_id,
                    "exec.request",
                    Decision::Deny,
                    Some("network_target"),
                    Some(format!("asset:{asset_id}")),
                )?;
                return Err(api_error(StatusCode::FORBIDDEN, "request denied"));
            }
            let port = if request.port == 0 { 22 } else { request.port };
            (target.to_owned(), port, None, false)
        }
        AssetKind::Domain => {
            let target = if request.target.trim().is_empty() {
                asset.address.trim_end_matches('.')
            } else {
                request.target.trim().trim_end_matches('.')
            };
            if !valid_target_host(target) || !domain_scope_matches(&asset.address, target) {
                audit_agent(
                    &mut inner,
                    &agent_id,
                    "exec.request",
                    Decision::Deny,
                    Some("domain_target"),
                    Some(format!("asset:{asset_id}")),
                )?;
                return Err(api_error(StatusCode::FORBIDDEN, "request denied"));
            }
            let port = if request.port == 0 { 22 } else { request.port };
            (
                target.to_owned(),
                port,
                Some(target.to_owned()),
                asset.allow_private,
            )
        }
        _ => {
            audit_agent(
                &mut inner,
                &agent_id,
                "exec.request",
                Decision::Deny,
                Some("asset_kind"),
                Some(format!("asset:{asset_id}")),
            )?;
            return Err(api_error(StatusCode::FORBIDDEN, "request denied"));
        }
    };
    let Some(user) = item
        .payload
        .username
        .as_deref()
        .map(str::trim)
        .filter(|user| !user.is_empty())
    else {
        audit_agent(
            &mut inner,
            &agent_id,
            "exec.request",
            Decision::Deny,
            Some("username"),
            Some(format!("item:{}", item_id.to_hex())),
        )?;
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "SSH credential has no username",
        ));
    };
    let user = user.to_owned();

    let grant = inner
        .store
        .get_grant(&request.grant_id)
        .map_err(|_| api_error(StatusCode::FORBIDDEN, "request denied"))?;
    if grant.agent_id != agent_id
        || grant.item_id != request.item_id
        || grant.status != GrantStatus::Active
        || grant.mode != GrantMode::Grant
    {
        audit_agent(
            &mut inner,
            &agent_id,
            "exec.request",
            Decision::Deny,
            Some("grant_unavailable"),
            Some(format!("grant:{}", request.grant_id)),
        )?;
        return Err(api_error(StatusCode::FORBIDDEN, "request denied"));
    }
    let now = now_rfc3339().map_err(|_| internal(&"clock"))?;
    let expires = OffsetDateTime::parse(&grant.expires_at, &Rfc3339)
        .map_err(|_| internal(&"grant expiry"))?;
    let current = OffsetDateTime::parse(&now, &Rfc3339).map_err(|_| internal(&"clock"))?;
    if current >= expires || grant.uses_left == 0 {
        let _ = inner
            .store
            .set_grant_status(&grant.id, GrantStatus::Expired);
        audit_agent(
            &mut inner,
            &agent_id,
            "exec.request",
            Decision::Deny,
            Some("expired"),
            Some(format!("grant:{}", grant.id)),
        )?;
        return Err(api_error(StatusCode::FORBIDDEN, "request denied"));
    }

    let sudo = request.sudo;
    let sudo_password = if sudo {
        if !matches!(item.item_type, ItemType::Password | ItemType::SshKey) {
            audit_agent(
                &mut inner,
                &agent_id,
                "exec.request",
                Decision::Deny,
                Some("sudo_item_type"),
                Some(format!("item:{}", item_id.to_hex())),
            )?;
            return Err(api_error(StatusCode::FORBIDDEN, "request denied"));
        }
        match item
            .payload
            .fields
            .get("sudo_password")
            .filter(|value| !value.is_empty())
        {
            Some(password) => Some(password.clone()),
            None => {
                audit_agent(
                    &mut inner,
                    &agent_id,
                    "exec.request",
                    Decision::Deny,
                    Some("sudo_password"),
                    Some(format!("item:{}", item_id.to_hex())),
                )?;
                return Err(api_error(
                    StatusCode::BAD_REQUEST,
                    "sudo password is not configured for this credential",
                ));
            }
        }
    } else {
        None
    };
    let command_hash = Sha256::digest(request.command.join("\u{1f}").as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let asset_ref: String = asset_id.chars().take(12).collect();
    let sudo_suffix = if sudo { ":sudo" } else { "" };
    audit_agent(
        &mut inner,
        &agent_id,
        "exec.request",
        Decision::Allow,
        Some("grant"),
        Some(format!(
            "asset:{asset_ref}:item:{}:cmd:{command_hash}{sudo_suffix}",
            item_id.to_hex()
        )),
    )?;
    let grant = inner
        .store
        .consume_grant(&grant.id, &now)
        .map_err(|error| internal(&error))?;
    let secret = String::from_utf8(item.payload.secret)
        .map_err(|_| api_error(StatusCode::INTERNAL_SERVER_ERROR, "secret is not text"))?;
    let enable_password = if item.item_type == ItemType::Cisco {
        item.payload
            .fields
            .get("enable_password")
            .filter(|value| !value.is_empty())
            .cloned()
    } else {
        None
    };
    let known_host_key_lines = {
        let key_host = host_key_alias.as_deref().unwrap_or(&target);
        inner
            .store
            .host_keys_for(key_host, port)
            .map_err(|error| internal(&error))?
            .iter()
            .map(|key| {
                format!(
                    "{} {} {}",
                    known_hosts_host(&key.host, key.port),
                    key.key_type,
                    key.public_key
                )
            })
            .collect()
    };
    Ok(PreparedExec {
        exec_socket: state.exec_socket.as_ref().clone(),
        agent_id,
        asset_id,
        host: target,
        host_key_alias,
        allow_private,
        port,
        user,
        command: request.command,
        secret,
        auth,
        enable_password,
        sudo,
        sudo_password,
        timeout_s: request.timeout_s,
        grant_id: grant.id,
        known_hosts_lines: known_host_key_lines,
    })
}

/// OpenSSH uses `[host]:port` for a non-default port, and a bare host for 22.
fn known_hosts_host(host: &str, port: u16) -> String {
    if port == 22 {
        host.to_owned()
    } else {
        format!("[{host}]:{port}")
    }
}

async fn call_executor<T: serde::Serialize>(
    socket: &Path,
    request: &T,
    timeout_s: u64,
) -> Result<ExecutorResponse, ApiError> {
    let body = serde_json::to_vec(request).map_err(|error| internal(&error))?;
    if body.len() > 256 * 1024 {
        return Err(api_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "request too large",
        ));
    }
    let exchange = async {
        let mut stream = UnixStream::connect(socket)
            .await
            .map_err(|_| api_error(StatusCode::BAD_GATEWAY, "executor unavailable"))?;
        stream
            .write_all(&(body.len() as u32).to_be_bytes())
            .await
            .map_err(|_| api_error(StatusCode::BAD_GATEWAY, "executor write failed"))?;
        stream
            .write_all(&body)
            .await
            .map_err(|_| api_error(StatusCode::BAD_GATEWAY, "executor write failed"))?;
        let mut length = [0u8; 4];
        stream
            .read_exact(&mut length)
            .await
            .map_err(|_| api_error(StatusCode::BAD_GATEWAY, "executor read failed"))?;
        let length = u32::from_be_bytes(length) as usize;
        if length > 256 * 1024 {
            return Err(api_error(
                StatusCode::BAD_GATEWAY,
                "executor response too large",
            ));
        }
        let mut response = vec![0u8; length];
        stream
            .read_exact(&mut response)
            .await
            .map_err(|_| api_error(StatusCode::BAD_GATEWAY, "executor read failed"))?;
        serde_json::from_slice(&response)
            .map_err(|_| api_error(StatusCode::BAD_GATEWAY, "executor response invalid"))
    };
    tokio::time::timeout(Duration::from_secs(timeout_s + 5), exchange)
        .await
        .map_err(|_| api_error(StatusCode::GATEWAY_TIMEOUT, "executor timed out"))?
}

enum ProxyAuthPlan {
    Header {
        header_name: HeaderName,
        value: HeaderValue,
    },
    Basic {
        username: String,
        password: String,
    },
    Form {
        form: FormLogin,
        username: String,
        password: String,
    },
}

fn collect_cookies(headers: &reqwest::header::HeaderMap) -> Vec<(String, String)> {
    let mut cookies = Vec::new();
    for value in headers.get_all(reqwest::header::SET_COOKIE) {
        let Ok(value) = value.to_str() else {
            continue;
        };
        let Some(pair) = value.split(';').next() else {
            continue;
        };
        let Some((name, value)) = pair.split_once('=') else {
            continue;
        };
        let name = name.trim();
        if !name.is_empty() {
            cookies.push((name.to_owned(), value.trim().to_owned()));
        }
    }
    cookies
}

fn cookie_header(cookies: &[(String, String)]) -> Option<String> {
    if cookies.is_empty() {
        return None;
    }
    Some(
        cookies
            .iter()
            .map(|(name, value)| format!("{name}={value}"))
            .collect::<Vec<_>>()
            .join("; "),
    )
}

async fn form_login(
    client: &reqwest::Client,
    target: &reqwest::Url,
    form: &FormLogin,
    username: &str,
    password: &str,
) -> Result<Vec<(String, String)>, ApiError> {
    let login_url = target
        .join(&form.login_path)
        .map_err(|_| api_error(StatusCode::BAD_REQUEST, "bad login path"))?;
    if login_url.scheme() != target.scheme()
        || login_url.host_str() != target.host_str()
        || login_url.port_or_known_default() != target.port_or_known_default()
    {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "login path must stay on the same origin",
        ));
    }

    let page = client
        .get(login_url.clone())
        .send()
        .await
        .map_err(|_| api_error(StatusCode::BAD_GATEWAY, "login page unavailable"))?;
    let mut cookies = collect_cookies(page.headers());
    if !page.status().is_success() && !page.status().is_redirection() {
        return Err(api_error(StatusCode::BAD_GATEWAY, "login page failed"));
    }

    let mut fields = form.extra_fields.clone();
    fields.insert(form.username_field.clone(), username.to_owned());
    fields.insert(form.password_field.clone(), password.to_owned());
    let fields: Vec<(String, String)> = fields.into_iter().collect();
    let mut request = client.post(login_url).form(&fields);
    if let Some(cookie) = cookie_header(&cookies) {
        request = request.header(header::COOKIE, cookie);
    }
    let response = request
        .send()
        .await
        .map_err(|_| api_error(StatusCode::BAD_GATEWAY, "login request failed"))?;
    if !response.status().is_success() && !response.status().is_redirection() {
        return Err(api_error(StatusCode::BAD_GATEWAY, "login failed"));
    }
    for (name, value) in collect_cookies(response.headers()) {
        if let Some(existing) = cookies.iter_mut().find(|(key, _)| key == &name) {
            existing.1 = value;
        } else {
            cookies.push((name, value));
        }
    }
    Ok(cookies)
}

async fn agent_proxy(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(value): Json<Value>,
) -> Result<Response, ApiError> {
    let signed: SignedProxyRequest = serde_json::from_value(value)
        .map_err(|_| api_error(StatusCode::BAD_REQUEST, "bad request"))?;
    let (agent_id, grant_id, item_id, authority, allow_private, method, mut url, auth_plan, body) = {
        let mut inner = state.lock_inner();
        maybe_autolock(&mut inner);
        if inner.vault.is_none() {
            return Err(api_error(StatusCode::LOCKED, "locked"));
        }
        let agent_id = agent_header(&headers)?;
        if agent_id != signed.request.agent_id {
            return Err(api_error(StatusCode::UNAUTHORIZED, "authentication failed"));
        }
        let agent = inner
            .store
            .get_agent(&agent_id)
            .map_err(|_| api_error(StatusCode::UNAUTHORIZED, "authentication failed"))?;
        if agent.status != AgentStatus::Active
            || !verify_agent_signature(&agent.public_key, &signed.request, &signed.signature)
        {
            audit_agent(
                &mut inner,
                &agent_id,
                "proxy.request",
                Decision::Deny,
                Some("authentication"),
                None,
            )?;
            return Err(api_error(StatusCode::UNAUTHORIZED, "authentication failed"));
        }
        if let Err(reason) = accept_agent_request(
            &mut inner,
            &agent_id,
            &signed.request.nonce,
            signed.request.issued_at,
        ) {
            audit_agent(
                &mut inner,
                &agent_id,
                "proxy.request",
                Decision::Deny,
                Some(reason),
                None,
            )?;
            return Err(api_error(StatusCode::UNAUTHORIZED, "authentication failed"));
        }

        let grant = inner
            .store
            .get_grant(&signed.request.grant_id)
            .map_err(|_| api_error(StatusCode::FORBIDDEN, "request denied"))?;
        if grant.agent_id != agent_id
            || grant.status != GrantStatus::Active
            || grant.mode != GrantMode::Proxy
        {
            audit_agent(
                &mut inner,
                &agent_id,
                "proxy.request",
                Decision::Deny,
                Some("grant_unavailable"),
                Some(format!("grant:{}", signed.request.grant_id)),
            )?;
            return Err(api_error(StatusCode::FORBIDDEN, "request denied"));
        }
        let now = now_rfc3339().map_err(|_| internal(&"clock"))?;
        let expires = OffsetDateTime::parse(&grant.expires_at, &Rfc3339)
            .map_err(|_| internal(&"grant expiry"))?;
        let current = OffsetDateTime::parse(&now, &Rfc3339).map_err(|_| internal(&"clock"))?;
        if current >= expires || grant.uses_left == 0 {
            let _ = inner
                .store
                .set_grant_status(&grant.id, GrantStatus::Expired);
            audit_agent(
                &mut inner,
                &agent_id,
                "proxy.request",
                Decision::Deny,
                Some("expired"),
                Some(format!("grant:{}", grant.id)),
            )?;
            return Err(api_error(StatusCode::FORBIDDEN, "request denied"));
        }

        let item_id = ItemId::from_hex(&grant.item_id).map_err(|_| internal(&"grant item"))?;
        group_access_allowed(&inner, &agent_id, &item_id)?;
        let policy = {
            let vault = inner
                .vault
                .as_ref()
                .ok_or_else(|| api_error(StatusCode::LOCKED, "locked"))?;
            inner
                .store
                .policy_for(vault, &agent_id, &item_id)
                .map_err(|error| internal(&error))?
        };
        let explicit_proxy = policy.as_ref().and_then(|policy| policy.proxy.clone());
        if explicit_proxy.is_none()
            && policy.as_ref().map(|policy| policy.mode) != Some(GrantMode::Grant)
        {
            audit_agent(
                &mut inner,
                &agent_id,
                "proxy.deny",
                Decision::Deny,
                Some("no_proxy_policy"),
                Some(format!("item:{}", item_id.to_hex())),
            )?;
            return Err(api_error(StatusCode::FORBIDDEN, "request denied"));
        }

        let method = signed.request.method.to_uppercase();
        let url = reqwest::Url::parse(&signed.request.url)
            .map_err(|_| api_error(StatusCode::BAD_REQUEST, "bad proxy url"))?;
        if !matches!(url.scheme(), "http" | "https")
            || !url.username().is_empty()
            || url.password().is_some()
        {
            audit_agent(
                &mut inner,
                &agent_id,
                "proxy.deny",
                Decision::Deny,
                Some("url"),
                Some(format!("item:{}", item_id.to_hex())),
            )?;
            return Err(api_error(StatusCode::FORBIDDEN, "request denied"));
        }
        let proxy = match explicit_proxy {
            Some(proxy) => proxy,
            None => {
                let proxy = {
                    let vault = inner
                        .vault
                        .as_ref()
                        .ok_or_else(|| api_error(StatusCode::LOCKED, "locked"))?;
                    let item = inner
                        .store
                        .get_item(vault, &item_id)
                        .map_err(|error| internal(&error))?;
                    auto_proxy_policy(&inner.store, &agent_id, &item_id, &item, &url, &method)?
                };
                audit_agent(
                    &mut inner,
                    &agent_id,
                    "proxy.route",
                    Decision::Allow,
                    Some("auto"),
                    Some(format!("item:{}", item_id.to_hex())),
                )?;
                proxy
            }
        };
        if !proxy
            .allowed_methods
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(&method))
        {
            audit_agent(
                &mut inner,
                &agent_id,
                "proxy.deny",
                Decision::Deny,
                Some("method"),
                Some(format!("item:{}", item_id.to_hex())),
            )?;
            return Err(api_error(StatusCode::FORBIDDEN, "request denied"));
        }
        let host = url.host_str().unwrap_or_default();
        let mut allow_private = false;
        let authority = match url.port() {
            Some(port) => format!("{host}:{port}"),
            None => host.to_owned(),
        };
        if let Some(asset_id) = proxy.asset_id.as_deref() {
            if !inner
                .store
                .access_asset_allows(&agent_id, &item_id, asset_id)
                .map_err(|error| internal(&error))?
            {
                audit_agent(
                    &mut inner,
                    &agent_id,
                    "proxy.deny",
                    Decision::Deny,
                    Some("asset"),
                    Some(format!("asset:{asset_id}")),
                )?;
                return Err(api_error(StatusCode::FORBIDDEN, "request denied"));
            }
            let asset = inner
                .store
                .get_asset(asset_id)
                .map_err(|_| api_error(StatusCode::FORBIDDEN, "request denied"))?;
            allow_private = asset.allow_private;
            match asset.kind {
                AssetKind::Network => {
                    if !network_allows_host(&asset.address, host) {
                        audit_agent(
                            &mut inner,
                            &agent_id,
                            "proxy.deny",
                            Decision::Deny,
                            Some("asset_network"),
                            Some(format!("asset:{asset_id}")),
                        )?;
                        return Err(api_error(StatusCode::FORBIDDEN, "request denied"));
                    }
                }
                AssetKind::Domain => {
                    if !domain_scope_matches(&asset.address, host) {
                        audit_agent(
                            &mut inner,
                            &agent_id,
                            "proxy.deny",
                            Decision::Deny,
                            Some("asset_domain"),
                            Some(format!("asset:{asset_id}")),
                        )?;
                        return Err(api_error(StatusCode::FORBIDDEN, "request denied"));
                    }
                }
                AssetKind::Url => {
                    let base = reqwest::Url::parse(&asset.address)
                        .map_err(|_| api_error(StatusCode::FORBIDDEN, "request denied"))?;
                    if url.scheme() != base.scheme()
                        || url.host_str() != base.host_str()
                        || url.port_or_known_default() != base.port_or_known_default()
                    {
                        audit_agent(
                            &mut inner,
                            &agent_id,
                            "proxy.deny",
                            Decision::Deny,
                            Some("asset_origin"),
                            Some(format!("asset:{asset_id}")),
                        )?;
                        return Err(api_error(StatusCode::FORBIDDEN, "request denied"));
                    }
                    if !proxy_path_in_scope(base.path(), url.path()) {
                        audit_agent(
                            &mut inner,
                            &agent_id,
                            "proxy.deny",
                            Decision::Deny,
                            Some("asset_path"),
                            Some(format!("asset:{asset_id}")),
                        )?;
                        return Err(api_error(StatusCode::FORBIDDEN, "request denied"));
                    }
                }
                _ => {
                    audit_agent(
                        &mut inner,
                        &agent_id,
                        "proxy.deny",
                        Decision::Deny,
                        Some("asset_kind"),
                        Some(format!("asset:{asset_id}")),
                    )?;
                    return Err(api_error(StatusCode::FORBIDDEN, "request denied"));
                }
            }
        } else {
            if !proxy
                .allowed_hosts
                .iter()
                .any(|allowed| allowed == host || allowed == &authority)
            {
                audit_agent(
                    &mut inner,
                    &agent_id,
                    "proxy.deny",
                    Decision::Deny,
                    Some("host"),
                    Some(format!("item:{}", item_id.to_hex())),
                )?;
                return Err(api_error(StatusCode::FORBIDDEN, "request denied"));
            }
            if !proxy
                .allowed_paths
                .iter()
                .any(|allowed| url.path().starts_with(allowed))
            {
                audit_agent(
                    &mut inner,
                    &agent_id,
                    "proxy.deny",
                    Decision::Deny,
                    Some("path"),
                    Some(format!("item:{}", item_id.to_hex())),
                )?;
                return Err(api_error(StatusCode::FORBIDDEN, "request denied"));
            }
        }
        if signed
            .request
            .body
            .as_ref()
            .is_some_and(|body| body.len() > 64 * 1024)
        {
            audit_agent(
                &mut inner,
                &agent_id,
                "proxy.deny",
                Decision::Deny,
                Some("body_too_large"),
                Some(format!("item:{}", item_id.to_hex())),
            )?;
            return Err(api_error(StatusCode::PAYLOAD_TOO_LARGE, "body too large"));
        }

        let vault = inner
            .vault
            .as_ref()
            .ok_or_else(|| api_error(StatusCode::LOCKED, "locked"))?;
        let item = inner
            .store
            .get_item(vault, &item_id)
            .map_err(|error| internal(&error))?;
        let secret = String::from_utf8(item.payload.secret)
            .map_err(|_| api_error(StatusCode::INTERNAL_SERVER_ERROR, "secret is not text"))?;
        let auth_plan = match proxy.auth {
            ProxyAuth::Header => {
                let header_name = HeaderName::from_bytes(proxy.header.as_bytes())
                    .map_err(|_| internal(&"proxy header"))?;
                let value = match proxy.prefix.as_deref() {
                    Some(prefix) if !prefix.trim().is_empty() => format!("{prefix} {secret}"),
                    _ => secret,
                };
                let Some(value) = HeaderValue::from_str(&value).ok() else {
                    audit_agent(
                        &mut inner,
                        &agent_id,
                        "proxy.deny",
                        Decision::Deny,
                        Some("header"),
                        Some(format!("item:{}", item_id.to_hex())),
                    )?;
                    return Err(api_error(
                        StatusCode::FORBIDDEN,
                        "credential cannot be used as a header value",
                    ));
                };
                ProxyAuthPlan::Header { header_name, value }
            }
            ProxyAuth::Basic => {
                let Some(username) = item
                    .payload
                    .username
                    .clone()
                    .filter(|value| !value.trim().is_empty())
                else {
                    audit_agent(
                        &mut inner,
                        &agent_id,
                        "proxy.deny",
                        Decision::Deny,
                        Some("username"),
                        Some(format!("item:{}", item_id.to_hex())),
                    )?;
                    return Err(api_error(
                        StatusCode::FORBIDDEN,
                        "basic auth requires a username",
                    ));
                };
                ProxyAuthPlan::Basic {
                    username,
                    password: secret,
                }
            }
            ProxyAuth::Form => {
                let Some(username) = item
                    .payload
                    .username
                    .clone()
                    .filter(|value| !value.trim().is_empty())
                else {
                    audit_agent(
                        &mut inner,
                        &agent_id,
                        "proxy.deny",
                        Decision::Deny,
                        Some("username"),
                        Some(format!("item:{}", item_id.to_hex())),
                    )?;
                    return Err(api_error(
                        StatusCode::FORBIDDEN,
                        "form login requires a username",
                    ));
                };
                let form = proxy.form.clone().ok_or_else(|| {
                    internal(&"form login policy is missing its form configuration")
                })?;
                ProxyAuthPlan::Form {
                    form,
                    username,
                    password: secret,
                }
            }
        };

        audit_agent(
            &mut inner,
            &agent_id,
            "proxy.request",
            Decision::Allow,
            Some("grant"),
            Some(format!("grant:{}", grant.id)),
        )?;
        let grant = inner
            .store
            .consume_grant(&grant.id, &now)
            .map_err(|error| internal(&error))?;

        audit_agent(
            &mut inner,
            &agent_id,
            "proxy.allow",
            Decision::Allow,
            Some("policy"),
            Some(format!("host:{authority}")),
        )?;

        // Never hold the vault mutex across a network await.
        (
            agent_id.clone(),
            grant.id.clone(),
            item_id.to_hex(),
            authority,
            allow_private,
            method,
            url,
            auth_plan,
            signed.request.body,
        )
    };
    let raw_host = url
        .host_str()
        .ok_or_else(|| api_error(StatusCode::BAD_REQUEST, "bad url"))?;
    let host = raw_host.trim_end_matches('.').to_owned();
    if host != raw_host {
        url.set_host(Some(&host))
            .map_err(|_| api_error(StatusCode::BAD_REQUEST, "bad url"))?;
    }
    let pinned = if host.parse::<IpAddr>().is_ok() {
        None
    } else {
        let port = url
            .port_or_known_default()
            .ok_or_else(|| api_error(StatusCode::BAD_REQUEST, "bad url"))?;
        match resolve_pinned_host(&host, port, allow_private).await {
            Ok(addresses) => Some((host, addresses)),
            Err(ResolveError::Blocked) => {
                let mut inner = state.lock_inner();
                audit_agent(
                    &mut inner,
                    &agent_id,
                    "proxy.deny",
                    Decision::Deny,
                    Some("dns_address"),
                    Some(format!("item:{item_id}")),
                )?;
                return Err(api_error(StatusCode::FORBIDDEN, "request denied"));
            }
            Err(ResolveError::Lookup) => {
                let mut inner = state.lock_inner();
                audit_agent(
                    &mut inner,
                    &agent_id,
                    "proxy.upstream_error",
                    Decision::Deny,
                    Some("dns_lookup"),
                    Some(format!("item:{item_id}")),
                )?;
                return Err(api_error(StatusCode::BAD_GATEWAY, "upstream error"));
            }
        }
    };
    let mut client_builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .user_agent(format!("lotusd/{}", env!("CARGO_PKG_VERSION")));
    if let Some((host, addresses)) = pinned.as_ref() {
        client_builder = client_builder.resolve_to_addrs(host, addresses);
    }
    let client = client_builder
        .build()
        .map_err(|_| internal(&"proxy client"))?;
    let method = reqwest::Method::from_bytes(method.as_bytes())
        .map_err(|_| api_error(StatusCode::BAD_REQUEST, "bad method"))?;
    let mut request_builder = client.request(method, url.clone());
    match auth_plan {
        ProxyAuthPlan::Header { header_name, value } => {
            request_builder = request_builder.header(header_name, value);
        }
        ProxyAuthPlan::Basic { username, password } => {
            let encoded = STANDARD.encode(format!("{username}:{password}"));
            request_builder = request_builder.header(
                header::AUTHORIZATION,
                HeaderValue::from_str(&format!("Basic {encoded}"))
                    .map_err(|_| internal(&"basic auth header"))?,
            );
        }
        ProxyAuthPlan::Form {
            form,
            username,
            password,
        } => {
            let cookies = form_login(&client, &url, &form, &username, &password).await?;
            if let Some(cookie) = cookie_header(&cookies) {
                request_builder = request_builder.header(header::COOKIE, cookie);
            }
        }
    }
    if let Some(body) = body {
        request_builder = request_builder.body(body);
    }
    let response = match request_builder.send().await {
        Ok(response) => response,
        Err(error) => {
            let mut inner = state.lock_inner();
            let _ = audit_agent(
                &mut inner,
                &agent_id,
                "proxy.upstream_error",
                Decision::Deny,
                Some("upstream"),
                Some(format!("host:{authority}")),
            );
            eprintln!("proxy upstream error: {error}");
            return Err(api_error(StatusCode::BAD_GATEWAY, "upstream error"));
        }
    };
    let status = response.status().as_u16();
    let content_type = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("application/octet-stream")
        .to_owned();
    let bytes = response
        .bytes()
        .await
        .map_err(|_| api_error(StatusCode::BAD_GATEWAY, "upstream error"))?;
    if bytes.len() > 64 * 1024 {
        return Err(api_error(
            StatusCode::BAD_GATEWAY,
            "upstream response too large",
        ));
    }
    let body = String::from_utf8_lossy(&bytes).into_owned();
    Ok(Json(json!({
        "grant_id": grant_id,
        "status": status,
        "content_type": content_type,
        "body": body,
        "body_encoding": "utf8",
    }))
    .into_response())
}

#[allow(clippy::too_many_arguments)]
fn build_grant(
    inner: &Inner,
    agent_id: &str,
    item_id: &ItemId,
    mode: GrantMode,
    ttl_s: u64,
    uses_left: u32,
    status: GrantStatus,
    request_id: &str,
) -> Result<Grant, ApiError> {
    let issued_at = now_rfc3339().map_err(|_| internal(&"clock"))?;
    let issued = OffsetDateTime::parse(&issued_at, &Rfc3339).map_err(|_| internal(&"clock"))?;
    let expires_at = (issued + TimeDuration::seconds(ttl_s as i64))
        .replace_nanosecond(0)
        .ok()
        .and_then(|time| time.format(&Rfc3339).ok())
        .ok_or_else(|| internal(&"clock"))?;
    let mut grant = Grant {
        id: random_token(16),
        agent_id: agent_id.to_owned(),
        item_id: item_id.to_hex(),
        mode,
        ttl_s,
        uses_left,
        issued_at,
        expires_at,
        status,
        request_id: request_id.to_owned(),
        signature: String::new(),
    };
    let key = inner
        .signing_key
        .as_ref()
        .ok_or_else(|| internal(&"grant key"))?;
    grant.signature =
        lotus_core::agent::sign_grant(key, &grant).map_err(|_| internal(&"grant signature"))?;
    Ok(grant)
}

fn allow_attempt(inner: &mut Inner, agent_id: &str) -> bool {
    let now = Instant::now();
    let attempts = inner.attempts.entry(agent_id.to_owned()).or_default();
    attempts.retain(|instant| now.duration_since(*instant) < Duration::from_secs(60));
    if attempts.len() >= 10 {
        return false;
    }
    attempts.push(now);
    true
}

const AGENT_REQUEST_WINDOW_SECS: i64 = 60;

/// Reject a replayed or stale signed request before it can mint a grant. The
/// nonce is tracked for twice the acceptance window so a request cannot become
/// valid again simply because the clock moved.
fn accept_agent_request(
    inner: &mut Inner,
    agent_id: &str,
    nonce: &str,
    issued_at: i64,
) -> Result<(), &'static str> {
    if !(8..=128).contains(&nonce.len()) {
        return Err("nonce");
    }
    let now = now_unix().map_err(|_| "clock")?;
    if (now - issued_at).abs() > AGENT_REQUEST_WINDOW_SECS {
        return Err("stale");
    }
    let key = format!("{agent_id}:{nonce}");
    let cutoff = Duration::from_secs((AGENT_REQUEST_WINDOW_SECS * 2) as u64);
    inner.seen_nonces.retain(|_, seen| seen.elapsed() < cutoff);
    if inner.seen_nonces.contains_key(&key) {
        return Err("replay");
    }
    inner.seen_nonces.insert(key, Instant::now());
    Ok(())
}

/// Record an authentication failure before the vault has been unlocked. The
/// normal audit chain needs the vault's audit key, which is intentionally not
/// available yet, so this is a small independent hash-chained JSONL file.
fn record_preauth_failure(data_dir: &Path, reason: &str) {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;

    let path = data_dir.join("preauth.jsonl");
    let existing = fs::read_to_string(&path).unwrap_or_default();
    let seq = existing.lines().count() as u64 + 1;
    let prev_hash = existing
        .lines()
        .last()
        .and_then(|line| serde_json::from_str::<Value>(line).ok())
        .and_then(|value| value.get("hash").and_then(Value::as_str).map(str::to_owned))
        .unwrap_or_else(|| "0".repeat(64));
    let mut event = json!({
        "seq": seq,
        "ts": now_rfc3339().unwrap_or_else(|_| "unknown".into()),
        "action": "auth.failure",
        "decision": "deny",
        "reason": reason,
        "prev_hash": prev_hash,
    });
    let hash = hex::encode(Sha256::digest(lotus_core::audit::canonical_json(&event)));
    event["hash"] = json!(hash);
    let Ok(line) = serde_json::to_string(&event) else {
        eprintln!("pre-auth audit serialization failed");
        return;
    };
    let mut options = fs::OpenOptions::new();
    options.create(true).append(true).mode(0o600);
    match options.open(&path) {
        Ok(mut file) => {
            if let Err(error) = writeln!(file, "{line}").and_then(|_| file.sync_data()) {
                eprintln!("pre-auth audit write failed: {error}");
            }
        }
        Err(error) => eprintln!("pre-auth audit open failed: {error}"),
    }
}

fn audit_agent(
    inner: &mut Inner,
    agent_id: &str,
    action: &str,
    decision: Decision,
    reason: Option<&str>,
    target: Option<String>,
) -> Result<(), ApiError> {
    let Some(audit) = inner.audit.as_mut() else {
        return Ok(());
    };
    let mut event = EventInput::new(
        ActorType::Agent,
        format!("agent:{agent_id}"),
        action,
        decision,
        format!("req:{}", random_token(8)),
    )
    .source(Surface::Api, None::<String>);
    if let Some(reason) = reason {
        event = event.reason(reason);
    }
    if let Some(target) = target {
        event = event.target(target);
    }
    audit.append(event).map_err(|error| {
        eprintln!("agent audit append failed: {error}");
        api_error(StatusCode::INTERNAL_SERVER_ERROR, "audit failed")
    })?;
    Ok(())
}

fn now_rfc3339() -> Result<String, ApiError> {
    OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .ok()
        .and_then(|time| time.format(&Rfc3339).ok())
        .ok_or_else(|| internal(&"clock"))
}

fn sweep_due_agents(inner: &mut Inner) {
    if inner.vault.is_none() || inner.audit.is_none() {
        return;
    }
    let Ok(now) = now_rfc3339() else {
        return;
    };
    let Ok(due) = inner.store.agents_due_for_deletion(&now) else {
        return;
    };
    for agent_id in due {
        if inner.store.delete_agent(&agent_id).is_ok() {
            let _ = audit_optional(
                inner,
                "agent.autoprune",
                Decision::Allow,
                Some("auto"),
                Some(format!("agent:{agent_id}")),
            );
        }
    }
    let Ok(groups) = inner.store.groups_due_for_deletion(&now) else {
        return;
    };
    for group_id in groups {
        if inner.store.delete_group(&group_id).is_ok() {
            let _ = audit_optional(
                inner,
                "group.autoprune",
                Decision::Allow,
                Some("auto"),
                Some(format!("group:{group_id}")),
            );
        }
    }
}

fn check_login(headers: &HeaderMap, state: &AppState) -> Result<(), ApiError> {
    if !origin_allowed(headers, state, true) {
        return Err(api_error(StatusCode::FORBIDDEN, "origin rejected"));
    }
    let token = headers
        .get(CSRF_HEADER)
        .and_then(|value| value.to_str().ok())
        .ok_or_else(|| api_error(StatusCode::FORBIDDEN, "csrf rejected"))?;
    let expected = state.lock_inner().login_csrf.clone();
    if !constant_eq(token, &expected) {
        return Err(api_error(StatusCode::FORBIDDEN, "csrf rejected"));
    }
    Ok(())
}

fn check_session(
    inner: &Inner,
    headers: &HeaderMap,
    state: &AppState,
    require_csrf: bool,
) -> Result<(), ApiError> {
    if inner.vault.is_none() {
        return Err(api_error(StatusCode::LOCKED, "locked"));
    }
    if !origin_allowed(headers, state, require_csrf) {
        return Err(api_error(StatusCode::FORBIDDEN, "origin rejected"));
    }
    let cookie = cookie_token(headers)
        .ok_or_else(|| api_error(StatusCode::UNAUTHORIZED, "authentication required"))?;
    let session = inner
        .session
        .as_ref()
        .ok_or_else(|| api_error(StatusCode::UNAUTHORIZED, "authentication required"))?;
    if !constant_eq(&cookie, &session.token) {
        return Err(api_error(
            StatusCode::UNAUTHORIZED,
            "authentication required",
        ));
    }
    if require_csrf {
        let token = headers
            .get(CSRF_HEADER)
            .and_then(|value| value.to_str().ok())
            .ok_or_else(|| api_error(StatusCode::FORBIDDEN, "csrf rejected"))?;
        if !constant_eq(token, &session.csrf) {
            return Err(api_error(StatusCode::FORBIDDEN, "csrf rejected"));
        }
    }
    Ok(())
}

fn origin_allowed(headers: &HeaderMap, state: &AppState, required: bool) -> bool {
    let Some(origin) = headers
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok())
    else {
        return !required;
    };
    let allowed = state
        .allowed_origins
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone();
    if allowed.iter().any(|entry| entry == origin) {
        return true;
    }
    // A reverse proxy may terminate TLS on 443 or expose a different port
    // while forwarding to this listener. The host is still the vault host, so
    // accept a known host regardless of the public port.
    if let Some(origin_name) = origin_host(origin)
        && allowed
            .iter()
            .filter_map(|entry| origin_host(entry))
            .any(|known| known.eq_ignore_ascii_case(origin_name))
    {
        return true;
    }
    // A reverse proxy may add the public host name. The browser's Origin must
    // still match the authority it addressed, so a cross-site Origin stays
    // rejected while aliases and forwarded host names work.
    let authority = headers
        .get("x-forwarded-host")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(',').next())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .or_else(|| {
            headers
                .get(header::HOST)
                .and_then(|value| value.to_str().ok())
                .map(str::trim)
                .filter(|value| !value.is_empty())
        });
    let Some(authority) = authority else {
        return false;
    };
    let origin_authority = origin
        .strip_prefix("https://")
        .or_else(|| origin.strip_prefix("http://"))
        .map(|rest| rest.trim_end_matches('/'));
    let Some(origin_authority) = origin_authority else {
        return false;
    };
    if origin_authority.eq_ignore_ascii_case(authority) {
        return true;
    }
    eprintln!(
        "origin rejected: origin={origin} host={:?} forwarded={:?}",
        headers
            .get(header::HOST)
            .and_then(|value| value.to_str().ok()),
        headers
            .get("x-forwarded-host")
            .and_then(|value| value.to_str().ok())
    );
    false
}

fn origin_host(origin: &str) -> Option<&str> {
    let authority = origin
        .strip_prefix("https://")
        .or_else(|| origin.strip_prefix("http://"))?
        .split('/')
        .next()?;
    if authority.is_empty() {
        return None;
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let end = rest.find(']')?;
        return Some(&authority[..end + 2]);
    }
    Some(authority.split(':').next().unwrap_or(authority))
}

fn cookie_token(headers: &HeaderMap) -> Option<String> {
    headers
        .get(header::COOKIE)
        .and_then(|value| value.to_str().ok())?
        .split(';')
        .find_map(|part| part.trim().strip_prefix(&format!("{SESSION_COOKIE}=")))
        .map(ToOwned::to_owned)
}

fn constant_eq(left: &str, right: &str) -> bool {
    left.len() == right.len() && left.as_bytes().ct_eq(right.as_bytes()).into()
}

fn maybe_autolock(inner: &mut Inner) {
    if inner.vault.is_none() || inner.session.is_none() {
        return;
    }
    if inner.last_activity.elapsed() >= inner.idle {
        lock_now(inner, "idle");
    }
}

fn lock_now(inner: &mut Inner, reason: &str) {
    let _ = audit_optional(inner, "vault.lock", Decision::Allow, Some(reason), None);
    inner.vault = None;
    inner.session = None;
    inner.signing_key = None;
    // AuditLog owns the audit signing key. Keep it only while the vault is
    // unlocked so a locked process holds no signing key material.
    inner.audit = None;
}

fn audit_optional(
    inner: &mut Inner,
    action: &str,
    decision: Decision,
    reason: Option<&str>,
    target: Option<String>,
) -> Result<(), ApiError> {
    let Some(audit) = inner.audit.as_mut() else {
        return Ok(());
    };
    audit_event(audit, action, decision, reason, target)
}

fn audit_event(
    audit: &mut AuditLog,
    action: &str,
    decision: Decision,
    reason: Option<&str>,
    target: Option<String>,
) -> Result<(), ApiError> {
    let mut event = EventInput::new(
        ActorType::Human,
        "human:bearer",
        action,
        decision,
        format!("req:{}", random_token(8)),
    )
    .source(Surface::Gui, None::<String>);
    if let Some(reason) = reason {
        event = event.reason(reason);
    }
    if let Some(target) = target {
        event = event.target(target);
    }
    audit.append(event).map_err(|error| {
        eprintln!("audit append failed: {error}");
        api_error(StatusCode::INTERNAL_SERVER_ERROR, "audit failed")
    })?;
    Ok(())
}

fn open_audit(data_dir: &Path, key: lotus_core::AuditKey) -> Result<AuditLog, ApiError> {
    AuditLog::open(data_dir.join("audit"), key).map_err(|error| internal(&error))
}

fn random_token(bytes: usize) -> String {
    let mut buffer = vec![0u8; bytes];
    getrandom::fill(&mut buffer).expect("OS randomness");
    URL_SAFE_NO_PAD.encode(buffer)
}

fn set_session_cookie(response: &mut Response, token: &str, idle: Duration) {
    let cookie = format!(
        "{SESSION_COOKIE}={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={}",
        idle.as_secs()
    );
    if let Ok(value) = HeaderValue::from_str(&cookie) {
        response.headers_mut().insert(header::SET_COOKIE, value);
    }
}

fn clear_session_cookie(response: &mut Response) {
    let cookie = format!("{SESSION_COOKIE}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0");
    if let Ok(value) = HeaderValue::from_str(&cookie) {
        response.headers_mut().insert(header::SET_COOKIE, value);
    }
}

fn api_error(status: StatusCode, message: &'static str) -> ApiError {
    (status, Json(json!({"error": message})))
}

fn api_error_owned(status: StatusCode, message: String) -> ApiError {
    (status, Json(json!({"error": message})))
}

fn internal(error: &impl std::fmt::Display) -> ApiError {
    eprintln!("internal error: {error}");
    api_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
}

pub async fn run(config: Config) -> Result<(), String> {
    let state = AppState::new(config.clone())?;
    let app = router(state.clone());
    let listener = TcpListener::bind(config.bind)
        .await
        .map_err(|error| error.to_string())?;
    eprintln!(
        "lotusd {} listening on {} (data {})",
        env!("CARGO_PKG_VERSION"),
        listener.local_addr().map_err(|error| error.to_string())?,
        config.data_dir.display()
    );

    let auto_state = state.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(5));
        let mut last_sweep = Instant::now() - Duration::from_secs(60);
        let mut last_backup_check = Instant::now() - Duration::from_secs(60);
        loop {
            interval.tick().await;
            let check_backup = last_backup_check.elapsed() >= Duration::from_secs(60);
            {
                let mut inner = auto_state.lock_inner();
                maybe_autolock(&mut inner);
                if last_sweep.elapsed() >= Duration::from_secs(60) {
                    last_sweep = Instant::now();
                    sweep_due_agents(&mut inner);
                }
            }
            if check_backup {
                last_backup_check = Instant::now();
                maybe_schedule_backup(&auto_state);
            }
        }
    });

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let socket_path = config.agent_socket.clone();
        if let Some(parent) = socket_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .map_err(|error| format!("agent socket directory {}: {error}", parent.display()))?;
        }
        if socket_path.exists() {
            let _ = std::fs::remove_file(&socket_path);
        }
        let listener = tokio::net::UnixListener::bind(&socket_path)
            .map_err(|error| format!("agent socket {}: {error}", socket_path.display()))?;
        let _ = std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o660));
        let agent_app = agent_router(state.clone());
        tokio::spawn(async move {
            if let Err(error) = axum::serve(listener, agent_app).await {
                eprintln!("agent listener stopped: {error}");
            }
        });
    }

    let explicit_tls = config.agent_tls_bind.map(|addr| {
        (
            addr,
            config.agent_tls_cert.clone(),
            config.agent_tls_key.clone(),
        )
    });
    let saved_tls = if explicit_tls.is_none() {
        tls::load_state(&config.data_dir).filter(|state| state.enabled)
    } else {
        None
    };
    if let Some((addr, cert, key)) = explicit_tls {
        let (cert, key, generated) = match (cert, key) {
            (Some(cert), Some(key)) => (cert, key, false),
            (None, None) => {
                let (_, _, cert, key) = tls::default_paths(&config.data_dir);
                (cert, key, true)
            }
            _ => {
                return Err("agent_tls_bind requires both agent_tls_cert and agent_tls_key".into());
            }
        };
        if generated {
            tls::ensure_material(&config.data_dir, true)?;
        }
        if let Err(error) = start_tls_listener(&state, addr, &cert, &key).await {
            eprintln!("agent TLS listener failed to start: {error:?}");
        }
    } else if let Some(saved) = saved_tls {
        let addr = saved
            .bind
            .parse::<SocketAddr>()
            .map_err(|_| "bad saved TLS bind".to_owned())?;
        let material = tls::ensure_material(&config.data_dir, true)?;
        if let Err(error) =
            start_tls_listener(&state, addr, &material.cert_path, &material.key_path).await
        {
            eprintln!("agent TLS listener failed to start: {error:?}");
        }
    }

    let initial_gui = state.gui_access();
    if initial_gui.enabled {
        match start_network_gui(&state, initial_gui.bind).await {
            Ok(handle) => {
                state.lock_inner().gui_network_handle = Some(handle);
                eprintln!("network GUI listening on https://{}", initial_gui.bind);
            }
            Err(error) => eprintln!("network GUI listener failed to start: {error}"),
        }
    }

    let signal_state = state.clone();
    tokio::spawn(async move {
        let Ok(mut signal) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::user_defined1())
        else {
            return;
        };
        while signal.recv().await.is_some() {
            let mut inner = signal_state.lock_inner();
            lock_now(&mut inner, "signal");
        }
    });

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
    .map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{Body, to_bytes};
    use axum::http::{Method, Request as HttpRequest};
    use tower::ServiceExt;

    fn state_with(idle: Duration) -> (AppState, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let state = AppState::new(Config::for_test(dir.path().to_path_buf(), idle)).expect("state");
        (state, dir)
    }

    #[test]
    fn exec_auth_kind_is_explicit() {
        assert_eq!(exec_auth_kind(ItemType::SshKey), Some("ssh_key"));
        assert_eq!(exec_auth_kind(ItemType::Password), Some("password"));
        assert_eq!(exec_auth_kind(ItemType::Cisco), Some("password"));
        assert_eq!(exec_auth_kind(ItemType::Snmp), None);
        assert_eq!(exec_auth_kind(ItemType::Note), None);
    }

    #[test]
    fn item_host_is_derived_without_exposing_the_url() {
        assert_eq!(
            item_host(Some("https://service.example:7878/path")).as_deref(),
            Some("service.example")
        );
        assert_eq!(item_host(Some("github.com")).as_deref(), Some("github.com"));
        assert_eq!(item_host(Some("")), None);
        assert_eq!(item_host(None), None);
    }

    #[test]
    fn api_token_header_and_prefix_are_validated() {
        let request = |item_type: &str, header: Option<&str>, prefix: Option<&str>| ItemRequest {
            item_type: item_type.into(),
            name: "API token".into(),
            username: None,
            url: None,
            notes: None,
            secret: "token".into(),
            public_key: None,
            header: header.map(str::to_owned),
            prefix: prefix.map(str::to_owned),
            canary: None,
            fields: None,
        };

        let payload = request("token", Some("x-api-key"), Some("Token"))
            .payload()
            .expect("valid API token");
        assert_eq!(payload.header.as_deref(), Some("x-api-key"));
        assert_eq!(payload.prefix.as_deref(), Some("Token"));

        assert!(
            request("token", Some("bad header"), None)
                .payload()
                .is_err()
        );
        assert!(
            request("token", None, Some("bad\nprefix"))
                .payload()
                .is_err()
        );
        assert!(
            request("password", Some("x-api-key"), None)
                .payload()
                .is_err()
        );
    }

    #[test]
    fn proxy_asset_matching_handles_network_domain_url_and_host_assets() {
        let asset = |kind, address: &str, port| lotus_core::Asset {
            id: "asset".into(),
            name: "test asset".into(),
            kind,
            address: address.into(),
            port,
            allow_private: false,
            notes: None,
            created_at: String::new(),
            updated_at: String::new(),
        };
        let network = asset(AssetKind::Network, "10.0.0.0/8", 0);
        assert!(asset_matches_proxy_url(
            &network,
            &reqwest::Url::parse("http://10.2.3.4:8080/x").unwrap()
        ));
        assert!(!asset_matches_proxy_url(
            &network,
            &reqwest::Url::parse("http://192.0.2.1/x").unwrap()
        ));
        assert!(
            !asset_matches_proxy_url(
                &network,
                &reqwest::Url::parse("http://localhost:8080/x").unwrap()
            ),
            "a network asset must not resolve hostnames"
        );

        let domain = asset(AssetKind::Domain, "example.com", 0);
        assert!(asset_matches_proxy_url(
            &domain,
            &reqwest::Url::parse("https://example.com:8443/x").unwrap()
        ));
        assert!(!asset_matches_proxy_url(
            &domain,
            &reqwest::Url::parse("https://other.example.com/x").unwrap()
        ));

        let url = asset(AssetKind::Url, "https://example.com/v1", 0);
        assert!(asset_matches_proxy_url(
            &url,
            &reqwest::Url::parse("https://example.com/v1/items").unwrap()
        ));
        assert!(!asset_matches_proxy_url(
            &url,
            &reqwest::Url::parse("https://example.com/v10").unwrap()
        ));
        assert!(!asset_matches_proxy_url(
            &url,
            &reqwest::Url::parse("http://example.com/v1/items").unwrap()
        ));

        let host = asset(AssetKind::Host, "example.com", 7878);
        assert!(asset_matches_proxy_url(
            &host,
            &reqwest::Url::parse("http://example.com:7878/x").unwrap()
        ));
        assert!(!asset_matches_proxy_url(
            &host,
            &reqwest::Url::parse("http://example.com:8080/x").unwrap()
        ));
    }

    #[test]
    fn resolved_destinations_reject_local_metadata_and_multicast() {
        for allowed in ["192.168.2.10", "10.0.0.5", "100.64.0.1", "2606:4700::1111"] {
            assert!(
                resolved_address_allowed(allowed.parse().expect("ip"), true),
                "{allowed} should remain reachable"
            );
        }
        for blocked in [
            "127.0.0.1",
            "0.0.0.0",
            "169.254.169.254",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
            "::",
            "fe80::1",
            "ff02::1",
            "::ffff:127.0.0.1",
        ] {
            assert!(
                !resolved_address_allowed(blocked.parse().expect("ip"), true),
                "{blocked} must not be a broker destination"
            );
        }
        for private in ["192.168.2.10", "10.0.0.5", "100.64.0.1", "fd00::1"] {
            assert!(
                !resolved_address_allowed(private.parse().expect("ip"), false),
                "{private} must require allow_private"
            );
        }
        assert!(resolved_address_allowed(
            "8.8.8.8".parse().expect("ip"),
            false
        ));
    }

    #[tokio::test]
    async fn loopback_domain_resolution_is_refused() {
        let result = resolve_pinned_host("localhost", 80, false).await;
        assert!(matches!(result, Err(ResolveError::Blocked)));
        let result = resolve_pinned_host("localhost", 80, true).await;
        assert!(matches!(result, Err(ResolveError::Blocked)));
    }

    #[test]
    fn url_asset_paths_are_boundary_matched() {
        assert!(proxy_path_in_scope("/", "/anything"));
        assert!(proxy_path_in_scope("/v1", "/v1"));
        assert!(proxy_path_in_scope("/v1/", "/v1/items"));
        assert!(proxy_path_in_scope("/v1/", "/v1"));
        assert!(!proxy_path_in_scope("/v1", "/v10"));
        assert!(!proxy_path_in_scope("/v1", "/v2/items"));
    }

    #[test]
    fn network_targets_are_cidr_scoped() {
        assert!(network_allows_host("192.168.0.0/16", "192.168.2.10"));
        assert!(network_allows_host("192.168.0.0/16", "192.168.255.255"));
        assert!(network_allows_host("127.0.0.0/8", "127.0.0.1"));
        assert!(!network_allows_host("192.168.0.0/16", "radarr.home"));
        assert!(!network_allows_host("192.168.0.0/16", "10.0.0.5"));
        assert!(!network_allows_host("192.168.0.0/16", "192.168.0.0/24"));
        assert!(!network_allows_host("not-a-network", "192.168.2.10"));
        assert!(valid_target_host("radarr.home"));
        assert!(valid_target_host("192.168.2.10"));
        assert!(!valid_target_host("-oProxyCommand=bad"));
        assert!(!valid_target_host(""));
        assert!(domain_scope_matches("radarr.home", "radarr.home"));
        assert!(domain_scope_matches("*.home", "radarr.home"));
        assert!(domain_scope_matches("*.home", "home"));
        assert!(!domain_scope_matches("*.home", "radarr.example"));
        assert!(!domain_scope_matches("radarr.home", "other.home"));
    }

    #[test]
    fn backup_schedule_uses_its_timezone() {
        let after = OffsetDateTime::parse("2026-12-01T12:00:00Z", &Rfc3339).unwrap();
        let daily = lotus_core::BackupSchedule {
            frequency: BackupFrequency::Daily,
            time: "02:00".into(),
            weekday: 1,
            timezone: "America/Chicago".into(),
        };
        assert_eq!(
            next_backup_run(&daily, after).expect("daily"),
            OffsetDateTime::parse("2026-12-02T08:00:00Z", &Rfc3339).unwrap()
        );
        let weekly = lotus_core::BackupSchedule {
            frequency: BackupFrequency::Weekly,
            time: "03:00".into(),
            weekday: 1,
            timezone: "America/Chicago".into(),
        };
        assert_eq!(
            next_backup_run(&weekly, after).expect("weekly"),
            OffsetDateTime::parse("2026-12-07T09:00:00Z", &Rfc3339).unwrap()
        );
    }

    #[test]
    fn config_file_sets_the_runtime_values() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("config.toml");
        std::fs::write(
            &path,
            "data_dir = \"/srv/lotus\"\nagent_socket = \"/run/lotus/agent.sock\"\nagent_tls_bind = \"0.0.0.0:9443\"\nagent_tls_cert = \"/etc/lotus/tls/cert.pem\"\nagent_tls_key = \"/etc/lotus/tls/key.pem\"\nbind = \"127.0.0.1:9999\"\nidle_seconds = 42\nkdf_m = 1024\nkdf_t = 2\nkdf_p = 1\n",
        )
        .expect("write");
        let mut data_dir = PathBuf::from("data");
        let mut agent_socket = None;
        let mut agent_tls_bind = None;
        let mut agent_tls_cert = None;
        let mut agent_tls_key = None;
        let mut agent_mtls = false;
        let mut exec_socket = PathBuf::from("/run/lotus-exec/exec.sock");
        let mut bind: std::net::SocketAddr = "127.0.0.1:8710".parse().unwrap();
        let mut idle = Duration::from_secs(900);
        let mut kdf = KdfParams::DEFAULT;
        apply_config(
            &path,
            &mut data_dir,
            &mut agent_socket,
            &mut agent_tls_bind,
            &mut agent_tls_cert,
            &mut agent_tls_key,
            &mut agent_mtls,
            &mut exec_socket,
            &mut bind,
            &mut idle,
            &mut kdf,
        )
        .expect("config");
        assert_eq!(data_dir, PathBuf::from("/srv/lotus"));
        assert_eq!(agent_socket, Some(PathBuf::from("/run/lotus/agent.sock")));
        assert_eq!(agent_tls_bind.expect("tls bind").port(), 9443);
        assert_eq!(
            agent_tls_cert,
            Some(PathBuf::from("/etc/lotus/tls/cert.pem"))
        );
        assert_eq!(bind.port(), 9999);
        assert_eq!(idle, Duration::from_secs(42));
        assert_eq!(kdf.m_cost, 1024);
    }

    fn request(method: Method, uri: &str, body: Option<Value>) -> HttpRequest<Body> {
        let mut builder = HttpRequest::builder()
            .method(method)
            .uri(uri)
            .header(header::HOST, "localhost:8710")
            .header(header::ORIGIN, "http://localhost:8710");
        if body.is_some() {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
        }
        builder
            .body(match body {
                Some(value) => Body::from(serde_json::to_vec(&value).expect("json")),
                None => Body::empty(),
            })
            .expect("request")
    }

    fn add_header(
        mut request: HttpRequest<Body>,
        name: &'static str,
        value: impl AsRef<str>,
    ) -> HttpRequest<Body> {
        request.headers_mut().insert(
            HeaderName::from_static(name),
            HeaderValue::from_str(value.as_ref()).expect("header value"),
        );
        request
    }

    fn authed(request: HttpRequest<Body>, cookie: &str, csrf: &str) -> HttpRequest<Body> {
        add_header(add_header(request, "cookie", cookie), CSRF_HEADER, csrf)
    }

    fn with_agent_auth(
        request: HttpRequest<Body>,
        agent_id: &str,
        key: &AgentKey,
        method: &str,
        path: &str,
    ) -> HttpRequest<Body> {
        let issued_at = now_unix().expect("clock");
        let nonce = "test-agent-auth-nonce";
        let proof = AgentAuthProof {
            agent_id: agent_id.into(),
            method: method.into(),
            path: path.into(),
            issued_at,
            nonce: nonce.into(),
        };
        let signature = key.sign(&proof).expect("agent proof");
        add_header(
            add_header(
                add_header(
                    add_header(request, "x-lotus-agent-issued-at", issued_at.to_string()),
                    "x-lotus-agent-nonce",
                    nonce,
                ),
                "x-lotus-agent-signature",
                signature,
            ),
            "x-lotus-agent",
            agent_id,
        )
    }

    async fn body(response: Response) -> Value {
        let bytes = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    }

    async fn login_tokens(app: &Router) -> (String, String) {
        let status = app
            .clone()
            .oneshot(request(Method::GET, "/api/status", None))
            .await
            .expect("status");
        let status_body = body(status).await;
        let login_csrf = status_body["login_csrf"]
            .as_str()
            .expect("login token")
            .to_owned();

        let setup = add_header(
            request(
                Method::POST,
                "/api/setup",
                Some(json!({
                    "passphrase": "a sufficiently long passphrase",
                    "confirm": "a sufficiently long passphrase"
                })),
            ),
            CSRF_HEADER,
            &login_csrf,
        );
        let response = app.clone().oneshot(setup).await.expect("setup");
        assert_eq!(response.status(), StatusCode::CREATED);

        let unlock = add_header(
            request(
                Method::POST,
                "/api/unlock",
                Some(json!({"passphrase": "a sufficiently long passphrase"})),
            ),
            CSRF_HEADER,
            &login_csrf,
        );
        let response = app.clone().oneshot(unlock).await.expect("unlock");
        assert_eq!(response.status(), StatusCode::OK);
        let cookie = response
            .headers()
            .get(header::SET_COOKIE)
            .expect("cookie")
            .to_str()
            .expect("cookie text")
            .split(';')
            .next()
            .expect("cookie pair")
            .to_owned();
        let body = body(response).await;
        let csrf = body["csrf_token"].as_str().expect("csrf").to_owned();
        (cookie, csrf)
    }

    #[tokio::test]
    async fn update_checks_are_opt_in_and_persist() {
        let (state, dir) = state_with(Duration::from_secs(900));
        let app = router(state.clone());
        let (cookie, csrf) = login_tokens(&app).await;

        let response = app
            .clone()
            .oneshot(authed(
                request(Method::GET, "/api/updates", None),
                &cookie,
                &csrf,
            ))
            .await
            .expect("get updates");
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(body(response).await["enabled"], false);

        let response = app
            .clone()
            .oneshot(authed(
                request(Method::POST, "/api/updates/check", None),
                &cookie,
                &csrf,
            ))
            .await
            .expect("disabled check");
        assert_eq!(response.status(), StatusCode::FORBIDDEN);

        let response = app
            .clone()
            .oneshot(authed(
                request(Method::POST, "/api/updates", Some(json!({"enabled": true}))),
                &cookie,
                &csrf,
            ))
            .await
            .expect("enable updates");
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(body(response).await["enabled"], true);
        assert!(updater::load_settings(dir.path()).enabled);

        let response = app
            .clone()
            .oneshot(authed(
                request(
                    Method::POST,
                    "/api/updates",
                    Some(json!({"enabled": false})),
                ),
                &cookie,
                &csrf,
            ))
            .await
            .expect("disable updates");
        assert_eq!(response.status(), StatusCode::OK);
        assert!(!updater::load_settings(dir.path()).enabled);
    }

    #[tokio::test]
    async fn cisco_fields_are_encrypted_and_type_scoped() {
        let (state, _dir) = state_with(Duration::from_secs(900));
        let app = router(state.clone());
        let (cookie, csrf) = login_tokens(&app).await;

        let response = app
            .clone()
            .oneshot(authed(
                request(
                    Method::POST,
                    "/api/items",
                    Some(json!({
                        "type": "cisco",
                        "name": "Core switch",
                        "username": "netadmin",
                        "url": "core-switch.home",
                        "secret": "login-secret",
                        "fields": {
                            "enable_password": "enable-secret",
                            "snmp_version": "v2c",
                            "snmp_community": "community-secret"
                        }
                    })),
                ),
                &cookie,
                &csrf,
            ))
            .await
            .expect("create cisco item");
        assert_eq!(response.status(), StatusCode::CREATED);
        let item_id = body(response).await["id"]
            .as_str()
            .expect("item id")
            .to_owned();

        let reveal = app
            .clone()
            .oneshot(authed(
                request(Method::POST, &format!("/api/items/{item_id}/reveal"), None),
                &cookie,
                &csrf,
            ))
            .await
            .expect("reveal");
        let revealed = body(reveal).await;
        assert_eq!(revealed["secret"], "login-secret");
        assert_eq!(
            revealed["item"]["fields"]["enable_password"],
            "enable-secret"
        );
        assert_eq!(
            revealed["item"]["fields"]["snmp_community"],
            "community-secret"
        );

        let list = app
            .clone()
            .oneshot(authed(
                request(Method::GET, "/api/items", None),
                &cookie,
                &csrf,
            ))
            .await
            .expect("list");
        let listed = body(list).await;
        assert!(listed["items"][0].get("fields").is_none());
        assert!(listed["items"][0].get("secret").is_none());
        let listed_text = serde_json::to_string(&listed).expect("list body text");
        assert!(!listed_text.contains("enable-secret"));
        assert!(!listed_text.contains("community-secret"));
        assert!(!listed_text.contains("login-secret"));

        let invalid = app
            .clone()
            .oneshot(authed(
                request(
                    Method::POST,
                    "/api/items",
                    Some(json!({
                        "type": "password",
                        "name": "Plain login",
                        "secret": "secret",
                        "fields": { "enable_password": "not-valid-here" }
                    })),
                ),
                &cookie,
                &csrf,
            ))
            .await
            .expect("invalid fields");
        assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn credential_groups_round_trip_and_do_not_delete_credentials() {
        let (state, _dir) = state_with(Duration::from_secs(900));
        let app = router(state.clone());
        let (cookie, csrf) = login_tokens(&app).await;

        let response = app
            .clone()
            .oneshot(authed(
                request(
                    Method::POST,
                    "/api/items",
                    Some(json!({
                        "type": "token",
                        "name": "Grouped credential",
                        "url": "http://radarr.home:7878",
                        "header": "X-Api-Key",
                        "secret": "group-secret"
                    })),
                ),
                &cookie,
                &csrf,
            ))
            .await
            .expect("item");
        assert_eq!(response.status(), StatusCode::CREATED);
        let item_id = body(response).await["id"]
            .as_str()
            .expect("item id")
            .to_owned();

        let response = app
            .clone()
            .oneshot(authed(
                request(
                    Method::POST,
                    "/api/credential-groups",
                    Some(json!({
                        "name": "Media",
                        "description": "Media credentials",
                        "item_ids": [item_id]
                    })),
                ),
                &cookie,
                &csrf,
            ))
            .await
            .expect("create group");
        assert_eq!(response.status(), StatusCode::CREATED);
        let created = body(response).await;
        assert_eq!(created["credential_group"]["name"], "Media");
        let group_id = created["credential_group"]["id"]
            .as_str()
            .expect("group id")
            .to_owned();

        let response = app
            .clone()
            .oneshot(authed(
                request(Method::GET, "/api/credential-groups", None),
                &cookie,
                &csrf,
            ))
            .await
            .expect("list groups");
        let listed = body(response).await;
        assert_eq!(listed["credential_groups"][0]["item_ids"][0], item_id);

        let response = app
            .clone()
            .oneshot(authed(
                request(
                    Method::POST,
                    &format!("/api/credential-groups/{group_id}"),
                    Some(json!({"name": "Media credentials", "item_ids": [item_id]})),
                ),
                &cookie,
                &csrf,
            ))
            .await
            .expect("update group");
        assert_eq!(response.status(), StatusCode::OK);

        let response = app
            .clone()
            .oneshot(authed(
                request(
                    Method::POST,
                    &format!("/api/credential-groups/{group_id}/delete"),
                    Some(json!({})),
                ),
                &cookie,
                &csrf,
            ))
            .await
            .expect("delete group");
        assert_eq!(response.status(), StatusCode::OK);

        let response = app
            .clone()
            .oneshot(authed(
                request(Method::GET, "/api/items", None),
                &cookie,
                &csrf,
            ))
            .await
            .expect("items after group delete");
        let items = body(response).await;
        assert_eq!(items["items"].as_array().expect("items").len(), 1);
    }

    #[tokio::test]
    async fn agent_access_settings_round_trip() {
        let (state, _dir) = state_with(Duration::from_secs(900));
        let app = router(state.clone());
        let (cookie, csrf) = login_tokens(&app).await;
        let agent = {
            let inner = state.lock_inner();
            let key = AgentKey::generate();
            inner
                .store
                .create_agent("access-agent", &key.verifying_key_hex())
                .expect("agent")
        };
        let path = format!("/api/agents/{}/access", agent.id);
        let response = app
            .clone()
            .oneshot(authed(
                request(
                    Method::POST,
                    &path,
                    Some(json!({"access_mode":"brokered","unlock_mode":"denied"})),
                ),
                &cookie,
                &csrf,
            ))
            .await
            .expect("access");
        assert_eq!(response.status(), StatusCode::OK);
        let value = body(response).await;
        assert_eq!(value["agent"]["access_mode"], "brokered");
        assert_eq!(value["agent"]["unlock_mode"], "denied");

        let response = app
            .clone()
            .oneshot(authed(
                request(Method::GET, "/api/agents", None),
                &cookie,
                &csrf,
            ))
            .await
            .expect("agents");
        let listed = body(response).await;
        let listed_agent = listed["agents"]
            .as_array()
            .expect("agents")
            .iter()
            .find(|entry| entry["id"] == agent.id)
            .expect("agent listed");
        assert_eq!(listed_agent["access_mode"], "brokered");
        assert_eq!(listed_agent["unlock_mode"], "denied");

        let response = app
            .oneshot(authed(
                request(Method::GET, "/api/events?limit=50", None),
                &cookie,
                &csrf,
            ))
            .await
            .expect("events");
        let events = body(response).await;
        assert!(
            events["events"]
                .as_array()
                .expect("events")
                .iter()
                .any(|event| event["action"] == "agent.access"),
            "access settings must be audited"
        );
    }

    #[tokio::test]
    async fn agent_access_allows_direct_unlock_with_one_wrap() {
        let (state, _dir) = state_with(Duration::from_secs(900));
        let gui = router(state.clone());
        let agent_api = agent_router(state.clone());
        let (cookie, csrf) = login_tokens(&gui).await;
        let signing = AgentKey::generate();
        let kem = lotus_core::kem::AgentKemKey::generate();
        let agent = {
            let inner = state.lock_inner();
            inner
                .store
                .create_agent_with_kem(
                    "direct-agent",
                    &signing.verifying_key_hex(),
                    Some(&kem.public_key_hex()),
                )
                .expect("agent")
        };
        let access = authed(
            request(
                Method::POST,
                &format!("/api/agents/{}/access", agent.id),
                Some(json!({"access_mode":"inherit","unlock_mode":"allowed"})),
            ),
            &cookie,
            &csrf,
        );
        let response = gui.clone().oneshot(access).await.expect("access");
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(body(response).await["agent"]["unlock_mode"], "allowed");

        let lock = authed(request(Method::POST, "/api/lock", None), &cookie, &csrf);
        let response = gui.clone().oneshot(lock).await.expect("lock");
        assert_eq!(response.status(), StatusCode::OK);

        let wraps = with_agent_auth(
            request(Method::GET, "/agent/unlock/groups", None),
            &agent.id,
            &signing,
            "GET",
            "/agent/unlock/groups",
        );
        let response = agent_api.clone().oneshot(wraps).await.expect("wraps");
        assert_eq!(response.status(), StatusCode::OK);
        let wraps = body(response).await;
        let wrap = &wraps["agent"];
        assert!(!wrap.is_null(), "direct wrap must be returned");
        let shared = kem
            .decapsulate(&hex::decode(wrap["kem_ciphertext"].as_str().expect("kem")).expect("hex"))
            .expect("decap");
        let nonce: [u8; lotus_core::aead::NONCE_LEN] =
            hex::decode(wrap["nonce"].as_str().expect("nonce"))
                .expect("hex")
                .try_into()
                .expect("nonce");
        let aad = format!("lotus-bearer:agent-unlock-wrap:v1:{}", agent.id);
        let agent_key = lotus_core::aead::open(
            &shared,
            &nonce,
            aad.as_bytes(),
            &hex::decode(wrap["ciphertext"].as_str().expect("ciphertext")).expect("hex"),
        )
        .expect("agent key");

        let unlock = with_agent_auth(
            request(
                Method::POST,
                "/agent/unlock",
                Some(json!({"agent_key": hex::encode(agent_key)})),
            ),
            &agent.id,
            &signing,
            "POST",
            "/agent/unlock",
        );
        let response = agent_api.oneshot(unlock).await.expect("unlock");
        assert_eq!(response.status(), StatusCode::OK);
        let status = gui
            .oneshot(request(Method::GET, "/api/status", None))
            .await
            .expect("status");
        assert_eq!(body(status).await["locked"], false);
    }

    #[tokio::test]
    async fn enrollment_accepts_a_caller_generated_public_key() {
        let (state, _dir) = state_with(Duration::from_secs(900));
        let app = router(state);
        let (cookie, csrf) = login_tokens(&app).await;
        let key = AgentKey::generate();
        let public_key = key.verifying_key_hex();

        let enroll = authed(
            request(
                Method::POST,
                "/api/agents",
                Some(json!({"name": "caller-key", "public_key": public_key})),
            ),
            &cookie,
            &csrf,
        );
        let response = app.clone().oneshot(enroll).await.expect("enroll");
        assert_eq!(response.status(), StatusCode::CREATED);
        let enrolled = body(response).await;
        assert_eq!(enrolled["public_key"], public_key);
        assert!(enrolled["agent_seed"].is_null());

        let invalid = authed(
            request(
                Method::POST,
                "/api/agents",
                Some(json!({"name": "bad-key", "public_key": "00"})),
            ),
            &cookie,
            &csrf,
        );
        let response = app.clone().oneshot(invalid).await.expect("invalid");
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn groups_apply_disable_enable_and_delete() {
        let (state, _dir) = state_with(Duration::from_secs(900));
        let app = router(state);
        let (cookie, csrf) = login_tokens(&app).await;

        let create_item = |name: &'static str| {
            authed(
                request(
                    Method::POST,
                    "/api/items",
                    Some(json!({
                        "type": "password",
                        "name": name,
                        "secret": "group-secret"
                    })),
                ),
                &cookie,
                &csrf,
            )
        };
        let first = app
            .clone()
            .oneshot(create_item("Admin"))
            .await
            .expect("first");
        assert_eq!(first.status(), StatusCode::CREATED);
        let first_id = body(first).await["id"]
            .as_str()
            .expect("first id")
            .to_owned();
        let second = app
            .clone()
            .oneshot(create_item("SSH"))
            .await
            .expect("second");
        assert_eq!(second.status(), StatusCode::CREATED);
        let second_id = body(second).await["id"]
            .as_str()
            .expect("second id")
            .to_owned();

        let enroll = authed(
            request(
                Method::POST,
                "/api/agents",
                Some(json!({"name": "group-agent"})),
            ),
            &cookie,
            &csrf,
        );
        let response = app.clone().oneshot(enroll).await.expect("enroll");
        assert_eq!(response.status(), StatusCode::CREATED);
        let agent_id = body(response).await["id"]
            .as_str()
            .expect("agent id")
            .to_owned();

        let group = authed(
            request(
                Method::POST,
                "/api/groups",
                Some(json!({
                    "name": "admin",
                    "high_risk": false,
                    "item_ids": [first_id, second_id],
                    "agent_ids": [agent_id]
                })),
            ),
            &cookie,
            &csrf,
        );
        let response = app.clone().oneshot(group).await.expect("group");
        assert_eq!(response.status(), StatusCode::CREATED);
        let group_id = body(response).await["group"]["id"]
            .as_str()
            .expect("group id")
            .to_owned();

        let apply = authed(
            request(Method::POST, &format!("/api/groups/{group_id}/apply"), None),
            &cookie,
            &csrf,
        );
        let response = app.clone().oneshot(apply).await.expect("apply");
        assert_eq!(response.status(), StatusCode::OK);
        let applied = body(response).await;
        assert_eq!(applied["created"], 2);
        assert_eq!(applied["skipped"], 0);

        let policies = authed(request(Method::GET, "/api/policies", None), &cookie, &csrf);
        let response = app.clone().oneshot(policies).await.expect("policies");
        assert_eq!(response.status(), StatusCode::OK);
        let listed = body(response).await;
        assert_eq!(
            listed["policies"].as_array().expect("policies").len(),
            2,
            "group apply creates one use policy per agent/item pair"
        );
        assert!(
            listed["policies"]
                .as_array()
                .expect("policies")
                .iter()
                .all(|policy| policy.get("allow_redeem").is_none()),
            "plaintext disclosure is not part of the policy surface"
        );

        let apply = authed(
            request(Method::POST, &format!("/api/groups/{group_id}/apply"), None),
            &cookie,
            &csrf,
        );
        let response = app.clone().oneshot(apply).await.expect("apply again");
        let applied = body(response).await;
        assert_eq!(applied["created"], 0);
        assert_eq!(applied["skipped"], 2);

        let disable = authed(
            request(
                Method::POST,
                &format!("/api/agents/{agent_id}/enabled"),
                Some(json!({"enabled": false})),
            ),
            &cookie,
            &csrf,
        );
        let response = app.clone().oneshot(disable).await.expect("disable");
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(body(response).await["agent"]["status"], "disabled");

        let enable = authed(
            request(
                Method::POST,
                &format!("/api/agents/{agent_id}/enabled"),
                Some(json!({"enabled": true})),
            ),
            &cookie,
            &csrf,
        );
        let response = app.clone().oneshot(enable).await.expect("enable");
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(body(response).await["agent"]["status"], "active");

        let delete = authed(
            request(
                Method::POST,
                &format!("/api/agents/{agent_id}/delete"),
                None,
            ),
            &cookie,
            &csrf,
        );
        let response = app.clone().oneshot(delete).await.expect("delete agent");
        assert_eq!(response.status(), StatusCode::OK);

        let policies = add_header(
            request(Method::GET, "/api/policies", None),
            "cookie",
            &cookie,
        );
        let response = app.clone().oneshot(policies).await.expect("policies");
        assert_eq!(
            body(response).await["policies"]
                .as_array()
                .expect("policies")
                .len(),
            0
        );

        let groups = add_header(request(Method::GET, "/api/groups", None), "cookie", &cookie);
        let response = app.clone().oneshot(groups).await.expect("groups");
        assert_eq!(
            body(response).await["groups"][0]["agent_ids"]
                .as_array()
                .expect("agents")
                .len(),
            0
        );

        let delete_group = authed(
            request(
                Method::POST,
                &format!("/api/groups/{group_id}/delete"),
                None,
            ),
            &cookie,
            &csrf,
        );
        let response = app
            .clone()
            .oneshot(delete_group)
            .await
            .expect("delete group");
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn agent_seed_is_claimed_once_and_status_changes() {
        let (state, _dir) = state_with(Duration::from_secs(900));
        let gui = router(state.clone());
        let agent_api = agent_router(state);
        let (cookie, csrf) = login_tokens(&gui).await;

        let enroll = authed(
            request(
                Method::POST,
                "/api/agents",
                Some(json!({"name": "seed-agent"})),
            ),
            &cookie,
            &csrf,
        );
        let response = gui.clone().oneshot(enroll).await.expect("enroll");
        assert_eq!(response.status(), StatusCode::CREATED);
        let enrolled = body(response).await;
        let agent_id = enrolled["id"].as_str().expect("agent id").to_owned();
        let seed = enrolled["agent_seed"].as_str().expect("seed").to_owned();
        let token = enrolled["claim_token"].as_str().expect("token").to_owned();

        let agents = add_header(request(Method::GET, "/api/agents", None), "cookie", &cookie);
        let response = gui.clone().oneshot(agents).await.expect("agents");
        let listed = body(response).await;
        assert_eq!(listed["agents"][0]["seed_status"], "pending");

        let claim = request(
            Method::POST,
            "/agent/claim-seed",
            Some(json!({"token": token})),
        );
        let response = agent_api.clone().oneshot(claim).await.expect("claim seed");
        assert_eq!(response.status(), StatusCode::OK);
        let claimed = body(response).await;
        assert_eq!(claimed["agent_id"], agent_id);
        assert_eq!(claimed["seed"], seed);

        let claim_again = request(
            Method::POST,
            "/agent/claim-seed",
            Some(json!({"token": token})),
        );
        let response = agent_api.oneshot(claim_again).await.expect("claim again");
        assert_eq!(response.status(), StatusCode::NOT_FOUND);

        let agents = add_header(request(Method::GET, "/api/agents", None), "cookie", &cookie);
        let response = gui.clone().oneshot(agents).await.expect("agents");
        assert_eq!(body(response).await["agents"][0]["seed_status"], "claimed");
    }

    #[tokio::test]
    async fn enrollment_request_approves_with_kem_and_unlocks_group() {
        let (state, _dir) = state_with(Duration::from_secs(900));
        let gui = router(state.clone());
        let agent_api = agent_router(state.clone());
        let (cookie, csrf) = login_tokens(&gui).await;

        let signing = AgentKey::generate();
        let kem = lotus_core::kem::AgentKemKey::generate();
        let tls_key = rcgen::KeyPair::generate().expect("tls key");
        let csr = rcgen::CertificateParams::new(Vec::<String>::new())
            .expect("csr params")
            .serialize_request(&tls_key)
            .expect("csr")
            .pem()
            .expect("csr pem");
        let start = request(
            Method::POST,
            "/agent/enroll/request",
            Some(json!({
                "name": "mcp-agent",
                "public_key": signing.verifying_key_hex(),
                "kem_public_key": kem.public_key_hex(),
                "nonce": "00112233445566778899aabbccddeeff",
                "csr_pem": csr
            })),
        );
        let response = agent_api
            .clone()
            .oneshot(start)
            .await
            .expect("enroll request");
        assert_eq!(response.status(), StatusCode::CREATED);
        let pending = body(response).await;
        let request_id = pending["request_id"]
            .as_str()
            .expect("request id")
            .to_owned();
        let code = pending["code"].as_str().expect("code").to_owned();

        let listed = authed(
            request(Method::GET, "/api/enrollments", None),
            &cookie,
            &csrf,
        );
        let response = gui.clone().oneshot(listed).await.expect("enrollments");
        let enrollments = body(response).await;
        assert_eq!(enrollments["enrollments"][0]["code"], code);

        let approve = authed(
            request(
                Method::POST,
                &format!("/api/enrollments/{request_id}/approve"),
                Some(json!({"group_ids": []})),
            ),
            &cookie,
            &csrf,
        );
        let response = gui.clone().oneshot(approve).await.expect("approve");
        assert_eq!(response.status(), StatusCode::OK);
        let approved = body(response).await;
        let agent_id = approved["agent"]["id"]
            .as_str()
            .expect("agent id")
            .to_owned();
        assert_eq!(approved["agent"]["kem_public_key"], kem.public_key_hex());
        assert_eq!(approved["certificate_issued"], true);
        let status_request = request(Method::GET, &format!("/agent/enroll/{request_id}"), None);
        let response = agent_api
            .clone()
            .oneshot(status_request)
            .await
            .expect("enrollment status");
        let status = body(response).await;
        assert!(
            status["certificate_pem"]
                .as_str()
                .is_some_and(|certificate| certificate.contains("BEGIN CERTIFICATE"))
        );
        assert!(
            status["ca_certificate_pem"]
                .as_str()
                .is_some_and(|ca| ca.contains("BEGIN CERTIFICATE"))
        );

        let item = authed(
            request(
                Method::POST,
                "/api/items",
                Some(json!({"type": "password", "name": "Unlock item", "secret": "s"})),
            ),
            &cookie,
            &csrf,
        );
        let response = gui.clone().oneshot(item).await.expect("item");
        assert_eq!(response.status(), StatusCode::CREATED);
        let item_id = body(response).await["id"]
            .as_str()
            .expect("item id")
            .to_owned();

        let asset = authed(
            request(
                Method::POST,
                "/api/assets",
                Some(json!({
                    "name": "Unlock target",
                    "kind": "domain",
                    "address": "example.com",
                    "port": 0
                })),
            ),
            &cookie,
            &csrf,
        );
        let response = gui.clone().oneshot(asset).await.expect("asset");
        assert_eq!(response.status(), StatusCode::CREATED);
        let asset_id = body(response).await["asset"]["id"]
            .as_str()
            .expect("asset id")
            .to_owned();

        let group = authed(
            request(
                Method::POST,
                "/api/groups",
                Some(json!({
                    "name": "Unlock group",
                    "can_unlock": true,
                    "item_ids": [item_id],
                    "agent_ids": [agent_id.clone()],
                    "asset_ids": [asset_id]
                })),
            ),
            &cookie,
            &csrf,
        );
        let response = gui.clone().oneshot(group).await.expect("group");
        assert_eq!(response.status(), StatusCode::CREATED);
        let group_id = body(response).await["group"]["id"]
            .as_str()
            .expect("group id")
            .to_owned();

        let apply = authed(
            request(Method::POST, &format!("/api/groups/{group_id}/apply"), None),
            &cookie,
            &csrf,
        );
        let response = gui.clone().oneshot(apply).await.expect("apply");
        assert_eq!(response.status(), StatusCode::OK);

        let policy = authed(
            request(
                Method::POST,
                "/api/policies",
                Some(json!({
                    "agent_id": agent_id,
                    "item_id": item_id,
                    "mode": "grant",
                    "high_risk": false
                })),
            ),
            &cookie,
            &csrf,
        );
        let response = gui.clone().oneshot(policy).await.expect("policy");
        assert_eq!(response.status(), StatusCode::OK);

        let lock = authed(request(Method::POST, "/api/lock", None), &cookie, &csrf);
        let response = gui.clone().oneshot(lock).await.expect("lock");
        assert_eq!(response.status(), StatusCode::OK);

        let groups = with_agent_auth(
            request(Method::GET, "/agent/unlock/groups", None),
            &agent_id,
            &signing,
            "GET",
            "/agent/unlock/groups",
        );
        let response = agent_api.clone().oneshot(groups).await.expect("wraps");
        assert_eq!(response.status(), StatusCode::OK);
        let wraps = body(response).await;
        let wrap = &wraps["groups"][0];
        let shared = kem
            .decapsulate(&hex::decode(wrap["kem_ciphertext"].as_str().expect("kem")).expect("hex"))
            .expect("decap");
        let nonce: [u8; lotus_core::aead::NONCE_LEN] =
            hex::decode(wrap["nonce"].as_str().expect("nonce"))
                .expect("hex")
                .try_into()
                .expect("nonce");
        let aad = format!("lotus-bearer:group-agent-wrap:v1:{group_id}:{agent_id}");
        let group_key = lotus_core::aead::open(
            &shared,
            &nonce,
            aad.as_bytes(),
            &hex::decode(wrap["ciphertext"].as_str().expect("ciphertext")).expect("hex"),
        )
        .expect("group key");

        let unlock = with_agent_auth(
            request(
                Method::POST,
                "/agent/unlock",
                Some(json!({"group_id": group_id, "group_key": hex::encode(group_key)})),
            ),
            &agent_id,
            &signing,
            "POST",
            "/agent/unlock",
        );
        let response = agent_api.clone().oneshot(unlock).await.expect("unlock");
        assert_eq!(response.status(), StatusCode::OK);
        let status = gui
            .oneshot(request(Method::GET, "/api/status", None))
            .await
            .expect("status");
        assert_eq!(body(status).await["locked"], false);

        let req = lotus_core::AgentRequest {
            agent_id: agent_id.clone(),
            item_id,
            mode: lotus_core::GrantMode::Proxy,
            purpose: "test".into(),
            ttl_s: 60,
            nonce: "abcdefabcdefabcdefabcdefabcdef12".into(),
            issued_at: now_unix().expect("clock"),
        };
        let signature = signing.sign(&req).expect("sign request");
        let request = add_header(
            request(
                Method::POST,
                "/agent/request",
                Some(json!(lotus_core::SignedAgentRequest {
                    request: req,
                    signature,
                })),
            ),
            "x-lotus-agent",
            &agent_id,
        );
        let response = agent_api.oneshot(request).await.expect("request");
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(body(response).await["status"], "active");
    }

    #[tokio::test]
    async fn agent_group_unlock_toggles_and_unlocks_vault() {
        let (state, _dir) = state_with(Duration::from_secs(900));
        let gui = router(state.clone());
        let agent_api = agent_router(state.clone());
        let (cookie, csrf) = login_tokens(&gui).await;

        let signing = AgentKey::generate();
        let kem = lotus_core::kem::AgentKemKey::generate();
        let start = request(
            Method::POST,
            "/agent/enroll/request",
            Some(json!({
                "name": "group-unlock-agent",
                "public_key": signing.verifying_key_hex(),
                "kem_public_key": kem.public_key_hex(),
                "nonce": "11223344556677889900aabbccddeeff"
            })),
        );
        let response = agent_api.clone().oneshot(start).await.expect("enroll");
        assert_eq!(response.status(), StatusCode::CREATED);
        let request_id = body(response).await["request_id"]
            .as_str()
            .expect("request id")
            .to_owned();
        let approve = authed(
            request(
                Method::POST,
                &format!("/api/enrollments/{request_id}/approve"),
                Some(json!({"group_ids": []})),
            ),
            &cookie,
            &csrf,
        );
        let response = gui.clone().oneshot(approve).await.expect("approve");
        assert_eq!(response.status(), StatusCode::OK);
        let agent_id = body(response).await["agent"]["id"]
            .as_str()
            .expect("agent id")
            .to_owned();

        let create = authed(
            request(
                Method::POST,
                "/api/agent-groups",
                Some(json!({
                    "name": "Unlock agents",
                    "agent_ids": [agent_id.clone()],
                    "can_unlock": true
                })),
            ),
            &cookie,
            &csrf,
        );
        let response = gui.clone().oneshot(create).await.expect("group");
        assert_eq!(response.status(), StatusCode::CREATED);
        let created = body(response).await;
        assert_eq!(created["agent_group"]["can_unlock"], true);
        let group_id = created["agent_group"]["id"]
            .as_str()
            .expect("group id")
            .to_owned();

        let lock = authed(request(Method::POST, "/api/lock", None), &cookie, &csrf);
        let response = gui.clone().oneshot(lock).await.expect("lock");
        assert_eq!(response.status(), StatusCode::OK);

        let groups = with_agent_auth(
            request(Method::GET, "/agent/unlock/groups", None),
            &agent_id,
            &signing,
            "GET",
            "/agent/unlock/groups",
        );
        let response = agent_api.clone().oneshot(groups).await.expect("wraps");
        assert_eq!(response.status(), StatusCode::OK);
        let wraps = body(response).await;
        let wrap = wraps["groups"]
            .as_array()
            .expect("wraps array")
            .iter()
            .find(|wrap| wrap["kind"] == "agent_group" && wrap["group_id"] == group_id)
            .expect("agent group wrap");
        let shared = kem
            .decapsulate(&hex::decode(wrap["kem_ciphertext"].as_str().expect("kem")).expect("hex"))
            .expect("decap");
        let nonce: [u8; lotus_core::aead::NONCE_LEN] =
            hex::decode(wrap["nonce"].as_str().expect("nonce"))
                .expect("hex")
                .try_into()
                .expect("nonce");
        let aad = format!("lotus-bearer:agent-group-agent-wrap:v1:{group_id}:{agent_id}");
        let group_key = lotus_core::aead::open(
            &shared,
            &nonce,
            aad.as_bytes(),
            &hex::decode(wrap["ciphertext"].as_str().expect("ciphertext")).expect("hex"),
        )
        .expect("group key");

        let unlock = with_agent_auth(
            request(
                Method::POST,
                "/agent/unlock",
                Some(json!({"group_id": group_id, "group_key": hex::encode(group_key)})),
            ),
            &agent_id,
            &signing,
            "POST",
            "/agent/unlock",
        );
        let response = agent_api.clone().oneshot(unlock).await.expect("unlock");
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(body(response).await["kind"], "agent_group");

        let status = gui
            .clone()
            .oneshot(request(Method::GET, "/api/status", None))
            .await
            .expect("status");
        let status = body(status).await;
        assert_eq!(status["locked"], false);
        let login_csrf = status["login_csrf"]
            .as_str()
            .expect("login csrf")
            .to_owned();
        let admin_unlock = add_header(
            request(
                Method::POST,
                "/api/unlock",
                Some(json!({"passphrase": "a sufficiently long passphrase"})),
            ),
            CSRF_HEADER,
            &login_csrf,
        );
        let response = gui
            .clone()
            .oneshot(admin_unlock)
            .await
            .expect("admin unlock");
        assert_eq!(response.status(), StatusCode::OK);
        let cookie = response
            .headers()
            .get(header::SET_COOKIE)
            .expect("cookie")
            .to_str()
            .expect("cookie text")
            .split(';')
            .next()
            .expect("cookie pair")
            .to_owned();
        let csrf = body(response).await["csrf_token"]
            .as_str()
            .expect("csrf")
            .to_owned();

        let disable = authed(
            request(
                Method::POST,
                &format!("/api/agent-groups/{group_id}"),
                Some(json!({
                    "name": "Unlock agents",
                    "agent_ids": [agent_id.clone()],
                    "can_unlock": false
                })),
            ),
            &cookie,
            &csrf,
        );
        let response = gui.clone().oneshot(disable).await.expect("disable");
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(body(response).await["agent_group"]["can_unlock"], false);

        let groups = with_agent_auth(
            request(Method::GET, "/agent/unlock/groups", None),
            &agent_id,
            &signing,
            "GET",
            "/agent/unlock/groups",
        );
        let response = agent_api.clone().oneshot(groups).await.expect("wraps");
        let wraps = body(response).await;
        assert!(
            !wraps["groups"]
                .as_array()
                .expect("wraps array")
                .iter()
                .any(|wrap| wrap["kind"] == "agent_group")
        );
    }

    #[tokio::test]
    async fn agent_outside_its_season_is_refused() {
        let (state, _dir) = state_with(Duration::from_secs(900));
        let agent_api = agent_router(state.clone());
        let key = AgentKey::generate();
        let agent = {
            let inner = state.lock_inner();
            inner
                .store
                .create_agent("seasonal", &key.verifying_key_hex())
                .expect("agent")
        };
        let season = Season {
            agent_id: agent.id.clone(),
            mode: SeasonMode::Always,
            days: 0b0111_1111,
            start_minute: 0,
            end_minute: 23 * 60 + 59,
            timezone: "UTC".into(),
            expires_at: Some("2020-01-01T00:00:00Z".into()),
            auto_delete_at: None,
            updated_at: "2020-01-01T00:00:00Z".into(),
        };
        state
            .lock_inner()
            .store
            .set_agent_season(&season)
            .expect("season");
        let request = with_agent_auth(
            request(Method::GET, "/agent/items", None),
            &agent.id,
            &key,
            "GET",
            "/agent/items",
        );
        let response = agent_api.oneshot(request).await.expect("items");
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let body = body(response).await;
        assert_eq!(body["error"], "agent is outside its season");
    }

    #[tokio::test]
    async fn agent_reads_require_signature() {
        let (state, _dir) = state_with(Duration::from_secs(900));
        let agent_api = agent_router(state.clone());
        let key = AgentKey::generate();
        let agent = {
            let inner = state.lock_inner();
            inner
                .store
                .create_agent("unsigned", &key.verifying_key_hex())
                .expect("agent")
        };
        let unsigned = |method: Method, path: &str, body: Option<Value>| {
            add_header(request(method, path, body), "x-lotus-agent", &agent.id)
        };
        for (method, path) in [
            (Method::GET, "/agent/items"),
            (Method::GET, "/agent/events"),
            (Method::GET, "/agent/unlock/groups"),
            (Method::GET, "/agent/unlock/group-id"),
        ] {
            let response = agent_api
                .clone()
                .oneshot(unsigned(method, path, None))
                .await
                .expect("unsigned read");
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{path}");
        }
        let unlock = unsigned(
            Method::POST,
            "/agent/unlock",
            Some(json!({"group_id": "group-id", "group_key": "00"})),
        );
        let response = agent_api.clone().oneshot(unlock).await.expect("unlock");
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let mcp = unsigned(
            Method::POST,
            "/agent/mcp",
            Some(json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}})),
        );
        let response = agent_api.oneshot(mcp).await.expect("mcp");
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn agent_signature_is_route_bound() {
        let (state, _dir) = state_with(Duration::from_secs(900));
        let agent_api = agent_router(state.clone());
        let key = AgentKey::generate();
        let other = AgentKey::generate();
        let agent = {
            let inner = state.lock_inner();
            inner
                .store
                .create_agent("bound", &key.verifying_key_hex())
                .expect("agent")
        };
        let signed = with_agent_auth(
            request(Method::GET, "/agent/unlock/groups", None),
            &agent.id,
            &key,
            "GET",
            "/agent/unlock/groups",
        );
        let signed_headers = signed.headers().clone();
        let response = agent_api
            .clone()
            .oneshot(signed)
            .await
            .expect("signed route");
        assert_ne!(response.status(), StatusCode::UNAUTHORIZED);

        let mut wrong_route = request(Method::GET, "/agent/items", None);
        *wrong_route.headers_mut() = signed_headers;
        let response = agent_api
            .clone()
            .oneshot(wrong_route)
            .await
            .expect("replayed route");
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let signed_by_other = with_agent_auth(
            request(Method::GET, "/agent/unlock/groups", None),
            &agent.id,
            &other,
            "GET",
            "/agent/unlock/groups",
        );
        let response = agent_api.oneshot(signed_by_other).await.expect("other key");
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn agent_request_replay_is_refused() {
        let (state, _dir) = state_with(Duration::from_secs(900));
        let mut inner = state.lock_inner();
        let now = now_unix().expect("clock");
        assert!(
            accept_agent_request(&mut inner, "agent-a", "nonce-replay-1", now).is_ok(),
            "first request should be accepted"
        );
        assert_eq!(
            accept_agent_request(&mut inner, "agent-a", "nonce-replay-1", now),
            Err("replay")
        );
    }

    #[test]
    fn agent_request_outside_window_is_refused() {
        let (state, _dir) = state_with(Duration::from_secs(900));
        let mut inner = state.lock_inner();
        let now = now_unix().expect("clock");
        assert_eq!(
            accept_agent_request(&mut inner, "agent-a", "nonce-stale-1", now - 120),
            Err("stale")
        );
    }

    #[tokio::test]
    async fn exec_request_replay_is_refused() {
        use lotus_core::agent::{AgentRequest, ExecRequest, GrantMode};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::UnixListener;
        use tokio::sync::oneshot;

        let (state, _dir) = state_with(Duration::from_secs(900));
        let gui = router(state.clone());
        let agent_api = agent_router(state.clone());
        let (cookie, csrf) = login_tokens(&gui).await;

        let create = authed(
            request(
                Method::POST,
                "/api/items",
                Some(json!({
                    "type": "password",
                    "name": "Exec item",
                    "username": "admin",
                    "secret": "exec-secret"
                })),
            ),
            &cookie,
            &csrf,
        );
        let response = gui.clone().oneshot(create).await.expect("create");
        assert_eq!(response.status(), StatusCode::CREATED);
        let item_id = body(response).await["id"].as_str().expect("id").to_owned();

        let create_asset = authed(
            request(
                Method::POST,
                "/api/assets",
                Some(json!({
                    "name": "service network",
                    "kind": "network",
                    "address": "192.168.0.0/16",
                    "port": 0
                })),
            ),
            &cookie,
            &csrf,
        );
        let response = gui.clone().oneshot(create_asset).await.expect("asset");
        assert_eq!(response.status(), StatusCode::CREATED);
        let asset_id = body(response).await["asset"]["id"]
            .as_str()
            .expect("asset id")
            .to_owned();

        let align = authed(
            request(
                Method::POST,
                &format!("/api/items/{item_id}/assets"),
                Some(json!({"asset_ids": [asset_id]})),
            ),
            &cookie,
            &csrf,
        );
        let response = gui.clone().oneshot(align).await.expect("align");
        assert_eq!(response.status(), StatusCode::OK);

        let enroll = authed(
            request(
                Method::POST,
                "/api/agents",
                Some(json!({"name": "exec-agent"})),
            ),
            &cookie,
            &csrf,
        );
        let response = gui.clone().oneshot(enroll).await.expect("enroll");
        assert_eq!(response.status(), StatusCode::CREATED);
        let enrolled = body(response).await;
        let agent_id = enrolled["id"].as_str().expect("agent id").to_owned();
        let seed = hex::decode(enrolled["agent_seed"].as_str().expect("seed")).unwrap();
        let agent_key = AgentKey::from_seed(&seed).unwrap();

        let create_group = authed(
            request(
                Method::POST,
                "/api/groups",
                Some(json!({
                    "name": "Exec environment",
                    "item_ids": [item_id],
                    "agent_ids": [agent_id],
                    "asset_ids": [asset_id]
                })),
            ),
            &cookie,
            &csrf,
        );
        let response = gui.clone().oneshot(create_group).await.expect("group");
        assert_eq!(response.status(), StatusCode::CREATED);

        let policy = authed(
            request(
                Method::POST,
                "/api/policies",
                Some(json!({
                    "agent_id": agent_id,
                    "item_id": item_id,
                    "mode": "grant",
                    "high_risk": false
                })),
            ),
            &cookie,
            &csrf,
        );
        let response = gui.clone().oneshot(policy).await.expect("policy");
        assert_eq!(response.status(), StatusCode::OK);

        let grant_request = AgentRequest {
            agent_id: agent_id.clone(),
            item_id: item_id.clone(),
            mode: GrantMode::Grant,
            purpose: "exec replay test".into(),
            ttl_s: 60,
            nonce: "exec-grant-nonce".into(),
            issued_at: now_unix().expect("clock"),
        };
        let signed_grant = SignedAgentRequest {
            signature: agent_key.sign(&grant_request).unwrap(),
            request: grant_request,
        };
        let response = agent_api
            .clone()
            .oneshot(add_header(
                request(Method::POST, "/agent/request", Some(json!(signed_grant))),
                "x-lotus-agent",
                &agent_id,
            ))
            .await
            .expect("grant");
        assert_eq!(response.status(), StatusCode::OK);
        let grant_id = body(response).await["grant_id"]
            .as_str()
            .expect("grant id")
            .to_owned();

        let exec_request = ExecRequest {
            agent_id: agent_id.clone(),
            item_id,
            grant_id,
            asset_id,
            target: "192.168.2.10".into(),
            port: 2222,
            command: vec!["id".into()],
            nonce: "exec-replay-nonce".into(),
            issued_at: now_unix().expect("clock"),
            timeout_s: 5,
            sudo: false,
        };
        let signed_exec = SignedExecRequest {
            signature: agent_key.sign(&exec_request).unwrap(),
            request: exec_request,
        };
        let post_exec = |body: Value| {
            add_header(
                request(Method::POST, "/agent/exec", Some(body)),
                "x-lotus-agent",
                &agent_id,
            )
        };

        let listener = UnixListener::bind(&*state.exec_socket).expect("fake executor");
        let (auth_tx, auth_rx) = oneshot::channel();
        let executor = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let mut length = [0u8; 4];
            socket.read_exact(&mut length).await.expect("length");
            let mut body = vec![0u8; u32::from_be_bytes(length) as usize];
            socket.read_exact(&mut body).await.expect("body");
            let request: Value = serde_json::from_slice(&body).expect("executor request");
            let auth = request["auth"]
                .as_str()
                .expect("explicit auth mode")
                .to_owned();
            let _ = auth_tx.send(auth);
            let response = serde_json::to_vec(&json!({
                "status": 0,
                "stdout": "exec-ok",
                "stderr": "",
                "error": null
            }))
            .expect("response");
            socket
                .write_all(&(response.len() as u32).to_be_bytes())
                .await
                .expect("response length");
            socket.write_all(&response).await.expect("response");
            socket.flush().await.expect("flush");
        });

        let response = agent_api
            .clone()
            .oneshot(post_exec(json!(signed_exec)))
            .await
            .expect("first exec");
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(body(response).await["stdout"], "exec-ok");
        assert_eq!(auth_rx.await.expect("auth"), "password");
        executor.await.expect("executor");

        let response = agent_api
            .oneshot(post_exec(json!(signed_exec)))
            .await
            .expect("replayed exec");
        assert_eq!(
            response.status(),
            StatusCode::UNAUTHORIZED,
            "a replayed exec request must be refused before the grant check"
        );
    }

    #[test]
    fn snmp_credential_fields_are_normalized_and_v3_only() {
        use std::collections::BTreeMap;
        let mut fields = BTreeMap::new();
        fields.insert("snmp_version".to_owned(), "v3".to_owned());
        fields.insert("snmp_auth_protocol".to_owned(), "SHA-256".to_owned());
        fields.insert("snmp_priv_protocol".to_owned(), "AES-128".to_owned());
        let normalized = credential_fields(ItemType::Snmp, Some(&fields)).expect("fields");
        assert_eq!(normalized["snmp_auth_protocol"], "sha256");
        assert_eq!(normalized["snmp_priv_protocol"], "aes128");

        fields.insert("snmp_version".to_owned(), "v2c".to_owned());
        assert!(credential_fields(ItemType::Snmp, Some(&fields)).is_err());

        fields.insert("snmp_version".to_owned(), "v3".to_owned());
        fields.insert("snmp_auth_protocol".to_owned(), "bogus".to_owned());
        assert!(credential_fields(ItemType::Snmp, Some(&fields)).is_err());
    }

    #[test]
    fn sudo_password_fields_are_allowed_only_for_password_and_ssh_credentials() {
        use std::collections::BTreeMap;
        let mut fields = BTreeMap::new();
        fields.insert("sudo_password".to_owned(), "sudo-secret".to_owned());
        assert!(credential_fields(ItemType::Password, Some(&fields)).is_ok());
        assert!(credential_fields(ItemType::SshKey, Some(&fields)).is_ok());
        assert!(credential_fields(ItemType::Token, Some(&fields)).is_err());
        assert!(credential_fields(ItemType::Cisco, Some(&fields)).is_err());

        let mut bad = BTreeMap::new();
        bad.insert("sudo_password".to_owned(), "line\nbreak".to_owned());
        assert!(credential_fields(ItemType::Password, Some(&bad)).is_err());
    }

    #[tokio::test]
    async fn snmp_request_returns_varbinds_without_the_secret() {
        use lotus_core::agent::{
            AgentRequest, GrantMode, SignedSnmpRequest, SnmpOperation, SnmpRequest,
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::UnixListener;
        use tokio::sync::oneshot;

        let (state, _dir) = state_with(Duration::from_secs(900));
        let gui = router(state.clone());
        let agent_api = agent_router(state.clone());
        let (cookie, csrf) = login_tokens(&gui).await;

        let create = authed(
            request(
                Method::POST,
                "/api/items",
                Some(json!({
                    "type": "snmp",
                    "name": "Core switch SNMP",
                    "username": "monitor",
                    "secret": "",
                    "fields": {
                        "snmp_version": "v3",
                        "snmp_auth_protocol": "sha256",
                        "snmp_auth_password": "auth-secret",
                        "snmp_priv_protocol": "aes128",
                        "snmp_priv_password": "priv-secret"
                    }
                })),
            ),
            &cookie,
            &csrf,
        );
        let response = gui.clone().oneshot(create).await.expect("create");
        assert_eq!(response.status(), StatusCode::CREATED);
        let item_id = body(response).await["id"].as_str().expect("id").to_owned();

        let create_asset = authed(
            request(
                Method::POST,
                "/api/assets",
                Some(json!({
                    "name": "core switch",
                    "kind": "host",
                    "address": "192.168.2.10",
                    "port": 0
                })),
            ),
            &cookie,
            &csrf,
        );
        let response = gui.clone().oneshot(create_asset).await.expect("asset");
        assert_eq!(response.status(), StatusCode::CREATED);
        let asset_id = body(response).await["asset"]["id"]
            .as_str()
            .expect("asset id")
            .to_owned();

        let align = authed(
            request(
                Method::POST,
                &format!("/api/items/{item_id}/assets"),
                Some(json!({"asset_ids": [asset_id]})),
            ),
            &cookie,
            &csrf,
        );
        assert_eq!(
            gui.clone().oneshot(align).await.expect("align").status(),
            StatusCode::OK
        );

        let enroll = authed(
            request(
                Method::POST,
                "/api/agents",
                Some(json!({"name": "snmp-agent"})),
            ),
            &cookie,
            &csrf,
        );
        let response = gui.clone().oneshot(enroll).await.expect("enroll");
        assert_eq!(response.status(), StatusCode::CREATED);
        let enrolled = body(response).await;
        let agent_id = enrolled["id"].as_str().expect("agent id").to_owned();
        let seed = hex::decode(enrolled["agent_seed"].as_str().expect("seed")).unwrap();
        let agent_key = AgentKey::from_seed(&seed).unwrap();

        let create_group = authed(
            request(
                Method::POST,
                "/api/groups",
                Some(json!({
                    "name": "SNMP environment",
                    "item_ids": [item_id],
                    "agent_ids": [agent_id],
                    "asset_ids": [asset_id]
                })),
            ),
            &cookie,
            &csrf,
        );
        assert_eq!(
            gui.clone()
                .oneshot(create_group)
                .await
                .expect("group")
                .status(),
            StatusCode::CREATED
        );

        let policy = authed(
            request(
                Method::POST,
                "/api/policies",
                Some(json!({
                    "agent_id": agent_id,
                    "item_id": item_id,
                    "mode": "grant",
                    "high_risk": false
                })),
            ),
            &cookie,
            &csrf,
        );
        assert_eq!(
            gui.clone().oneshot(policy).await.expect("policy").status(),
            StatusCode::OK
        );

        let grant_request = AgentRequest {
            agent_id: agent_id.clone(),
            item_id: item_id.clone(),
            mode: GrantMode::Grant,
            purpose: "snmp test".into(),
            ttl_s: 60,
            nonce: "snmp-grant-nonce".into(),
            issued_at: now_unix().expect("clock"),
        };
        let signed_grant = SignedAgentRequest {
            signature: agent_key.sign(&grant_request).unwrap(),
            request: grant_request,
        };
        let response = agent_api
            .clone()
            .oneshot(add_header(
                request(Method::POST, "/agent/request", Some(json!(signed_grant))),
                "x-lotus-agent",
                &agent_id,
            ))
            .await
            .expect("grant");
        assert_eq!(response.status(), StatusCode::OK);
        let grant_id = body(response).await["grant_id"]
            .as_str()
            .expect("grant id")
            .to_owned();

        let snmp_request = SnmpRequest {
            agent_id: agent_id.clone(),
            item_id,
            grant_id,
            asset_id,
            target: String::new(),
            port: 0,
            operation: SnmpOperation::Get,
            oids: vec!["1.3.6.1.2.1.1.1.0".into()],
            nonce: "snmp-request-nonce".into(),
            issued_at: now_unix().expect("clock"),
            timeout_s: 5,
        };
        let signed_snmp = SignedSnmpRequest {
            signature: agent_key.sign(&snmp_request).unwrap(),
            request: snmp_request,
        };

        let listener = UnixListener::bind(&*state.exec_socket).expect("fake executor");
        let (request_tx, request_rx) = oneshot::channel();
        let executor = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let mut length = [0u8; 4];
            socket.read_exact(&mut length).await.expect("length");
            let mut body = vec![0u8; u32::from_be_bytes(length) as usize];
            socket.read_exact(&mut body).await.expect("body");
            let request: Value = serde_json::from_slice(&body).expect("executor request");
            let _ = request_tx.send(request);
            let stdout = json!({
                "operation": "get",
                "varbinds": [{
                    "oid": "1.3.6.1.2.1.1.1.0",
                    "type": "octet_string",
                    "value": "Lotus switch"
                }],
                "truncated": false
            })
            .to_string();
            let response = serde_json::to_vec(&json!({
                "status": 0,
                "stdout": stdout,
                "stderr": "",
                "error": null
            }))
            .expect("response");
            socket
                .write_all(&(response.len() as u32).to_be_bytes())
                .await
                .expect("response length");
            socket.write_all(&response).await.expect("response");
            socket.flush().await.expect("flush");
        });

        let response = agent_api
            .oneshot(add_header(
                request(Method::POST, "/agent/snmp", Some(json!(signed_snmp))),
                "x-lotus-agent",
                &agent_id,
            ))
            .await
            .expect("snmp");
        assert_eq!(response.status(), StatusCode::OK);
        let payload = body(response).await;
        assert_eq!(payload["status"], 0);
        assert_eq!(payload["result"]["varbinds"][0]["value"], "Lotus switch");
        assert!(
            !payload.to_string().contains("auth-secret")
                && !payload.to_string().contains("priv-secret")
        );
        let forwarded = request_rx.await.expect("forwarded");
        assert_eq!(forwarded["kind"], "snmp");
        assert_eq!(forwarded["snmp"]["auth_protocol"], "sha256");
        assert_eq!(forwarded["snmp"]["priv_protocol"], "aes128");
        assert_eq!(forwarded["port"], 161, "SNMP defaults to UDP 161");
        executor.await.expect("executor");
    }

    #[test]
    fn lock_drops_the_audit_key() {
        let (state, dir) = state_with(Duration::from_secs(900));
        let audit = AuditLog::create(dir.path().join("audit"), lotus_core::AuditKey::generate())
            .expect("audit");
        {
            let mut inner = state.lock_inner();
            inner.audit = Some(audit);
        }
        {
            let mut inner = state.lock_inner();
            lock_now(&mut inner, "test");
            assert!(inner.audit.is_none(), "locked daemon retains AuditLog");
            assert!(inner.vault.is_none());
            assert!(inner.signing_key.is_none());
        }
    }

    #[tokio::test]
    async fn unlock_failures_are_rate_limited_and_logged_before_first_unlock() {
        let (state, dir) = state_with(Duration::from_secs(900));
        let app = router(state);
        let (cookie, csrf) = login_tokens(&app).await;

        let lock = authed(request(Method::POST, "/api/lock", None), &cookie, &csrf);
        let response = app.clone().oneshot(lock).await.expect("lock");
        assert_eq!(response.status(), StatusCode::OK);

        let status = app
            .clone()
            .oneshot(request(Method::GET, "/api/status", None))
            .await
            .expect("status");
        let login_csrf = body(status).await["login_csrf"]
            .as_str()
            .expect("login csrf")
            .to_owned();

        let bad_unlock = || {
            add_header(
                request(
                    Method::POST,
                    "/api/unlock",
                    Some(json!({"passphrase": "definitely not the passphrase"})),
                ),
                CSRF_HEADER,
                &login_csrf,
            )
        };
        for attempt in 1..=10 {
            let response = app
                .clone()
                .oneshot(bad_unlock())
                .await
                .expect("failed unlock");
            assert_eq!(
                response.status(),
                StatusCode::UNAUTHORIZED,
                "attempt {attempt}"
            );
        }
        let response = app.oneshot(bad_unlock()).await.expect("rate limited");
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);

        let preauth = std::fs::read_to_string(dir.path().join("preauth.jsonl"))
            .expect("pre-auth log exists before first unlock");
        assert!(preauth.contains("\"reason\":\"bad_passphrase\""));
        assert!(preauth.lines().count() >= 10);
    }

    #[tokio::test]
    async fn enrollment_requests_are_rate_limited() {
        let (state, _dir) = state_with(Duration::from_secs(900));
        let agent_api = agent_router(state);
        for attempt in 1..=10 {
            let signing = AgentKey::generate();
            let kem = lotus_core::kem::AgentKemKey::generate();
            let body = json!({
                "name": format!("rate-agent-{attempt}"),
                "public_key": signing.verifying_key_hex(),
                "kem_public_key": kem.public_key_hex(),
                "nonce": format!("rate-nonce-{attempt:016}")
            });
            let response = agent_api
                .clone()
                .oneshot(request(Method::POST, "/agent/enroll/request", Some(body)))
                .await
                .expect("enrollment");
            assert_eq!(response.status(), StatusCode::CREATED, "attempt {attempt}");
        }
        let signing = AgentKey::generate();
        let kem = lotus_core::kem::AgentKemKey::generate();
        let response = agent_api
            .oneshot(request(
                Method::POST,
                "/agent/enroll/request",
                Some(json!({
                    "name": "rate-agent-11",
                    "public_key": signing.verifying_key_hex(),
                    "kem_public_key": kem.public_key_hex(),
                    "nonce": "rate-nonce-000000000011"
                })),
            ))
            .await
            .expect("rate limited enrollment");
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    }

    #[tokio::test]
    async fn locked_daemon_refuses_item_paths() {
        let (state, _dir) = state_with(Duration::from_secs(900));
        let app = router(state);
        let response = app
            .oneshot(request(Method::GET, "/api/items", None))
            .await
            .expect("items");
        assert_eq!(response.status(), StatusCode::LOCKED);
        assert_eq!(body(response).await["error"], "locked");
    }

    #[tokio::test]
    async fn unlock_list_reveal_lock_round_trip() {
        let (state, _dir) = state_with(Duration::from_secs(900));
        let app = router(state.clone());
        let (cookie, csrf) = login_tokens(&app).await;

        let create = authed(
            request(
                Method::POST,
                "/api/items",
                Some(json!({
                    "type": "password",
                    "name": "Example",
                    "username": "sam",
                    "secret": "correct horse battery staple"
                })),
            ),
            &cookie,
            &csrf,
        );
        let response = app.clone().oneshot(create).await.expect("create");
        assert_eq!(response.status(), StatusCode::CREATED);
        let item_id = body(response).await["id"].as_str().expect("id").to_owned();

        let list = add_header(request(Method::GET, "/api/items", None), "cookie", &cookie);
        let response = app.clone().oneshot(list).await.expect("list");
        assert_eq!(response.status(), StatusCode::OK);
        let list_body = body(response).await;
        assert_eq!(
            list_body["items"][0]["name"], "Example",
            "list body: {list_body}"
        );
        assert_eq!(
            list_body["items"][0]["has_asset_alignment"], false,
            "a credential without a target alignment must not claim a brokered path"
        );

        let reveal = authed(
            request(Method::POST, &format!("/api/items/{item_id}/reveal"), None),
            &cookie,
            &csrf,
        );
        let response = app.clone().oneshot(reveal).await.expect("reveal");
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            body(response).await["secret"],
            "correct horse battery staple"
        );

        let lock = authed(request(Method::POST, "/api/lock", None), &cookie, &csrf);
        let response = app.clone().oneshot(lock).await.expect("lock");
        assert_eq!(response.status(), StatusCode::OK);
        {
            let inner = state.lock_inner();
            assert!(inner.vault.is_none());
            assert!(inner.audit.is_none(), "locked daemon retains AuditLog");
            assert!(inner.signing_key.is_none());
        }

        let reveal = authed(
            request(Method::POST, &format!("/api/items/{item_id}/reveal"), None),
            &cookie,
            &csrf,
        );
        let response = app.oneshot(reveal).await.expect("locked reveal");
        assert_eq!(response.status(), StatusCode::LOCKED);
    }

    #[tokio::test]
    async fn audit_events_page_backwards_with_a_cursor() {
        let (state, _dir) = state_with(Duration::from_secs(900));
        let app = router(state);
        let (cookie, csrf) = login_tokens(&app).await;
        for index in 0..3 {
            let create = authed(
                request(
                    Method::POST,
                    "/api/items",
                    Some(json!({
                        "type": "note",
                        "name": format!("Paged {index}"),
                        "secret": "x"
                    })),
                ),
                &cookie,
                &csrf,
            );
            let response = app.clone().oneshot(create).await.expect("create");
            assert_eq!(response.status(), StatusCode::CREATED);
        }

        let first = add_header(
            request(Method::GET, "/api/events?limit=2", None),
            "cookie",
            &cookie,
        );
        let response = app.clone().oneshot(first).await.expect("first page");
        assert_eq!(response.status(), StatusCode::OK);
        let first = body(response).await;
        let first_events = first["events"].as_array().expect("events").clone();
        assert_eq!(first_events.len(), 2);
        let cursor = first["next_before"].as_u64().expect("next cursor");
        assert!(cursor > 0);

        let second = add_header(
            request(
                Method::GET,
                &format!("/api/events?limit=2&before={cursor}"),
                None,
            ),
            "cookie",
            &cookie,
        );
        let response = app.clone().oneshot(second).await.expect("second page");
        let second = body(response).await;
        let second_events = second["events"].as_array().expect("events");
        assert_eq!(second_events.len(), 2);
        assert!(
            second_events
                .iter()
                .all(|event| event["seq"].as_u64().expect("seq") < cursor)
        );
        assert_ne!(first_events[1]["seq"], second_events[0]["seq"]);
    }

    #[tokio::test]
    async fn host_origin_and_csrf_probes_fail() {
        let (state, _dir) = state_with(Duration::from_secs(900));
        let app = router(state);

        let bad_host = HttpRequest::builder()
            .method(Method::GET)
            .uri("/api/status")
            .header(header::HOST, "evil.example")
            .body(Body::empty())
            .expect("request");
        let response = app.clone().oneshot(bad_host).await.expect("host");
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);

        let status = app
            .clone()
            .oneshot(request(Method::GET, "/api/status", None))
            .await
            .expect("status");
        let login_csrf = body(status).await["login_csrf"]
            .as_str()
            .expect("token")
            .to_owned();

        let bad_origin = HttpRequest::builder()
            .method(Method::POST)
            .uri("/api/unlock")
            .header(header::HOST, "localhost:8710")
            .header(header::ORIGIN, "http://evil.example")
            .header(CSRF_HEADER, &login_csrf)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"passphrase":"whatever"}"#))
            .expect("request");
        let response = app.clone().oneshot(bad_origin).await.expect("origin");
        assert_eq!(response.status(), StatusCode::FORBIDDEN);

        let forwarded_origin = HttpRequest::builder()
            .method(Method::POST)
            .uri("/api/unlock")
            .header(header::HOST, "localhost:8710")
            .header("x-forwarded-host", "vault.example:8710")
            .header(header::ORIGIN, "https://vault.example:8710")
            .header(CSRF_HEADER, &login_csrf)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"passphrase":"whatever"}"#))
            .expect("request");
        let response = app
            .clone()
            .oneshot(forwarded_origin)
            .await
            .expect("forwarded origin");
        assert_ne!(response.status(), StatusCode::FORBIDDEN);

        let port_origin = HttpRequest::builder()
            .method(Method::POST)
            .uri("/api/unlock")
            .header(header::HOST, "localhost:8710")
            .header(header::ORIGIN, "https://localhost:9443")
            .header(CSRF_HEADER, &login_csrf)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"passphrase":"whatever"}"#))
            .expect("request");
        let response = app.clone().oneshot(port_origin).await.expect("port origin");
        assert_ne!(response.status(), StatusCode::FORBIDDEN);

        let (cookie, _csrf) = login_tokens(&app).await;
        let no_csrf = add_header(request(Method::POST, "/api/lock", None), "cookie", &cookie);
        let response = app.oneshot(no_csrf).await.expect("csrf");
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn layout_list_is_a_read_and_does_not_require_csrf() {
        let (state, _dir) = state_with(Duration::from_secs(900));
        let app = router(state);
        let (cookie, _csrf) = login_tokens(&app).await;
        let response = app
            .clone()
            .oneshot(add_header(
                request(Method::GET, "/api/layouts", None),
                "cookie",
                &cookie,
            ))
            .await
            .expect("layouts");
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn agent_proxy_attaches_secret_and_refuses_second_use() {
        use lotus_core::agent::{AgentRequest, GrantMode, ProxyRequest};
        use lotus_core::{SignedAgentRequest, SignedProxyRequest};

        async fn proxy_echo(headers: HeaderMap) -> Json<Value> {
            let secret = headers
                .get("x-test-secret")
                .and_then(|value| value.to_str().ok())
                .unwrap_or("");
            Json(json!({"seen": secret}))
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listen");
        let address = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let app = Router::new().route("/echo", post(proxy_echo));
            let _ = axum::serve(listener, app).await;
        });

        let (state, _dir) = state_with(Duration::from_secs(900));
        let gui = router(state.clone());
        let agent_api = agent_router(state.clone());
        let (cookie, csrf) = login_tokens(&gui).await;

        let create = authed(
            request(
                Method::POST,
                "/api/items",
                Some(json!({
                    "type": "token",
                    "name": "Proxy item",
                    "secret": "proxy-secret-value"
                })),
            ),
            &cookie,
            &csrf,
        );
        let response = gui.clone().oneshot(create).await.expect("create");
        assert_eq!(response.status(), StatusCode::CREATED);
        let item_id = body(response).await["id"].as_str().expect("id").to_owned();

        let enroll = authed(
            request(
                Method::POST,
                "/api/agents",
                Some(json!({"name": "proxy-agent"})),
            ),
            &cookie,
            &csrf,
        );
        let response = gui.clone().oneshot(enroll).await.expect("enroll");
        let enrolled = body(response).await;
        let agent_id = enrolled["id"].as_str().expect("agent id").to_owned();
        let seed = hex::decode(enrolled["agent_seed"].as_str().expect("seed")).unwrap();
        let agent_key = AgentKey::from_seed(&seed).unwrap();

        let policy = authed(
            request(
                Method::POST,
                "/api/policies",
                Some(json!({
                    "agent_id": agent_id,
                    "item_id": item_id,
                    "mode": "proxy",
                    "high_risk": false,
                    "allowed_hosts": [format!("127.0.0.1:{}", address.port())],
                    "allowed_paths": ["/echo"],
                    "allowed_methods": ["POST"],
                    "proxy_header": "x-test-secret"
                })),
            ),
            &cookie,
            &csrf,
        );
        assert_eq!(
            gui.clone().oneshot(policy).await.expect("policy").status(),
            StatusCode::OK
        );

        let request_grant = AgentRequest {
            agent_id: agent_id.clone(),
            item_id: item_id.clone(),
            mode: GrantMode::Proxy,
            purpose: "proxy test".into(),
            ttl_s: 60,
            nonce: "proxy-grant".into(),
            issued_at: now_unix().expect("clock"),
        };
        let signed = SignedAgentRequest {
            signature: agent_key.sign(&request_grant).unwrap(),
            request: request_grant,
        };
        let post_agent = |path: &str, body: Value| {
            add_header(
                request(Method::POST, path, Some(body)),
                "x-lotus-agent",
                &agent_id,
            )
        };
        let response = agent_api
            .clone()
            .oneshot(post_agent("/agent/request", json!(signed)))
            .await
            .expect("grant");
        assert_eq!(response.status(), StatusCode::OK);
        let grant = body(response).await;
        let grant_id = grant["grant_id"].as_str().expect("grant id").to_owned();
        assert_eq!(grant["status"], "active");

        let proxy_request = ProxyRequest {
            agent_id: agent_id.clone(),
            grant_id: grant_id.clone(),
            method: "POST".into(),
            url: format!("http://127.0.0.1:{}/echo", address.port()),
            body: Some("hello".into()),
            nonce: "proxy-call".into(),
            issued_at: now_unix().expect("clock"),
        };
        let signed_proxy = SignedProxyRequest {
            signature: agent_key.sign(&proxy_request).unwrap(),
            request: proxy_request,
        };
        let response = agent_api
            .clone()
            .oneshot(post_agent("/agent/proxy", json!(signed_proxy)))
            .await
            .expect("proxy");
        assert_eq!(response.status(), StatusCode::OK);
        let proxied = body(response).await;
        assert!(
            proxied["body"]
                .as_str()
                .unwrap_or("")
                .contains("proxy-secret-value")
        );

        let replay_request = ProxyRequest {
            agent_id: agent_id.clone(),
            grant_id,
            method: "POST".into(),
            url: format!("http://127.0.0.1:{}/echo", address.port()),
            body: None,
            nonce: "proxy-replay".into(),
            issued_at: now_unix().expect("clock"),
        };
        let replay = SignedProxyRequest {
            signature: agent_key.sign(&replay_request).unwrap(),
            request: replay_request,
        };
        let response = agent_api
            .oneshot(post_agent("/agent/proxy", json!(replay)))
            .await
            .expect("proxy replay");
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn agent_proxy_uses_a_network_asset_and_environment_access() {
        use lotus_core::agent::{AgentRequest, GrantMode, ProxyRequest};
        use lotus_core::{SignedAgentRequest, SignedProxyRequest};

        async fn proxy_echo(headers: HeaderMap) -> Json<Value> {
            let secret = headers
                .get("x-test-secret")
                .and_then(|value| value.to_str().ok())
                .unwrap_or("");
            Json(json!({"seen": secret}))
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listen");
        let address = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let app = Router::new().route("/echo", post(proxy_echo));
            let _ = axum::serve(listener, app).await;
        });

        let (state, _dir) = state_with(Duration::from_secs(900));
        let gui = router(state.clone());
        let agent_api = agent_router(state.clone());
        let (cookie, csrf) = login_tokens(&gui).await;

        let item = authed(
            request(
                Method::POST,
                "/api/items",
                Some(json!({
                    "type": "token",
                    "name": "Asset proxy item",
                    "secret": "asset-proxy-secret"
                })),
            ),
            &cookie,
            &csrf,
        );
        let response = gui.clone().oneshot(item).await.expect("item");
        assert_eq!(response.status(), StatusCode::CREATED);
        let item_id = body(response).await["id"].as_str().expect("id").to_owned();

        let asset = authed(
            request(
                Method::POST,
                "/api/assets",
                Some(json!({
                    "name": "Echo network",
                    "kind": "network",
                    "address": "127.0.0.0/8"
                })),
            ),
            &cookie,
            &csrf,
        );
        let response = gui.clone().oneshot(asset).await.expect("asset");
        assert_eq!(response.status(), StatusCode::CREATED);
        let asset_id = body(response).await["asset"]["id"]
            .as_str()
            .expect("asset id")
            .to_owned();

        let align = authed(
            request(
                Method::POST,
                &format!("/api/items/{item_id}/assets"),
                Some(json!({"asset_ids": [asset_id]})),
            ),
            &cookie,
            &csrf,
        );
        assert_eq!(
            gui.clone().oneshot(align).await.expect("align").status(),
            StatusCode::OK
        );

        let enroll = authed(
            request(
                Method::POST,
                "/api/agents",
                Some(json!({"name": "asset-proxy-agent"})),
            ),
            &cookie,
            &csrf,
        );
        let response = gui.clone().oneshot(enroll).await.expect("enroll");
        let enrolled = body(response).await;
        let agent_id = enrolled["id"].as_str().expect("agent id").to_owned();
        let seed = hex::decode(enrolled["agent_seed"].as_str().expect("seed")).unwrap();
        let agent_key = AgentKey::from_seed(&seed).unwrap();

        let group = authed(
            request(
                Method::POST,
                "/api/groups",
                Some(json!({
                    "name": "Asset proxy environment",
                    "access_mode": "brokered",
                    "item_ids": [item_id],
                    "agent_ids": [agent_id],
                    "asset_ids": [asset_id]
                })),
            ),
            &cookie,
            &csrf,
        );
        let response = gui.clone().oneshot(group).await.expect("group");
        assert_eq!(response.status(), StatusCode::CREATED);

        let policy = authed(
            request(
                Method::POST,
                "/api/policies",
                Some(json!({
                    "agent_id": agent_id,
                    "item_id": item_id,
                    "mode": "proxy",
                    "asset_id": asset_id,
                    "allowed_methods": ["POST"],
                    "proxy_header": "x-test-secret"
                })),
            ),
            &cookie,
            &csrf,
        );
        assert_eq!(
            gui.clone().oneshot(policy).await.expect("policy").status(),
            StatusCode::OK
        );

        let request_grant = AgentRequest {
            agent_id: agent_id.clone(),
            item_id: item_id.clone(),
            mode: GrantMode::Proxy,
            purpose: "asset proxy test".into(),
            ttl_s: 60,
            nonce: "asset-proxy-grant".into(),
            issued_at: now_unix().expect("clock"),
        };
        let signed = SignedAgentRequest {
            signature: agent_key.sign(&request_grant).unwrap(),
            request: request_grant,
        };
        let post_agent = |path: &str, body: Value| {
            add_header(
                request(Method::POST, path, Some(body)),
                "x-lotus-agent",
                &agent_id,
            )
        };
        let response = agent_api
            .clone()
            .oneshot(post_agent("/agent/request", json!(signed)))
            .await
            .expect("grant");
        assert_eq!(response.status(), StatusCode::OK);
        let grant_id = body(response).await["grant_id"]
            .as_str()
            .expect("grant id")
            .to_owned();

        let proxy_request = ProxyRequest {
            agent_id: agent_id.clone(),
            grant_id,
            method: "POST".into(),
            url: format!("http://127.0.0.1:{}/echo", address.port()),
            body: Some("hello".into()),
            nonce: "asset-proxy-call".into(),
            issued_at: now_unix().expect("clock"),
        };
        let signed_proxy = SignedProxyRequest {
            signature: agent_key.sign(&proxy_request).unwrap(),
            request: proxy_request,
        };
        let response = agent_api
            .oneshot(post_agent("/agent/proxy", json!(signed_proxy)))
            .await
            .expect("proxy");
        assert_eq!(response.status(), StatusCode::OK);
        assert!(
            body(response).await["body"]
                .as_str()
                .unwrap_or("")
                .contains("asset-proxy-secret")
        );
    }

    #[tokio::test]
    async fn agent_proxy_auto_route_uses_asset_alignment_without_a_proxy_policy() {
        use lotus_core::agent::{AgentRequest, GrantMode, ProxyRequest};
        use lotus_core::{SignedAgentRequest, SignedProxyRequest};

        async fn proxy_echo(headers: HeaderMap) -> Json<Value> {
            let authorized = headers
                .get("authorization")
                .and_then(|value| value.to_str().ok())
                .is_some_and(|value| value == "auto-route-secret")
                || headers
                    .get("x-api-key")
                    .and_then(|value| value.to_str().ok())
                    .is_some_and(|value| value == "Token api-token-secret");
            Json(json!({"authorized": authorized}))
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listen");
        let address = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let app = Router::new().route("/echo", post(proxy_echo)).route(
                "/redirect",
                axum::routing::get(|| async { (StatusCode::FOUND, [(header::LOCATION, "/echo")]) }),
            );
            let _ = axum::serve(listener, app).await;
        });

        let (state, _dir) = state_with(Duration::from_secs(900));
        let gui = router(state.clone());
        let agent_api = agent_router(state.clone());
        let (cookie, csrf) = login_tokens(&gui).await;

        let item = authed(
            request(
                Method::POST,
                "/api/items",
                Some(json!({
                    "type": "token",
                    "name": "Auto proxy item",
                    "secret": "auto-route-secret"
                })),
            ),
            &cookie,
            &csrf,
        );
        let response = gui.clone().oneshot(item).await.expect("item");
        assert_eq!(response.status(), StatusCode::CREATED);
        let item_id = body(response).await["id"].as_str().expect("id").to_owned();

        let asset = authed(
            request(
                Method::POST,
                "/api/assets",
                Some(json!({
                    "name": "Auto proxy network",
                    "kind": "network",
                    "address": "127.0.0.0/8"
                })),
            ),
            &cookie,
            &csrf,
        );
        let response = gui.clone().oneshot(asset).await.expect("asset");
        assert_eq!(response.status(), StatusCode::CREATED);
        let asset_id = body(response).await["asset"]["id"]
            .as_str()
            .expect("asset id")
            .to_owned();

        let align = authed(
            request(
                Method::POST,
                &format!("/api/items/{item_id}/assets"),
                Some(json!({"asset_ids": [asset_id]})),
            ),
            &cookie,
            &csrf,
        );
        assert_eq!(
            gui.clone().oneshot(align).await.expect("align").status(),
            StatusCode::OK
        );

        let enroll = authed(
            request(
                Method::POST,
                "/api/agents",
                Some(json!({"name": "auto-proxy-agent"})),
            ),
            &cookie,
            &csrf,
        );
        let response = gui.clone().oneshot(enroll).await.expect("enroll");
        let enrolled = body(response).await;
        let agent_id = enrolled["id"].as_str().expect("agent id").to_owned();
        let seed = hex::decode(enrolled["agent_seed"].as_str().expect("seed")).unwrap();
        let agent_key = AgentKey::from_seed(&seed).unwrap();

        let group = authed(
            request(
                Method::POST,
                "/api/groups",
                Some(json!({
                    "name": "Auto proxy environment",
                    "access_mode": "brokered",
                    "item_ids": [item_id],
                    "agent_ids": [agent_id],
                    "asset_ids": [asset_id]
                })),
            ),
            &cookie,
            &csrf,
        );
        let response = gui.clone().oneshot(group).await.expect("group");
        assert_eq!(response.status(), StatusCode::CREATED);
        let group_id = body(response).await["group"]["id"]
            .as_str()
            .expect("group id")
            .to_owned();

        let apply = authed(
            request(Method::POST, &format!("/api/groups/{group_id}/apply"), None),
            &cookie,
            &csrf,
        );
        assert_eq!(
            gui.clone().oneshot(apply).await.expect("apply").status(),
            StatusCode::OK
        );

        let post_agent = |path: &str, body: Value| {
            add_header(
                request(Method::POST, path, Some(body)),
                "x-lotus-agent",
                &agent_id,
            )
        };

        for (ttl_s, nonce) in [
            (0u64, "auto-proxy-ttl-zero"),
            (3601u64, "auto-proxy-ttl-long"),
        ] {
            let bounded = AgentRequest {
                agent_id: agent_id.clone(),
                item_id: item_id.clone(),
                mode: GrantMode::Proxy,
                purpose: "ttl bounds".into(),
                ttl_s,
                nonce: nonce.into(),
                issued_at: now_unix().expect("clock"),
            };
            let signed = SignedAgentRequest {
                signature: agent_key.sign(&bounded).unwrap(),
                request: bounded,
            };
            let response = agent_api
                .clone()
                .oneshot(post_agent("/agent/request", json!(signed)))
                .await
                .expect("ttl request");
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        }

        let canary_item = authed(
            request(
                Method::POST,
                "/api/items",
                Some(json!({
                    "type": "token",
                    "name": "Canary token",
                    "secret": "canary-secret",
                    "canary": true
                })),
            ),
            &cookie,
            &csrf,
        );
        let response = gui.clone().oneshot(canary_item).await.expect("canary item");
        assert_eq!(response.status(), StatusCode::CREATED);
        let canary_id = body(response).await["id"]
            .as_str()
            .expect("canary id")
            .to_owned();
        let canary_request = AgentRequest {
            agent_id: agent_id.clone(),
            item_id: canary_id,
            mode: GrantMode::Proxy,
            purpose: "canary test".into(),
            ttl_s: 60,
            nonce: "auto-proxy-canary".into(),
            issued_at: now_unix().expect("clock"),
        };
        let signed = SignedAgentRequest {
            signature: agent_key.sign(&canary_request).unwrap(),
            request: canary_request,
        };
        let response = agent_api
            .clone()
            .oneshot(post_agent("/agent/request", json!(signed)))
            .await
            .expect("canary request");
        assert_eq!(response.status(), StatusCode::FORBIDDEN);

        let grant_request = AgentRequest {
            agent_id: agent_id.clone(),
            item_id: item_id.clone(),
            mode: GrantMode::Proxy,
            purpose: "automatic proxy route test".into(),
            ttl_s: 60,
            nonce: "auto-proxy-grant".into(),
            issued_at: now_unix().expect("clock"),
        };
        let signed = SignedAgentRequest {
            signature: agent_key.sign(&grant_request).unwrap(),
            request: grant_request,
        };
        let post_agent = |path: &str, body: Value| {
            add_header(
                request(Method::POST, path, Some(body)),
                "x-lotus-agent",
                &agent_id,
            )
        };
        let response = agent_api
            .clone()
            .oneshot(post_agent("/agent/request", json!(signed)))
            .await
            .expect("grant");
        assert_eq!(response.status(), StatusCode::OK);
        let grant_id = body(response).await["grant_id"]
            .as_str()
            .expect("grant id")
            .to_owned();

        let proxy_request = ProxyRequest {
            agent_id: agent_id.clone(),
            grant_id,
            method: "POST".into(),
            url: format!("http://127.0.0.1:{}/echo", address.port()),
            body: Some("hello".into()),
            nonce: "auto-proxy-call".into(),
            issued_at: now_unix().expect("clock"),
        };
        let signed_proxy = SignedProxyRequest {
            signature: agent_key.sign(&proxy_request).unwrap(),
            request: proxy_request,
        };
        let response = agent_api
            .clone()
            .oneshot(post_agent("/agent/proxy", json!(signed_proxy)))
            .await
            .expect("proxy");
        assert_eq!(response.status(), StatusCode::OK);
        let proxied = body(response).await;
        let upstream = proxied["body"].as_str().expect("proxy body");
        assert!(
            upstream.contains("\"authorized\":true") || upstream.contains("\"authorized\": true"),
            "upstream did not receive the automatic Authorization header: {upstream}"
        );

        let api_token_item = authed(
            request(
                Method::POST,
                "/api/items",
                Some(json!({
                    "type": "token",
                    "name": "API header token",
                    "secret": "api-token-secret",
                    "header": "x-api-key",
                    "prefix": "Token"
                })),
            ),
            &cookie,
            &csrf,
        );
        let response = gui
            .clone()
            .oneshot(api_token_item)
            .await
            .expect("api token item");
        assert_eq!(response.status(), StatusCode::CREATED);
        let api_token_id = body(response).await["id"]
            .as_str()
            .expect("api token id")
            .to_owned();
        let align_api_token = authed(
            request(
                Method::POST,
                &format!("/api/items/{api_token_id}/assets"),
                Some(json!({"asset_ids": [asset_id]})),
            ),
            &cookie,
            &csrf,
        );
        assert_eq!(
            gui.clone()
                .oneshot(align_api_token)
                .await
                .expect("align api token")
                .status(),
            StatusCode::OK
        );
        let update_group = authed(
            request(
                Method::POST,
                &format!("/api/groups/{group_id}"),
                Some(json!({
                    "name": "Auto proxy environment",
                    "access_mode": "brokered",
                    "item_ids": [item_id, api_token_id],
                    "agent_ids": [agent_id],
                    "asset_ids": [asset_id]
                })),
            ),
            &cookie,
            &csrf,
        );
        assert_eq!(
            gui.clone()
                .oneshot(update_group)
                .await
                .expect("update group")
                .status(),
            StatusCode::OK
        );
        let apply_group = authed(
            request(Method::POST, &format!("/api/groups/{group_id}/apply"), None),
            &cookie,
            &csrf,
        );
        assert_eq!(
            gui.clone()
                .oneshot(apply_group)
                .await
                .expect("reapply group")
                .status(),
            StatusCode::OK
        );
        let api_token_policy = authed(
            request(
                Method::POST,
                "/api/policies",
                Some(json!({
                    "agent_id": agent_id,
                    "item_id": api_token_id,
                    "mode": "grant"
                })),
            ),
            &cookie,
            &csrf,
        );
        assert_eq!(
            gui.clone()
                .oneshot(api_token_policy)
                .await
                .expect("api token policy")
                .status(),
            StatusCode::OK
        );
        let api_token_grant_request = AgentRequest {
            agent_id: agent_id.clone(),
            item_id: api_token_id,
            mode: GrantMode::Proxy,
            purpose: "custom API token header test".into(),
            ttl_s: 60,
            nonce: "api-token-header-grant".into(),
            issued_at: now_unix().expect("clock"),
        };
        let api_token_grant = SignedAgentRequest {
            signature: agent_key.sign(&api_token_grant_request).unwrap(),
            request: api_token_grant_request,
        };
        let response = agent_api
            .clone()
            .oneshot(post_agent("/agent/request", json!(api_token_grant)))
            .await
            .expect("api token grant");
        assert_eq!(response.status(), StatusCode::OK);
        let api_token_grant_id = body(response).await["grant_id"]
            .as_str()
            .expect("api token grant id")
            .to_owned();
        let api_token_proxy = ProxyRequest {
            agent_id: agent_id.clone(),
            grant_id: api_token_grant_id,
            method: "POST".into(),
            url: format!("http://127.0.0.1:{}/echo", address.port()),
            body: Some("hello".into()),
            nonce: "api-token-header-call".into(),
            issued_at: now_unix().expect("clock"),
        };
        let api_token_signed_proxy = SignedProxyRequest {
            signature: agent_key.sign(&api_token_proxy).unwrap(),
            request: api_token_proxy,
        };
        let response = agent_api
            .clone()
            .oneshot(post_agent("/agent/proxy", json!(api_token_signed_proxy)))
            .await
            .expect("api token proxy");
        let status = response.status();
        let proxied = body(response).await;
        assert_eq!(status, StatusCode::OK, "{proxied}");
        let upstream = proxied["body"].as_str().expect("api token body");
        assert!(
            upstream.contains("\"authorized\":true") || upstream.contains("\"authorized\": true"),
            "upstream did not receive X-Api-Key: Token api-token-secret: {upstream}"
        );

        let outside_grant_request = AgentRequest {
            agent_id: agent_id.clone(),
            item_id: item_id.clone(),
            mode: GrantMode::Proxy,
            purpose: "automatic proxy route outside asset".into(),
            ttl_s: 60,
            nonce: "auto-proxy-outside-grant".into(),
            issued_at: now_unix().expect("clock"),
        };
        let outside_grant = SignedAgentRequest {
            signature: agent_key.sign(&outside_grant_request).unwrap(),
            request: outside_grant_request,
        };
        let response = agent_api
            .clone()
            .oneshot(post_agent("/agent/request", json!(outside_grant)))
            .await
            .expect("outside grant");
        assert_eq!(response.status(), StatusCode::OK);
        let outside_grant_id = body(response).await["grant_id"]
            .as_str()
            .expect("outside grant id")
            .to_owned();
        let outside_proxy_request = ProxyRequest {
            agent_id: agent_id.clone(),
            grant_id: outside_grant_id,
            method: "POST".into(),
            url: "http://192.0.2.1:9/echo".into(),
            body: Some("hello".into()),
            nonce: "auto-proxy-outside-call".into(),
            issued_at: now_unix().expect("clock"),
        };
        let outside_proxy = SignedProxyRequest {
            signature: agent_key.sign(&outside_proxy_request).unwrap(),
            request: outside_proxy_request,
        };
        let response = agent_api
            .clone()
            .oneshot(post_agent("/agent/proxy", json!(outside_proxy)))
            .await
            .expect("outside proxy");
        assert_eq!(
            response.status(),
            StatusCode::FORBIDDEN,
            "a URL outside the aligned asset must not receive an automatic route"
        );

        let unaligned = authed(
            request(
                Method::POST,
                "/api/items",
                Some(json!({
                    "type": "token",
                    "name": "Unaligned auto proxy item",
                    "secret": "unaligned-secret"
                })),
            ),
            &cookie,
            &csrf,
        );
        let response = gui
            .clone()
            .oneshot(unaligned)
            .await
            .expect("unaligned item");
        assert_eq!(response.status(), StatusCode::CREATED);
        let unaligned_id = body(response).await["id"]
            .as_str()
            .expect("unaligned id")
            .to_owned();
        let unaligned_policy = authed(
            request(
                Method::POST,
                "/api/policies",
                Some(json!({
                    "agent_id": agent_id,
                    "item_id": unaligned_id,
                    "mode": "grant"
                })),
            ),
            &cookie,
            &csrf,
        );
        assert_eq!(
            gui.clone()
                .oneshot(unaligned_policy)
                .await
                .expect("unaligned policy")
                .status(),
            StatusCode::OK
        );
        let unaligned_request = AgentRequest {
            agent_id: agent_id.clone(),
            item_id: unaligned_id,
            mode: GrantMode::Proxy,
            purpose: "automatic proxy route without an asset".into(),
            ttl_s: 60,
            nonce: "auto-proxy-unaligned-grant".into(),
            issued_at: now_unix().expect("clock"),
        };
        let signed_unaligned = SignedAgentRequest {
            signature: agent_key.sign(&unaligned_request).unwrap(),
            request: unaligned_request,
        };
        let response = agent_api
            .clone()
            .oneshot(post_agent("/agent/request", json!(signed_unaligned)))
            .await
            .expect("unaligned grant");
        assert_eq!(
            response.status(),
            StatusCode::FORBIDDEN,
            "a credential with no asset alignment must not receive an automatic proxy grant"
        );

        let edge_grant_request = AgentRequest {
            agent_id: agent_id.clone(),
            item_id: item_id.clone(),
            mode: GrantMode::Proxy,
            purpose: "proxy URL validation".into(),
            ttl_s: 60,
            nonce: "auto-proxy-edge-grant".into(),
            issued_at: now_unix().expect("clock"),
        };
        let edge_grant = SignedAgentRequest {
            signature: agent_key.sign(&edge_grant_request).unwrap(),
            request: edge_grant_request,
        };
        let response = agent_api
            .clone()
            .oneshot(post_agent("/agent/request", json!(edge_grant)))
            .await
            .expect("edge grant");
        assert_eq!(response.status(), StatusCode::OK);
        let edge_grant_id = body(response).await["grant_id"]
            .as_str()
            .expect("edge grant id")
            .to_owned();

        for (index, unsafe_url) in [
            "file:///etc/passwd".to_owned(),
            format!("http://user:pass@127.0.0.1:{}/echo", address.port()),
        ]
        .into_iter()
        .enumerate()
        {
            let proxy_request = ProxyRequest {
                agent_id: agent_id.clone(),
                grant_id: edge_grant_id.clone(),
                method: "GET".into(),
                url: unsafe_url.clone(),
                body: None,
                nonce: format!("auto-proxy-unsafe-url-{index}"),
                issued_at: now_unix().expect("clock"),
            };
            let signed_proxy = SignedProxyRequest {
                signature: agent_key.sign(&proxy_request).unwrap(),
                request: proxy_request,
            };
            let response = agent_api
                .clone()
                .oneshot(post_agent("/agent/proxy", json!(signed_proxy)))
                .await
                .expect("unsafe url proxy");
            assert_eq!(
                response.status(),
                StatusCode::FORBIDDEN,
                "unsafe URL must be rejected before any route is used: {unsafe_url}"
            );
        }

        let oversized = ProxyRequest {
            agent_id: agent_id.clone(),
            grant_id: edge_grant_id.clone(),
            method: "POST".into(),
            url: format!("http://127.0.0.1:{}/echo", address.port()),
            body: Some("x".repeat(64 * 1024 + 1)),
            nonce: "auto-proxy-oversized-body".into(),
            issued_at: now_unix().expect("clock"),
        };
        let signed_oversized = SignedProxyRequest {
            signature: agent_key.sign(&oversized).unwrap(),
            request: oversized,
        };
        let response = agent_api
            .clone()
            .oneshot(post_agent("/agent/proxy", json!(signed_oversized)))
            .await
            .expect("oversized proxy");
        assert_eq!(
            response.status(),
            StatusCode::PAYLOAD_TOO_LARGE,
            "request bodies above 64 KiB must be rejected"
        );

        let redirect_request = ProxyRequest {
            agent_id: agent_id.clone(),
            grant_id: edge_grant_id,
            method: "GET".into(),
            url: format!("http://127.0.0.1:{}/redirect", address.port()),
            body: None,
            nonce: "auto-proxy-redirect".into(),
            issued_at: now_unix().expect("clock"),
        };
        let signed_redirect = SignedProxyRequest {
            signature: agent_key.sign(&redirect_request).unwrap(),
            request: redirect_request,
        };
        let response = agent_api
            .clone()
            .oneshot(post_agent("/agent/proxy", json!(signed_redirect)))
            .await
            .expect("redirect proxy");
        assert_eq!(response.status(), StatusCode::OK);
        let redirect = body(response).await;
        assert_eq!(
            redirect["status"], 302,
            "the proxy must return an upstream redirect without following it"
        );

        let bad_header = authed(
            request(
                Method::POST,
                "/api/items",
                Some(json!({
                    "type": "token",
                    "name": "Header-unsafe token",
                    "secret": "bad\nheader"
                })),
            ),
            &cookie,
            &csrf,
        );
        let response = gui
            .clone()
            .oneshot(bad_header)
            .await
            .expect("bad header item");
        assert_eq!(response.status(), StatusCode::CREATED);
        let bad_header_id = body(response).await["id"]
            .as_str()
            .expect("bad header id")
            .to_owned();
        let align_bad_header = authed(
            request(
                Method::POST,
                &format!("/api/items/{bad_header_id}/assets"),
                Some(json!({"asset_ids": [asset_id]})),
            ),
            &cookie,
            &csrf,
        );
        assert_eq!(
            gui.clone()
                .oneshot(align_bad_header)
                .await
                .expect("align bad header")
                .status(),
            StatusCode::OK
        );
        let bad_header_policy = authed(
            request(
                Method::POST,
                "/api/policies",
                Some(json!({
                    "agent_id": agent_id,
                    "item_id": bad_header_id,
                    "mode": "grant"
                })),
            ),
            &cookie,
            &csrf,
        );
        assert_eq!(
            gui.clone()
                .oneshot(bad_header_policy)
                .await
                .expect("bad header policy")
                .status(),
            StatusCode::OK
        );
        let bad_header_grant_request = AgentRequest {
            agent_id: agent_id.clone(),
            item_id: bad_header_id,
            mode: GrantMode::Proxy,
            purpose: "header injection test".into(),
            ttl_s: 60,
            nonce: "auto-proxy-bad-header-grant".into(),
            issued_at: now_unix().expect("clock"),
        };
        let bad_header_grant = SignedAgentRequest {
            signature: agent_key.sign(&bad_header_grant_request).unwrap(),
            request: bad_header_grant_request,
        };
        let response = agent_api
            .clone()
            .oneshot(post_agent("/agent/request", json!(bad_header_grant)))
            .await
            .expect("bad header grant");
        assert_eq!(response.status(), StatusCode::OK);
        let bad_header_grant_id = body(response).await["grant_id"]
            .as_str()
            .expect("bad header grant id")
            .to_owned();
        let bad_header_proxy = ProxyRequest {
            agent_id: agent_id.clone(),
            grant_id: bad_header_grant_id.clone(),
            method: "GET".into(),
            url: format!("http://127.0.0.1:{}/echo", address.port()),
            body: None,
            nonce: "auto-proxy-bad-header-call".into(),
            issued_at: now_unix().expect("clock"),
        };
        let bad_header_signed_proxy = SignedProxyRequest {
            signature: agent_key.sign(&bad_header_proxy).unwrap(),
            request: bad_header_proxy,
        };
        let response = agent_api
            .oneshot(post_agent("/agent/proxy", json!(bad_header_signed_proxy)))
            .await
            .expect("bad header proxy");
        assert_eq!(
            response.status(),
            StatusCode::FORBIDDEN,
            "a credential containing a header newline must be refused"
        );
        let grants = authed(request(Method::GET, "/api/grants", None), &cookie, &csrf);
        let response = gui.clone().oneshot(grants).await.expect("grants");
        let grants = body(response).await;
        let header_grant = grants["grants"]
            .as_array()
            .expect("grants")
            .iter()
            .find(|grant| grant["id"] == bad_header_grant_id)
            .expect("bad header grant");
        assert_eq!(
            header_grant["status"], "active",
            "an unsafe header value must not spend the grant"
        );

        let policies = authed(request(Method::GET, "/api/policies", None), &cookie, &csrf);
        let response = gui.clone().oneshot(policies).await.expect("policies");
        let policies = body(response).await;
        assert!(
            policies["policies"]
                .as_array()
                .expect("policies")
                .iter()
                .all(|policy| policy["mode"] != "proxy"),
            "the automatic route must not be persisted as a proxy policy"
        );

        let events = authed(
            request(Method::GET, "/api/events?limit=50", None),
            &cookie,
            &csrf,
        );
        let response = gui.clone().oneshot(events).await.expect("events");
        let events = body(response).await;
        assert!(
            events["events"]
                .as_array()
                .expect("events")
                .iter()
                .any(|event| event["action"] == "proxy.route"),
            "the automatic route must be audited"
        );
        assert!(
            events["events"]
                .as_array()
                .expect("events")
                .iter()
                .any(|event| event["action"] == "proxy.allow"),
            "the automatic proxy request must be audited"
        );
    }

    #[tokio::test]
    async fn agent_proxy_auto_route_uses_form_login_for_password_credentials() {
        use axum::routing::get;
        use lotus_core::agent::{AgentRequest, GrantMode, ProxyRequest};
        use lotus_core::{SignedAgentRequest, SignedProxyRequest};
        use std::sync::{Arc, Mutex};

        let login_body = Arc::new(Mutex::new(String::new()));
        let login_body_post = login_body.clone();
        async fn proxy_cookie(headers: HeaderMap) -> Json<Value> {
            let cookie = headers
                .get("cookie")
                .and_then(|value| value.to_str().ok())
                .unwrap_or("");
            let authorized = cookie
                .split(';')
                .map(str::trim)
                .any(|part| part == "session=ok");
            Json(json!({"authorized": authorized}))
        }
        let app = Router::new()
            .route(
                "/login",
                get(|| async {
                    (
                        [(header::SET_COOKIE, "pre=1; Path=/; HttpOnly")],
                        "<form method=\"post\"></form>",
                    )
                })
                .post(move |body: String| {
                    let seen = login_body_post.clone();
                    async move {
                        *seen.lock().expect("login body") = body;
                        (
                            [(header::SET_COOKIE, "session=ok; Path=/; HttpOnly")],
                            StatusCode::FOUND,
                        )
                    }
                }),
            )
            .route("/echo", post(proxy_cookie));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listen");
        let address = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let (state, _dir) = state_with(Duration::from_secs(900));
        let gui = router(state.clone());
        let agent_api = agent_router(state.clone());
        let (cookie, csrf) = login_tokens(&gui).await;

        let item = authed(
            request(
                Method::POST,
                "/api/items",
                Some(json!({
                    "type": "password",
                    "name": "Auto form proxy item",
                    "username": "alice",
                    "secret": "correct horse"
                })),
            ),
            &cookie,
            &csrf,
        );
        let response = gui.clone().oneshot(item).await.expect("item");
        assert_eq!(response.status(), StatusCode::CREATED);
        let item_id = body(response).await["id"].as_str().expect("id").to_owned();

        let asset = authed(
            request(
                Method::POST,
                "/api/assets",
                Some(json!({
                    "name": "Auto form network",
                    "kind": "network",
                    "address": "127.0.0.0/8"
                })),
            ),
            &cookie,
            &csrf,
        );
        let response = gui.clone().oneshot(asset).await.expect("asset");
        assert_eq!(response.status(), StatusCode::CREATED);
        let asset_id = body(response).await["asset"]["id"]
            .as_str()
            .expect("asset id")
            .to_owned();

        let align = authed(
            request(
                Method::POST,
                &format!("/api/items/{item_id}/assets"),
                Some(json!({"asset_ids": [asset_id]})),
            ),
            &cookie,
            &csrf,
        );
        assert_eq!(
            gui.clone().oneshot(align).await.expect("align").status(),
            StatusCode::OK
        );

        let enroll = authed(
            request(
                Method::POST,
                "/api/agents",
                Some(json!({"name": "auto-form-agent"})),
            ),
            &cookie,
            &csrf,
        );
        let response = gui.clone().oneshot(enroll).await.expect("enroll");
        let enrolled = body(response).await;
        let agent_id = enrolled["id"].as_str().expect("agent id").to_owned();
        let seed = hex::decode(enrolled["agent_seed"].as_str().expect("seed")).unwrap();
        let agent_key = AgentKey::from_seed(&seed).unwrap();

        let group = authed(
            request(
                Method::POST,
                "/api/groups",
                Some(json!({
                    "name": "Auto form environment",
                    "access_mode": "brokered",
                    "item_ids": [item_id],
                    "agent_ids": [agent_id],
                    "asset_ids": [asset_id]
                })),
            ),
            &cookie,
            &csrf,
        );
        let response = gui.clone().oneshot(group).await.expect("group");
        assert_eq!(response.status(), StatusCode::CREATED);
        let group_id = body(response).await["group"]["id"]
            .as_str()
            .expect("group id")
            .to_owned();
        let apply = authed(
            request(Method::POST, &format!("/api/groups/{group_id}/apply"), None),
            &cookie,
            &csrf,
        );
        assert_eq!(
            gui.clone().oneshot(apply).await.expect("apply").status(),
            StatusCode::OK
        );

        let grant_request = AgentRequest {
            agent_id: agent_id.clone(),
            item_id: item_id.clone(),
            mode: GrantMode::Proxy,
            purpose: "automatic form proxy route test".into(),
            ttl_s: 60,
            nonce: "auto-form-proxy-grant".into(),
            issued_at: now_unix().expect("clock"),
        };
        let signed = SignedAgentRequest {
            signature: agent_key.sign(&grant_request).unwrap(),
            request: grant_request,
        };
        let post_agent = |path: &str, body: Value| {
            add_header(
                request(Method::POST, path, Some(body)),
                "x-lotus-agent",
                &agent_id,
            )
        };
        let response = agent_api
            .clone()
            .oneshot(post_agent("/agent/request", json!(signed)))
            .await
            .expect("grant");
        assert_eq!(response.status(), StatusCode::OK);
        let grant_id = body(response).await["grant_id"]
            .as_str()
            .expect("grant id")
            .to_owned();

        let proxy_request = ProxyRequest {
            agent_id: agent_id.clone(),
            grant_id,
            method: "POST".into(),
            url: format!("http://127.0.0.1:{}/echo", address.port()),
            body: Some("hello".into()),
            nonce: "auto-form-proxy-call".into(),
            issued_at: now_unix().expect("clock"),
        };
        let signed_proxy = SignedProxyRequest {
            signature: agent_key.sign(&proxy_request).unwrap(),
            request: proxy_request,
        };
        let response = agent_api
            .clone()
            .oneshot(post_agent("/agent/proxy", json!(signed_proxy)))
            .await
            .expect("proxy");
        assert_eq!(response.status(), StatusCode::OK);
        let proxied = body(response).await;
        let upstream = proxied["body"].as_str().expect("proxy body");
        assert!(
            upstream.contains("\"authorized\":true") || upstream.contains("\"authorized\": true"),
            "upstream did not receive the form-login session cookie: {upstream}"
        );
        let submitted = login_body.lock().expect("login body").clone();
        assert!(submitted.contains("username=alice"), "{submitted}");
        assert!(submitted.contains("password=correct+horse"), "{submitted}");
        assert!(submitted.contains("rememberMe=true"), "{submitted}");

        let no_user = authed(
            request(
                Method::POST,
                "/api/items",
                Some(json!({
                    "type": "password",
                    "name": "Password without a username",
                    "secret": "no-user-secret"
                })),
            ),
            &cookie,
            &csrf,
        );
        let response = gui.clone().oneshot(no_user).await.expect("no-user item");
        assert_eq!(response.status(), StatusCode::CREATED);
        let no_user_id = body(response).await["id"]
            .as_str()
            .expect("no-user id")
            .to_owned();
        let align_no_user = authed(
            request(
                Method::POST,
                &format!("/api/items/{no_user_id}/assets"),
                Some(json!({"asset_ids": [asset_id]})),
            ),
            &cookie,
            &csrf,
        );
        assert_eq!(
            gui.clone()
                .oneshot(align_no_user)
                .await
                .expect("align no-user")
                .status(),
            StatusCode::OK
        );
        let no_user_policy = authed(
            request(
                Method::POST,
                "/api/policies",
                Some(json!({
                    "agent_id": agent_id,
                    "item_id": no_user_id,
                    "mode": "grant"
                })),
            ),
            &cookie,
            &csrf,
        );
        assert_eq!(
            gui.clone()
                .oneshot(no_user_policy)
                .await
                .expect("no-user policy")
                .status(),
            StatusCode::OK
        );
        let no_user_grant_request = AgentRequest {
            agent_id: agent_id.clone(),
            item_id: no_user_id,
            mode: GrantMode::Proxy,
            purpose: "automatic form route without username".into(),
            ttl_s: 60,
            nonce: "auto-form-no-user-grant".into(),
            issued_at: now_unix().expect("clock"),
        };
        let no_user_signed = SignedAgentRequest {
            signature: agent_key.sign(&no_user_grant_request).unwrap(),
            request: no_user_grant_request,
        };
        let response = agent_api
            .clone()
            .oneshot(post_agent("/agent/request", json!(no_user_signed)))
            .await
            .expect("no-user grant");
        assert_eq!(response.status(), StatusCode::OK);
        let no_user_grant_id = body(response).await["grant_id"]
            .as_str()
            .expect("no-user grant id")
            .to_owned();
        let no_user_proxy = ProxyRequest {
            agent_id: agent_id.clone(),
            grant_id: no_user_grant_id.clone(),
            method: "POST".into(),
            url: format!("http://127.0.0.1:{}/echo", address.port()),
            body: Some("hello".into()),
            nonce: "auto-form-no-user-call".into(),
            issued_at: now_unix().expect("clock"),
        };
        let no_user_signed_proxy = SignedProxyRequest {
            signature: agent_key.sign(&no_user_proxy).unwrap(),
            request: no_user_proxy,
        };
        let response = agent_api
            .oneshot(post_agent("/agent/proxy", json!(no_user_signed_proxy)))
            .await
            .expect("no-user proxy");
        assert_eq!(
            response.status(),
            StatusCode::FORBIDDEN,
            "form login without a username must be refused"
        );

        let grants = authed(request(Method::GET, "/api/grants", None), &cookie, &csrf);
        let response = gui.clone().oneshot(grants).await.expect("grants");
        let grants = body(response).await;
        let grant = grants["grants"]
            .as_array()
            .expect("grants")
            .iter()
            .find(|grant| grant["id"] == no_user_grant_id)
            .expect("no-user grant");
        assert_eq!(
            grant["status"], "active",
            "a missing username must not spend the grant"
        );
    }

    #[tokio::test]
    async fn agent_listener_exposes_no_admin_routes() {
        const ADMIN_PATHS: &[&str] = &[
            "/",
            "/app.js",
            "/style.css",
            "/assets/emblem.png",
            "/assets/favicon.ico",
            "/api/status",
            "/api/session",
            "/api/setup",
            "/api/unlock",
            "/api/recover",
            "/api/lock",
            "/api/backup",
            "/api/backups",
            "/api/backups/run",
            "/api/tls",
            "/api/tls/enable",
            "/api/tls/disable",
            "/api/tls/ca.pem",
            "/api/gui",
            "/api/items",
            "/api/items/probe",
            "/api/items/probe/delete",
            "/api/items/probe/reveal",
            "/api/items/probe/assets",
            "/api/assets",
            "/api/assets/probe",
            "/api/assets/probe/delete",
            "/api/asset-groups",
            "/api/asset-groups/probe",
            "/api/asset-groups/probe/delete",
            "/api/ssh/generate",
            "/api/agents",
            "/api/enrollments",
            "/api/enrollments/probe/approve",
            "/api/enrollments/probe/deny",
            "/api/agents/probe",
            "/api/agents/probe/access",
            "/api/agents/probe/revoke",
            "/api/agents/probe/enabled",
            "/api/agents/probe/delete",
            "/api/agents/probe/season",
            "/api/agents/probe/season/delete",
            "/api/seasons",
            "/api/events",
            "/api/groups",
            "/api/groups/probe",
            "/api/groups/probe/delete",
            "/api/groups/probe/apply",
            "/api/groups/probe/season",
            "/api/groups/probe/season/delete",
            "/api/group-seasons",
            "/api/policies",
            "/api/policies/delete",
            "/api/grants",
            "/api/grants/probe/approve",
            "/api/grants/probe/deny",
            "/api/grants/probe/revoke",
        ];

        let (state, _dir) = state_with(Duration::from_secs(900));
        let app = agent_router(state);
        for path in ADMIN_PATHS {
            for method in [Method::GET, Method::POST] {
                let response = app
                    .clone()
                    .oneshot(request(method.clone(), path, None))
                    .await
                    .expect("admin route probe");
                assert!(
                    !response.status().is_success(),
                    "{method} {path} was reachable on the agent listener"
                );
                assert!(
                    matches!(
                        response.status(),
                        StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED
                    ),
                    "{method} {path} returned {} instead of a route miss",
                    response.status()
                );
            }
        }

        let response = app
            .oneshot(request(Method::POST, "/agent/redeem", None))
            .await
            .expect("removed redeem route probe");
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn grant_mode_requires_ssh_alignment() {
        use lotus_core::SignedAgentRequest;
        use lotus_core::agent::{AgentRequest, GrantMode};

        let (state, _dir) = state_with(Duration::from_secs(900));
        let gui = router(state.clone());
        let agent_api = agent_router(state.clone());
        let (cookie, csrf) = login_tokens(&gui).await;

        let item = authed(
            request(
                Method::POST,
                "/api/items",
                Some(json!({
                    "type": "password",
                    "name": "Brokered item",
                    "secret": "never-returned"
                })),
            ),
            &cookie,
            &csrf,
        );
        let response = gui.clone().oneshot(item).await.expect("item");
        assert_eq!(response.status(), StatusCode::CREATED);
        let item_id = body(response).await["id"].as_str().expect("id").to_owned();

        let enroll = authed(
            request(
                Method::POST,
                "/api/agents",
                Some(json!({"name": "brokered-agent"})),
            ),
            &cookie,
            &csrf,
        );
        let response = gui.clone().oneshot(enroll).await.expect("enroll");
        assert_eq!(response.status(), StatusCode::CREATED);
        let enrolled = body(response).await;
        let agent_id = enrolled["id"].as_str().expect("agent id").to_owned();
        let seed = hex::decode(enrolled["agent_seed"].as_str().expect("seed")).unwrap();
        let agent_key = AgentKey::from_seed(&seed).unwrap();

        let policy = authed(
            request(
                Method::POST,
                "/api/policies",
                Some(json!({
                    "agent_id": agent_id,
                    "item_id": item_id,
                    "mode": "grant",
                    "high_risk": false
                })),
            ),
            &cookie,
            &csrf,
        );
        let response = gui.oneshot(policy).await.expect("policy");
        assert_eq!(response.status(), StatusCode::OK);

        let agent_request = AgentRequest {
            agent_id: agent_id.clone(),
            item_id,
            mode: GrantMode::Grant,
            purpose: "brokered test".into(),
            ttl_s: 60,
            nonce: "brokered-nonce".into(),
            issued_at: now_unix().expect("clock"),
        };
        let signed = SignedAgentRequest {
            signature: agent_key.sign(&agent_request).unwrap(),
            request: agent_request,
        };
        let response = agent_api
            .oneshot(add_header(
                request(Method::POST, "/agent/request", Some(json!(signed))),
                "x-lotus-agent",
                &agent_id,
            ))
            .await
            .expect("request");
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn agent_api_and_mcp_parity() {
        use lotus_core::agent::{AgentRequest, GrantMode};

        let (state, _dir) = state_with(Duration::from_secs(900));
        let gui = router(state.clone());
        let agent_api = agent_router(state.clone());
        let (cookie, csrf) = login_tokens(&gui).await;

        let create = authed(
            request(
                Method::POST,
                "/api/items",
                Some(json!({
                    "type": "token",
                    "name": "Parity item",
                    "secret": "parity-secret"
                })),
            ),
            &cookie,
            &csrf,
        );
        let response = gui.clone().oneshot(create).await.expect("create");
        assert_eq!(response.status(), StatusCode::CREATED);
        let item_id = body(response).await["id"]
            .as_str()
            .expect("item")
            .to_owned();

        let enroll = authed(
            request(
                Method::POST,
                "/api/agents",
                Some(json!({"name": "parity-agent"})),
            ),
            &cookie,
            &csrf,
        );
        let response = gui.clone().oneshot(enroll).await.expect("enroll");
        let enrolled = body(response).await;
        let agent_id = enrolled["id"].as_str().expect("agent").to_owned();
        let seed = hex::decode(enrolled["agent_seed"].as_str().expect("seed")).unwrap();
        let key = AgentKey::from_seed(&seed).unwrap();

        let policy = authed(
            request(
                Method::POST,
                "/api/policies",
                Some(json!({
                    "agent_id": agent_id,
                    "item_id": item_id,
                    "mode": "proxy",
                    "high_risk": false,
                    "allowed_hosts": ["example.com"],
                    "allowed_paths": ["/"],
                    "allowed_methods": ["GET"],
                    "proxy_header": "authorization"
                })),
            ),
            &cookie,
            &csrf,
        );
        assert_eq!(
            gui.clone().oneshot(policy).await.expect("policy").status(),
            StatusCode::OK
        );

        let agent_request = AgentRequest {
            agent_id: agent_id.clone(),
            item_id: item_id.clone(),
            mode: GrantMode::Proxy,
            purpose: "parity".into(),
            ttl_s: 60,
            nonce: "parity-rest".into(),
            issued_at: now_unix().expect("clock"),
        };
        let signed = SignedAgentRequest {
            signature: key.sign(&agent_request).unwrap(),
            request: agent_request,
        };
        let signed_json = json!(signed);
        let response = agent_api
            .clone()
            .oneshot(add_header(
                request(Method::POST, "/agent/request", Some(signed_json.clone())),
                "x-lotus-agent",
                &agent_id,
            ))
            .await
            .expect("request");
        assert_eq!(response.status(), StatusCode::OK);

        let response = agent_api
            .clone()
            .oneshot(add_header(
                request(Method::POST, "/agent/request", Some(signed_json)),
                "x-lotus-agent",
                &agent_id,
            ))
            .await
            .expect("replayed request");
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let old_request = AgentRequest {
            agent_id: agent_id.clone(),
            item_id: item_id.clone(),
            mode: GrantMode::Proxy,
            purpose: "stale".into(),
            ttl_s: 60,
            nonce: "outside-window".into(),
            issued_at: now_unix().expect("clock") - 120,
        };
        let old_signed = SignedAgentRequest {
            signature: key.sign(&old_request).unwrap(),
            request: old_request,
        };
        let response = agent_api
            .clone()
            .oneshot(add_header(
                request(Method::POST, "/agent/request", Some(json!(old_signed))),
                "x-lotus-agent",
                &agent_id,
            ))
            .await
            .expect("stale request");
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let agent_get = |path: &str| {
            with_agent_auth(
                request(Method::GET, path, None),
                &agent_id,
                &key,
                "GET",
                path,
            )
        };
        let response = agent_api
            .clone()
            .oneshot(agent_get("/agent/items"))
            .await
            .expect("items");
        assert_eq!(response.status(), StatusCode::OK);
        let items = body(response).await;
        assert_eq!(items["items"][0]["id"], item_id);
        assert!(items["items"][0].get("name").is_none());
        assert!(
            items["items"][0]["use_modes"]
                .as_array()
                .expect("use modes")
                .iter()
                .any(|mode| mode == "proxy")
        );

        let response = agent_api
            .clone()
            .oneshot(agent_get("/agent/events"))
            .await
            .expect("events");
        assert_eq!(response.status(), StatusCode::OK);
        let events = body(response).await;
        assert!(!events["events"].as_array().expect("events").is_empty());
        for event in events["events"].as_array().expect("events") {
            assert_eq!(event["actor"], format!("agent:{agent_id}"));
        }

        let enroll_other = authed(
            request(
                Method::POST,
                "/api/agents",
                Some(json!({"name": "other-agent"})),
            ),
            &cookie,
            &csrf,
        );
        let response = gui
            .clone()
            .oneshot(enroll_other)
            .await
            .expect("enroll other");
        let other = body(response).await;
        let other_id = other["id"].as_str().expect("other id").to_owned();
        let other_seed = hex::decode(other["agent_seed"].as_str().expect("other seed")).unwrap();
        let other_key = AgentKey::from_seed(&other_seed).unwrap();
        let other_request = AgentRequest {
            agent_id: other_id.clone(),
            item_id: item_id.clone(),
            mode: GrantMode::Proxy,
            purpose: "no policy".into(),
            ttl_s: 60,
            nonce: "other-denied".into(),
            issued_at: now_unix().expect("clock"),
        };
        let other_signed = SignedAgentRequest {
            signature: other_key.sign(&other_request).unwrap(),
            request: other_request,
        };
        let response = agent_api
            .clone()
            .oneshot(add_header(
                request(Method::POST, "/agent/request", Some(json!(other_signed))),
                "x-lotus-agent",
                &other_id,
            ))
            .await
            .expect("other request");
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let response = agent_api
            .clone()
            .oneshot(with_agent_auth(
                request(Method::GET, "/agent/events", None),
                &other_id,
                &other_key,
                "GET",
                "/agent/events",
            ))
            .await
            .expect("other events");
        let other_events = body(response).await;
        let other_events = other_events["events"].as_array().expect("events");
        assert!(!other_events.is_empty());
        for event in other_events {
            assert_eq!(event["actor"], format!("agent:{other_id}"));
        }

        let mcp = |value: Value| {
            with_agent_auth(
                request(Method::POST, "/agent/mcp", Some(value)),
                &agent_id,
                &key,
                "POST",
                "/agent/mcp",
            )
        };
        let response = agent_api
            .clone()
            .oneshot(mcp(json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {}
            })))
            .await
            .expect("mcp init");
        assert_eq!(response.status(), StatusCode::OK);
        let init = body(response).await;
        assert_eq!(init["result"]["serverInfo"]["name"], "lotus");

        let response = agent_api
            .clone()
            .oneshot(mcp(json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/list"
            })))
            .await
            .expect("mcp tools");
        let listed = body(response).await;
        let names: Vec<&str> = listed["result"]["tools"]
            .as_array()
            .expect("tools")
            .iter()
            .filter_map(|tool| tool["name"].as_str())
            .collect();
        assert_eq!(
            names,
            vec![
                "whoami",
                "list_items",
                "request_grant",
                "proxy_request",
                "my_events",
                "propose_change",
                "list_proposals",
                "get_proposal",
                "withdraw_proposal",
                "claim_seed"
            ]
        );
        for forbidden in ["create", "delete", "policy", "approve", "unlock"] {
            assert!(!names.iter().any(|name| name.contains(forbidden)));
        }

        let call = |id: i64, name: &str, arguments: Value| {
            mcp(json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": { "name": name, "arguments": arguments }
            }))
        };
        let response = agent_api
            .clone()
            .oneshot(call(3, "whoami", json!({})))
            .await
            .expect("mcp whoami");
        let whoami = body(response).await;
        assert_eq!(whoami["result"]["isError"], false);
        assert_eq!(whoami["result"]["structuredContent"]["id"], agent_id);

        let response = agent_api
            .clone()
            .oneshot(call(4, "list_items", json!({})))
            .await
            .expect("mcp list");
        let list = body(response).await;
        assert_eq!(
            list["result"]["structuredContent"]["items"][0]["id"],
            item_id
        );
    }

    #[tokio::test]
    async fn setup_returns_recovery_phrase_and_recover_works() {
        let (state, _dir) = state_with(Duration::from_secs(900));
        let gui = router(state.clone());
        let status = gui
            .clone()
            .oneshot(request(Method::GET, "/api/status", None))
            .await
            .expect("status");
        let login_csrf = body(status).await["login_csrf"]
            .as_str()
            .expect("login token")
            .to_owned();
        let setup = add_header(
            request(
                Method::POST,
                "/api/setup",
                Some(json!({
                    "passphrase": "a sufficiently long passphrase",
                    "confirm": "a sufficiently long passphrase"
                })),
            ),
            CSRF_HEADER,
            &login_csrf,
        );
        let response = gui.clone().oneshot(setup).await.expect("setup");
        assert_eq!(response.status(), StatusCode::CREATED);
        let setup_cookie = response
            .headers()
            .get(header::SET_COOKIE)
            .expect("setup cookie")
            .to_str()
            .expect("cookie text")
            .split(';')
            .next()
            .expect("cookie pair")
            .to_owned();
        let setup_body = body(response).await;
        let setup_csrf = setup_body["csrf_token"]
            .as_str()
            .expect("setup csrf")
            .to_owned();
        let phrase = setup_body["recovery_phrase"]
            .as_str()
            .expect("recovery phrase");
        assert_eq!(phrase.split_whitespace().count(), 24);

        let lock = authed(
            request(Method::POST, "/api/lock", None),
            &setup_cookie,
            &setup_csrf,
        );
        let response = gui.clone().oneshot(lock).await.expect("lock");
        assert_eq!(response.status(), StatusCode::OK);

        let recover = add_header(
            request(
                Method::POST,
                "/api/recover",
                Some(json!({
                    "phrase": phrase,
                    "passphrase": "a new long passphrase",
                    "confirm": "a new long passphrase"
                })),
            ),
            CSRF_HEADER,
            &login_csrf,
        );
        let response = gui.clone().oneshot(recover).await.expect("recover");
        assert_eq!(response.status(), StatusCode::OK);
        let recovered = body(response).await;
        assert!(recovered["csrf_token"].is_string());
        let status = gui
            .oneshot(request(Method::GET, "/api/status", None))
            .await
            .expect("status after recovery");
        let status = body(status).await;
        assert_eq!(status["locked"], false);
        assert_eq!(status["initialized"], true);
    }

    #[tokio::test]
    async fn backup_api_writes_a_verifiable_bundle() {
        let (state, dir) = state_with(Duration::from_secs(900));
        let gui = router(state.clone());
        let (cookie, csrf) = login_tokens(&gui).await;
        let response = gui
            .clone()
            .oneshot(authed(
                request(Method::POST, "/api/backup", None),
                &cookie,
                &csrf,
            ))
            .await
            .expect("backup");
        assert_eq!(response.status(), StatusCode::OK);
        let backup = body(response).await;
        let path = backup["path"].as_str().expect("backup path");
        assert!(std::path::Path::new(path).starts_with(dir.path()));
        let audit_key = {
            let inner = state.lock_inner();
            let vault = inner.vault.as_ref().expect("unlocked vault");
            inner.store.audit_key(vault).expect("audit key")
        };
        let manifest = lotus_core::verify_backup_with_key(std::path::Path::new(path), &audit_key)
            .expect("verify");
        assert_eq!(
            manifest.vault_id,
            state.lock_inner().store.vault_id().unwrap()
        );
    }

    #[tokio::test]
    async fn backup_settings_and_manual_run_work() {
        let (state, _dir) = state_with(Duration::from_secs(900));
        let app = router(state.clone());
        let (cookie, csrf) = login_tokens(&app).await;

        let response = app
            .clone()
            .oneshot(authed(
                request(Method::GET, "/api/backups", None),
                &cookie,
                &csrf,
            ))
            .await
            .expect("backups");
        assert_eq!(response.status(), StatusCode::OK);
        let initial = body(response).await;
        assert_eq!(initial["config"]["destination"]["kind"], "local");

        let response = app
            .clone()
            .oneshot(authed(
                request(
                    Method::POST,
                    "/api/backups",
                    Some(json!({
                        "destination": {
                            "kind": "smb",
                            "server": "nas.example.com",
                            "share": "backups",
                            "folder": "lotus",
                            "username": "lotus",
                            "password": "secret-value",
                            "domain": ""
                        },
                        "schedule": {
                            "frequency": "daily",
                            "time": "03:30",
                            "weekday": 1,
                            "timezone": "America/Chicago"
                        }
                    })),
                ),
                &cookie,
                &csrf,
            ))
            .await
            .expect("save backups");
        assert_eq!(response.status(), StatusCode::OK);
        let saved = body(response).await;
        assert_eq!(saved["config"]["destination"]["password_set"], true);
        assert!(!saved.to_string().contains("secret-value"));

        let response = app
            .clone()
            .oneshot(authed(
                request(
                    Method::POST,
                    "/api/backups",
                    Some(json!({
                        "destination": {
                            "kind": "local",
                            "server": "",
                            "export": "",
                            "share": "",
                            "folder": "lotus",
                            "username": "",
                            "password": "",
                            "domain": ""
                        },
                        "schedule": {
                            "frequency": "off",
                            "time": "03:30",
                            "weekday": 1,
                            "timezone": "America/Chicago"
                        }
                    })),
                ),
                &cookie,
                &csrf,
            ))
            .await
            .expect("save local");
        assert_eq!(response.status(), StatusCode::OK);

        let response = app
            .clone()
            .oneshot(authed(
                request(Method::POST, "/api/backups/run", None),
                &cookie,
                &csrf,
            ))
            .await
            .expect("run backup");
        assert_eq!(response.status(), StatusCode::OK);
        let run = body(response).await;
        assert_eq!(run["ok"], true);
        assert!(std::path::Path::new(run["path"].as_str().expect("path")).exists());

        let response = app
            .clone()
            .oneshot(authed(
                request(Method::GET, "/api/backups", None),
                &cookie,
                &csrf,
            ))
            .await
            .expect("backups after run");
        let after = body(response).await;
        assert_eq!(after["status"]["last_ok"], true);
        assert!(!after["local"].as_array().expect("local").is_empty());
    }

    #[tokio::test]
    async fn idle_timeout_auto_locks() {
        let (state, _dir) = state_with(Duration::from_secs(1));
        let app = router(state);
        let (cookie, _csrf) = login_tokens(&app).await;
        tokio::time::sleep(Duration::from_millis(1_200)).await;

        let status = app
            .clone()
            .oneshot(request(Method::GET, "/api/status", None))
            .await
            .expect("status");
        assert_eq!(body(status).await["locked"], true);

        let items = add_header(request(Method::GET, "/api/items", None), "cookie", &cookie);
        let response = app.oneshot(items).await.expect("items");
        assert_eq!(response.status(), StatusCode::LOCKED);
    }

    #[tokio::test]
    async fn credential_proposal_secret_is_redacted_and_applied() {
        let (state, _dir) = state_with(Duration::from_secs(900));
        let app = router(state.clone());
        let agent_app = agent_router(state);
        let (cookie, csrf) = login_tokens(&app).await;
        let key = AgentKey::generate();
        let response = app
            .clone()
            .oneshot(authed(
                request(
                    Method::POST,
                    "/api/agents",
                    Some(json!({"name": "secret-proposal", "public_key": key.verifying_key_hex()})),
                ),
                &cookie,
                &csrf,
            ))
            .await
            .expect("enroll");
        assert_eq!(response.status(), StatusCode::CREATED);
        let agent_id = body(response).await["id"]
            .as_str()
            .expect("agent id")
            .to_owned();

        let secret = "correct horse battery staple";
        let proposal = lotus_core::ProposalRequest {
            agent_id: agent_id.clone(),
            kind: "credential.create".into(),
            title: "Store a credential with a secret".into(),
            data: json!({
                "credential": {
                    "name": "Secret proposal",
                    "item_type": "token",
                    "url": "http://example.test",
                    "header": "X-Api-Key",
                    "secret": secret
                }
            }),
            nonce: "secret-proposal-nonce".into(),
            issued_at: now_unix().expect("clock"),
        };
        let signed = SignedProposalRequest {
            signature: key.sign(&proposal).expect("sign"),
            request: proposal,
        };
        let response = agent_app
            .clone()
            .oneshot(add_header(
                request(Method::POST, "/agent/proposals", Some(json!(signed))),
                "x-lotus-agent",
                &agent_id,
            ))
            .await
            .expect("proposal");
        let status = response.status();
        let created = body(response).await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        assert_eq!(created["secret_payload"], true, "{created}");
        assert!(
            !created.to_string().contains(secret),
            "agent response leaked the secret"
        );
        let proposal_id = created["id"].as_str().expect("proposal id").to_owned();

        let response = app
            .clone()
            .oneshot(authed(
                request(Method::GET, "/api/proposals", None),
                &cookie,
                &csrf,
            ))
            .await
            .expect("list");
        let listed = body(response).await;
        assert!(
            !listed.to_string().contains(secret),
            "admin list leaked the secret"
        );
        assert_eq!(listed["pending"], 1);

        let response = app
            .clone()
            .oneshot(authed(
                request(
                    Method::POST,
                    &format!("/api/proposals/{proposal_id}/approve"),
                    Some(json!({})),
                ),
                &cookie,
                &csrf,
            ))
            .await
            .expect("approve");
        let status = response.status();
        let approved = body(response).await;
        assert_eq!(status, StatusCode::OK, "{approved}");
        assert_eq!(approved["status"], "approved");
        assert_eq!(approved["secret_payload"], false);
        assert_eq!(approved["applied"]["detail"]["secret_set"], true);
        assert!(
            !approved.to_string().contains(secret),
            "approval response leaked the secret"
        );
        let item_id = approved["applied"]["target_id"]
            .as_str()
            .expect("target id")
            .to_owned();

        let response = app
            .clone()
            .oneshot(authed(
                request(Method::POST, &format!("/api/items/{item_id}/reveal"), None),
                &cookie,
                &csrf,
            ))
            .await
            .expect("reveal");
        assert_eq!(body(response).await["secret"], secret);

        let replacement = "new secret from proposal";
        let update = lotus_core::ProposalRequest {
            agent_id: agent_id.clone(),
            kind: "credential.update".into(),
            title: "Replace the credential secret".into(),
            data: json!({
                "item_id": item_id,
                "changes": { "secret": replacement }
            }),
            nonce: "secret-update-nonce".into(),
            issued_at: now_unix().expect("clock"),
        };
        let signed = SignedProposalRequest {
            signature: key.sign(&update).expect("sign update"),
            request: update,
        };
        let response = agent_app
            .oneshot(add_header(
                request(Method::POST, "/agent/proposals", Some(json!(signed))),
                "x-lotus-agent",
                &agent_id,
            ))
            .await
            .expect("update proposal");
        assert_eq!(response.status(), StatusCode::CREATED);
        let update_id = body(response).await["id"]
            .as_str()
            .expect("update id")
            .to_owned();

        let response = app
            .clone()
            .oneshot(authed(
                request(
                    Method::POST,
                    &format!("/api/proposals/{update_id}/approve"),
                    Some(json!({})),
                ),
                &cookie,
                &csrf,
            ))
            .await
            .expect("approve update");
        assert_eq!(response.status(), StatusCode::OK);
        let approved = body(response).await;
        assert_eq!(approved["secret_payload"], false);
        assert_eq!(approved["applied"]["detail"]["secret_replaced"], true);

        let response = app
            .oneshot(authed(
                request(Method::POST, &format!("/api/items/{item_id}/reveal"), None),
                &cookie,
                &csrf,
            ))
            .await
            .expect("reveal updated");
        assert_eq!(body(response).await["secret"], replacement);
    }

    #[test]
    fn ssh_keypair_is_openssh_ed25519() {
        let (private_key, public_key) = new_ssh_keypair().expect("ssh keypair");
        assert!(private_key.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----"));
        assert!(private_key.ends_with("-----END OPENSSH PRIVATE KEY-----\n"));
        assert!(public_key.starts_with("ssh-ed25519 "));
        assert!(public_key.ends_with(" lotus"));
    }
    #[tokio::test]
    async fn agent_proposal_is_staged_and_approved_in_the_gui() {
        let (state, _dir) = state_with(Duration::from_secs(900));
        let app = router(state.clone());
        let agent_app = agent_router(state);
        let (cookie, csrf) = login_tokens(&app).await;

        let key = AgentKey::generate();
        let response = app
            .clone()
            .oneshot(authed(
                request(
                    Method::POST,
                    "/api/agents",
                    Some(json!({"name": "proposal-test", "public_key": key.verifying_key_hex()})),
                ),
                &cookie,
                &csrf,
            ))
            .await
            .expect("enroll");
        assert_eq!(response.status(), StatusCode::CREATED);
        let agent_id = body(response).await["id"]
            .as_str()
            .expect("agent id")
            .to_owned();

        let proposal = lotus_core::ProposalRequest {
            agent_id: agent_id.clone(),
            kind: "asset.create".into(),
            title: "Add proposal target".into(),
            data: json!({
                "name": "Proposal target",
                "asset_kind": "network",
                "address": "10.77.0.0/24"
            }),
            nonce: "proposal-nonce-1".into(),
            issued_at: now_unix().expect("clock"),
        };
        let signed = SignedProposalRequest {
            signature: key.sign(&proposal).expect("sign"),
            request: proposal,
        };
        let response = agent_app
            .clone()
            .oneshot(add_header(
                request(Method::POST, "/agent/proposals", Some(json!(signed))),
                "x-lotus-agent",
                &agent_id,
            ))
            .await
            .expect("proposal");
        let status = response.status();
        let created = body(response).await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        let proposal_id = created["id"].as_str().expect("proposal id").to_owned();
        assert_eq!(created["status"], "pending");
        assert_eq!(created["secret_payload"], false);

        let response = app
            .clone()
            .oneshot(authed(
                request(Method::GET, "/api/proposals", None),
                &cookie,
                &csrf,
            ))
            .await
            .expect("list");
        let listed = body(response).await;
        assert_eq!(listed["pending"], 1);
        assert_eq!(listed["proposals"][0]["id"], proposal_id);

        let response = app
            .clone()
            .oneshot(authed(
                request(Method::GET, "/api/proposals/pending-count", None),
                &cookie,
                &csrf,
            ))
            .await
            .expect("pending count");
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(body(response).await["pending"], 1);

        let response = app
            .clone()
            .oneshot(authed(
                request(
                    Method::POST,
                    &format!("/api/proposals/{proposal_id}/approve"),
                    Some(json!({})),
                ),
                &cookie,
                &csrf,
            ))
            .await
            .expect("approve");
        assert_eq!(response.status(), StatusCode::OK);
        let approved = body(response).await;
        assert_eq!(approved["status"], "approved");
        assert_eq!(approved["applied"]["target_label"], "Proposal target");

        let response = app
            .clone()
            .oneshot(authed(
                request(Method::GET, "/api/proposals/pending-count", None),
                &cookie,
                &csrf,
            ))
            .await
            .expect("pending count after approval");
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(body(response).await["pending"], 0);

        let response = app
            .clone()
            .oneshot(authed(
                request(Method::GET, "/api/assets", None),
                &cookie,
                &csrf,
            ))
            .await
            .expect("assets");
        let assets = body(response).await;
        assert!(
            assets["assets"]
                .as_array()
                .expect("assets")
                .iter()
                .any(|asset| asset["address"] == "10.77.0.0/24")
        );

        let response = app
            .clone()
            .oneshot(authed(
                request(
                    Method::POST,
                    &format!("/api/proposals/{proposal_id}/delete"),
                    Some(json!({})),
                ),
                &cookie,
                &csrf,
            ))
            .await
            .expect("delete approved proposal");
        assert_eq!(response.status(), StatusCode::OK);

        let response = app
            .clone()
            .oneshot(authed(
                request(Method::GET, &format!("/api/proposals/{proposal_id}"), None),
                &cookie,
                &csrf,
            ))
            .await
            .expect("get deleted approved");
        assert_eq!(response.status(), StatusCode::OK);
        let deleted = body(response).await;
        assert_eq!(deleted["status"], "deleted");
        assert!(deleted["applied_at"].is_string());
    }

    #[tokio::test]
    async fn admin_deletes_a_pending_proposal_without_applying_it() {
        let (state, _dir) = state_with(Duration::from_secs(900));
        let app = router(state.clone());
        let agent_app = agent_router(state);
        let (cookie, csrf) = login_tokens(&app).await;

        let key = AgentKey::generate();
        let response = app
            .clone()
            .oneshot(authed(
                request(
                    Method::POST,
                    "/api/agents",
                    Some(json!({"name": "delete-proposal-test", "public_key": key.verifying_key_hex()})),
                ),
                &cookie,
                &csrf,
            ))
            .await
            .expect("enroll");
        assert_eq!(response.status(), StatusCode::CREATED);
        let agent_id = body(response).await["id"]
            .as_str()
            .expect("agent id")
            .to_owned();

        let proposal = lotus_core::ProposalRequest {
            agent_id: agent_id.clone(),
            kind: "asset.create".into(),
            title: "Delete this staged target".into(),
            data: json!({
                "name": "Discarded target",
                "asset_kind": "network",
                "address": "10.88.0.0/24"
            }),
            nonce: "delete-proposal-nonce".into(),
            issued_at: now_unix().expect("clock"),
        };
        let signed = SignedProposalRequest {
            signature: key.sign(&proposal).expect("sign"),
            request: proposal,
        };
        let response = agent_app
            .clone()
            .oneshot(add_header(
                request(Method::POST, "/agent/proposals", Some(json!(signed))),
                "x-lotus-agent",
                &agent_id,
            ))
            .await
            .expect("proposal");
        assert_eq!(response.status(), StatusCode::CREATED);
        let created = body(response).await;
        let proposal_id = created["id"].as_str().expect("proposal id").to_owned();
        assert_eq!(created["status"], "pending");

        let response = app
            .clone()
            .oneshot(authed(
                request(
                    Method::POST,
                    &format!("/api/proposals/{proposal_id}/delete"),
                    Some(json!({})),
                ),
                &cookie,
                &csrf,
            ))
            .await
            .expect("delete");
        assert_eq!(response.status(), StatusCode::OK);
        let deleted = body(response).await;
        assert_eq!(deleted["deleted"], true);
        assert_eq!(deleted["id"], proposal_id);

        let response = app
            .clone()
            .oneshot(authed(
                request(Method::GET, "/api/proposals", None),
                &cookie,
                &csrf,
            ))
            .await
            .expect("list");
        let listed = body(response).await;
        assert_eq!(listed["pending"], 0);
        let proposals = listed["proposals"].as_array().expect("proposals");
        assert_eq!(proposals.len(), 1);
        assert_eq!(proposals[0]["id"], proposal_id);
        assert_eq!(proposals[0]["status"], "deleted");

        let response = app
            .clone()
            .oneshot(authed(
                request(Method::GET, &format!("/api/proposals/{proposal_id}"), None),
                &cookie,
                &csrf,
            ))
            .await
            .expect("get deleted");
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(body(response).await["status"], "deleted");

        let response = app
            .clone()
            .oneshot(authed(
                request(Method::GET, "/api/assets", None),
                &cookie,
                &csrf,
            ))
            .await
            .expect("assets");
        let assets = body(response).await;
        assert!(
            !assets["assets"]
                .as_array()
                .expect("assets")
                .iter()
                .any(|asset| asset["address"] == "10.88.0.0/24"),
            "deleting a pending proposal must not apply it"
        );
    }
}

#[cfg(test)]
mod proxy_cookie_tests {
    use super::*;

    #[test]
    fn cookie_header_joins_names_and_values() {
        let cookies = vec![
            ("session".to_owned(), "abc".to_owned()),
            ("theme".to_owned(), "dark".to_owned()),
        ];
        assert_eq!(
            cookie_header(&cookies).as_deref(),
            Some("session=abc; theme=dark")
        );
        assert!(cookie_header(&[]).is_none());
    }

    #[tokio::test]
    async fn form_login_submits_fields_and_keeps_the_session_cookie() {
        use axum::routing::get;
        use std::sync::Arc;

        let seen = Arc::new(std::sync::Mutex::new(String::new()));
        let seen_by_post = seen.clone();
        let app = Router::new().route(
            "/login",
            get(|| async {
                (
                    [(header::SET_COOKIE, "pre=1; Path=/; HttpOnly")],
                    "<form method=\"post\"></form>",
                )
            })
            .post(move |body: String| {
                let seen = seen_by_post.clone();
                async move {
                    *seen.lock().expect("seen") = body;
                    (
                        [(header::SET_COOKIE, "session=ok; Path=/; HttpOnly")],
                        StatusCode::FOUND,
                    )
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener");
        let address = listener.local_addr().expect("address");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("client");
        let target = reqwest::Url::parse(&format!("http://{address}/data")).expect("target");
        let form = FormLogin {
            login_path: "/login".to_owned(),
            username_field: "username".to_owned(),
            password_field: "password".to_owned(),
            extra_fields: [("rememberMe".to_owned(), "true".to_owned())]
                .into_iter()
                .collect(),
        };
        let cookies = form_login(&client, &target, &form, "alice", "correct horse")
            .await
            .expect("login");
        assert_eq!(
            cookie_header(&cookies).as_deref(),
            Some("pre=1; session=ok")
        );
        let body = seen.lock().expect("seen").clone();
        assert!(body.contains("username=alice"), "{body}");
        assert!(body.contains("password=correct+horse"), "{body}");
        assert!(body.contains("rememberMe=true"), "{body}");
    }

    #[test]
    fn set_cookie_headers_are_collected_without_attributes() {
        let mut headers = reqwest::header::HeaderMap::new();
        headers.append(
            reqwest::header::SET_COOKIE,
            reqwest::header::HeaderValue::from_static("session=abc; Path=/; HttpOnly"),
        );
        headers.append(
            reqwest::header::SET_COOKIE,
            reqwest::header::HeaderValue::from_static("theme=dark; SameSite=Strict"),
        );
        let cookies = collect_cookies(&headers);
        assert_eq!(cookies.len(), 2);
        assert_eq!(cookies[0], ("session".to_owned(), "abc".to_owned()));
        assert_eq!(cookies[1], ("theme".to_owned(), "dark".to_owned()));
    }
}

#[cfg(test)]
mod gui_host_tests {
    use super::*;

    #[test]
    fn network_bind_is_in_the_host_and_origin_allowlists() {
        let access = gui_access::GuiAccess {
            enabled: true,
            bind: "192.168.2.153:8901".parse().expect("bind"),
            allowed: gui_access::parse_allowed(&["192.168.2.0/24".to_owned()]).expect("acl"),
        };
        let (hosts, origins) = gui_host_lists(&access, "127.0.0.1:8901".parse().expect("local"));
        assert!(
            hosts.iter().any(|host| host == "192.168.2.153:8901"),
            "{hosts:?}"
        );
        assert!(
            origins
                .iter()
                .any(|origin| origin == "https://192.168.2.153:8901"),
            "{origins:?}"
        );
    }
}
