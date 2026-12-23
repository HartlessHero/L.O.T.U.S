# Lotus Bearer build plan

Status: plan, 2026-12-14. M0–M11 are implemented. The contract is
[`security-architecture.md`](security-architecture.md). Code that cannot satisfy an invariant
there does not ship. This document is the order of work, the crate boundaries, the schema, and
the gates that prove each step.

**Lotus Bearer** (*LOTUS — Let Only The User See*) is a local, post-quantum-ready secret vault
for one human and a small set of AI agents. The human — the Bearer — unlocks it in a GUI and is
the only one who ever sees a secret in the clear; agents ask over an API or MCP and receive
scoped, time-bound grants that are written to a tamper-evident audit log before they take effect.

## 1. Build order

| Step | Outcome | Gate |
| --- | --- | --- |
| M0 | Workspace, pinned toolchain, CI skeleton, dependency policy | `cargo fmt`, `clippy -D warnings`, `test` green on empty crates |
| M1 | Key hierarchy and envelope format | Argon2 KAT, envelope round-trip, unknown-suite rejection |
| M2 | Encrypted item store in SQLite | CRUD tests, crash tests, no plaintext on disk |
| M3 | Audit chain and offline verifier | Tamper, reorder, truncation tests; `lotus-verify` bundle |
| M4 | Unlock/lock and GUI shell | Locked vault serves nothing; auto-lock; localhost hardening |
| M5 | Agents, grants, proxy mode | Default deny, grant bounds, canary, rate limits |
| M6 | Agent API and MCP surface | Parity tests; no admin verbs on the agent listener |
| M7 | Backup, restore, recovery key | Counter and audit-head rollback refused |
| M8 | Hardening and signed release | Sandbox, mlock, static binary, reproducible build, SBOM |
| M9 | Assets and target-based authorization | IP/subnet and domain assets (legacy host/URL readable); many-to-many alignment; environment asset intersection; Brokered SSH and HTTP by `asset_id`, with concrete targets chosen by the MCP client |
| M10 | TLS network GUI and audit bloom | Optional non-loopback GUI listener with source-IP allowlist, runtime start/stop, Activity bloom |
| M11 | Proxy web auth and audit pond | Basic and form-login proxy authentication; one stemless bloom per actor |

Each step lands on `main` with its tests and a CHANGELOG entry. No step starts before the
previous gate is green.

## 2. Repository layout

```
lotus-bearer/
├── Cargo.toml                  # workspace
├── Cargo.lock                  # committed
├── rust-toolchain.toml         # exact stable + musl target
├── crates/
│   ├── lotus-core/             # crypto, envelope, keys, storage, policy, audit
│   ├── lotusd/                 # daemon: GUI listener, agent listener, MCP
│   ├── lotus/                  # CLI: init, status, doctor, backup, restore, export-audit
│   ├── lotus-release/          # offline SLH-DSA release signer
│   └── lotus-verify/           # standalone offline audit verifier
├── ui/                         # static HTML/CSS/JS, no framework, no CDN
├── docs/
├── tests/                      # integration, fault injection, restore drill
├── fuzz/                       # audit, envelope, API body parsers
└── .github/workflows/
```

`lotus-core` has no network and no async. `unsafe` is forbidden in every crate except a single
audited FFI module, and that module carries `miri` in CI.

## 3. Toolchain

```sh
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
rustup toolchain install stable --profile minimal --target x86_64-unknown-linux-musl
rustup component add clippy rustfmt
cargo install cargo-deny cargo-audit cargo-cyclonedx cargo-mutants
```

`rust-toolchain.toml` pins the exact stable version chosen at M0, not a channel. The release
binary is `x86_64-unknown-linux-musl`, statically linked, built in a pinned container.

## 4. Dependencies

Versions below are the current stable at plan time. M0 pins them exactly in `Cargo.toml`;
`Cargo.lock` is committed. `cargo-deny` and `cargo-audit` fail the build on advisories,
unapproved licenses or unapproved sources.

| Crate | Version | Role |
| --- | --- | --- |
| `argon2` | 0.6 | passphrase → root key |
| `chacha20poly1305` | 0.11 | XChaCha20-Poly1305 envelopes |
| `hkdf` | 0.13 | item keys, hybrid shared secrets |
| `sha2` | 0.11 | audit hashes, HKDF |
| `hmac` | 0.13 | HKDF internals |
| `subtle` | 2.6 | constant-time comparisons |
| `zeroize` | 1.9 | key erasure |
| `secrecy` | 0.10 | secret wrappers |
| `rand_core` / `getrandom` | 0.10 / 0.4 | OS entropy only |
| `ml-kem` | 0.3 | ML-KEM-768 envelopes |
| `ml-dsa` | 0.1 | ML-DSA-65 signatures |
| `slh-dsa` | 0.2 | release signing |
| `x25519-dalek` | 3.0 | classical half of the hybrid |
| `rusqlite` | 0.44 | SQLite, bundled |
| `serde` / `serde_json` | 1.0 | canonical JSON, schema |
| `axum` | 0.8 | listeners |
| `tokio` | 1.54 | runtime |
| `tower-http` | 0.7 | limits, headers, tracing |
| `rustls` / `rcgen` | 0.23 / 0.14 | TLS 1.3 + hybrid group, self-signed agent certs |
| `tracing` / `tracing-subscriber` | 0.1 / 0.3 | structured logs with redaction |
| `clap` | 4.6 | CLI |
| `libc` / `nix` | 0.2 / 0.32 | mlock, prctl, rlimits |
| `thiserror` / `anyhow` | 2.0 / 1.0 | errors (`anyhow` at binary edges only) |
| `time` | 0.3 | RFC 3339 timestamps |
| `uuid` | 1.29 | request ids only; item ids are random 16 bytes |
| `proptest` | 1.12 | policy and grant state machine |

`ml-dsa` is 0.1.x. It is wrapped behind `lotus-core::sign` traits so an API change or a switch
to OpenSSL 3.5 does not reach the daemon. Every PQC primitive is checked against ACVP vectors
in CI. A dependency with a `build.rs` needs an explicit review note.

## 5. Crate boundaries

- `lotus-core` — keys, KDF, envelope, item crypto, SQLite, policy evaluation, audit chain.
  Pure library, no listeners, no async. This is the only crate that touches plaintext.
- `lotusd` — HTTP listeners, session state, static GUI, agent API, MCP adapter. It calls core;
  it never re-implements crypto or policy.
- `lotus` — bootstrap and operations: `init`, `status`, `doctor`, `backup`, `restore`,
  `export-audit`, `verify`. No secret reveal from the CLI.
- `lotus-release` — offline release signing with SLH-DSA-SHA2-128s; no network, no vault.
- `lotus-verify` — reads and decrypts segments with the audit key (or a bundle vault
  passphrase), recomputes the chain, and checks ML-DSA signatures. It never repairs. Without a
  key, encrypted bundles fail instead of being treated as valid plaintext.
- `lotus-exec` — separate Brokered SSH service. It receives an explicit authentication kind,
  host, port, user and command from `lotusd`, pins `known_hosts`, never reads the vault, and
  returns only status and capped output. A timeout kills the local process group; the remote
  command may survive. For sudo it receives the credential's sudo password, runs the command
  through `sudo -S -k -p ''` and writes the password to stdin only.

### Pinned SSH targets

`lotus-exec` uses `StrictHostKeyChecking=yes` with `GlobalKnownHostsFile=/dev/null`; it never
trusts a host on first use. Add every outbound host asset to
`/etc/lotus-bearer/known_hosts` before authorizing it in an environment:

```sh
ssh-keyscan -t ed25519 service.example > /tmp/service.example.keys
ssh-keygen -lf /tmp/service.example.keys   # compare this fingerprint out of band
sudo install -o root -g root -m 0644 /tmp/service.example.keys /etc/lotus-bearer/known_hosts
```

For several targets, scan each host to a separate file, verify each fingerprint, then concatenate
the verified files. Do not use `StrictHostKeyChecking=accept-new` or trust an unverified scan: a
wrong key fails closed, which is the intended behavior.

## 6. Storage schema

SQLite, one file. `PRAGMA journal_mode=WAL`, `synchronous=FULL`, `foreign_keys=ON`.

```sql
CREATE TABLE meta (
  key   TEXT PRIMARY KEY,
  value BLOB NOT NULL
) STRICT;
-- schema_version, vault_id, kdf suite+params, wrapped vault key,
-- recovery-wrapped vault key, created_at

CREATE TABLE items (
  id         TEXT PRIMARY KEY,     -- 16 random bytes, hex
  type       TEXT NOT NULL,        -- password | token | ssh | recovery | note
  version    INTEGER NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  suite      TEXT NOT NULL,
  blob       BLOB NOT NULL         -- encrypted metadata + secret
) STRICT;

CREATE TABLE agents (
  id         TEXT PRIMARY KEY,
  name       TEXT NOT NULL UNIQUE,
  sig_pk     BLOB NOT NULL,        -- ML-DSA-65
  kem_pk     BLOB NOT NULL,        -- ML-KEM-768
  x_pk       BLOB NOT NULL,        -- X25519
  suite      TEXT NOT NULL,
  status     TEXT NOT NULL,        -- active | disabled | revoked
  created_at TEXT NOT NULL,
  revoked_at TEXT
) STRICT;

CREATE TABLE policies (
  id         TEXT PRIMARY KEY,
  agent_id   TEXT NOT NULL REFERENCES agents(id),
  item_id    TEXT NOT NULL REFERENCES items(id),
  mode       TEXT NOT NULL,        -- deny | grant | proxy
  high_risk  INTEGER NOT NULL DEFAULT 0,
  version    INTEGER NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  blob       BLOB NOT NULL         -- encrypted policy body
) STRICT;

CREATE TABLE grants (
  id         TEXT PRIMARY KEY,
  agent_id   TEXT NOT NULL REFERENCES agents(id),
  item_id    TEXT NOT NULL REFERENCES items(id),
  mode       TEXT NOT NULL,
  ttl_s      INTEGER NOT NULL,
  uses_left  INTEGER NOT NULL,
  issued_at  TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  status     TEXT NOT NULL,        -- pending | active | spent | expired | revoked | denied
  request_id TEXT NOT NULL,
  signature  BLOB NOT NULL         -- ML-DSA-65 over the grant record
) STRICT;

CREATE TABLE groups (
  id         TEXT PRIMARY KEY,
  name       TEXT NOT NULL COLLATE NOCASE UNIQUE,
  high_risk  INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
) STRICT;

CREATE TABLE group_items (
  group_id TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
  item_id  BLOB NOT NULL REFERENCES items(id) ON DELETE CASCADE,
  PRIMARY KEY(group_id, item_id)
) STRICT;

CREATE TABLE group_agents (
  group_id TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
  agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  PRIMARY KEY(group_id, agent_id)
) STRICT;

CREATE TABLE agent_seeds (
  agent_id   TEXT PRIMARY KEY REFERENCES agents(id) ON DELETE CASCADE,
  blob       BLOB,                       -- encrypted seed, NULL after claim
  token_hash TEXT NOT NULL UNIQUE,       -- SHA-256 of the one-time claim token
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  claimed_at TEXT
) STRICT;

CREATE TABLE agent_seasons (
  agent_id       TEXT PRIMARY KEY REFERENCES agents(id) ON DELETE CASCADE,
  mode           TEXT NOT NULL,          -- always | window
  days           INTEGER NOT NULL,       -- Monday-first bitmask
  start_minute   INTEGER NOT NULL,
  end_minute     INTEGER NOT NULL,
  timezone       TEXT NOT NULL,          -- IANA name, e.g. America/New_York
  expires_at     TEXT,                   -- RFC 3339 UTC, access ends
  auto_delete_at TEXT,                   -- RFC 3339 UTC, agent is pruned
  updated_at     TEXT NOT NULL
) STRICT;
```

The clear index holds ids, coarse type, versions and timestamps only. Names, usernames, URLs,
notes and secrets live inside the encrypted `blob`. Policies are encrypted at rest and loaded
only while unlocked; a locked vault evaluates nothing.

M2 creates `meta` and `items`. The agent, policy and grant tables arrive with M5. Schema version 10
adds `assets`, `asset_groups`, `asset_group_assets`, `credential_assets`,
`credential_asset_groups`, `group_assets` and `group_asset_groups`; v9 added direct per-agent
unlock wraps and group access schedules; v11 adds proposals; v19 adds agent groups and effective
views; v20 adds `host_keys`, the Bearer-approved public SSH host identities used to build each
Brokered SSH request's `known_hosts` file; v21 adds `agent_groups.can_unlock` and the
agent-group unlock tables, and `group_effective_assets` projects each Graft's effective assets
from its direct assets plus the members of its referenced asset groups. The earlier
v6/v7/v14/v15/v16 migrations add the KEM,
enrollment, unlock, private-target and certificate columns and tables. Opening an older database
adds the missing columns and tables and rewrites the version. Existing agents and groups migrate
to `inherit` so their policy behavior is preserved.

Audit lives in files, not SQLite:

```
/var/lib/lotus-bearer/
├── vault.db
├── audit/segments/000001.jsonl      # encrypted audit records
├── audit/checkpoints/000001.json
└── audit/anchor.json          # local hint; the real anchor is off-host
```

## 7. Crypto module plan

| Module | Contents | Tests |
| --- | --- | --- |
| `keys` | `RootKey`, `VaultKey`, `ItemKey`, `LockedBytes` (page-aligned, `mlock`, zeroize, no `Clone`) | no key in `Debug`, drop zeroizes, mlock failure refuses start |
| `kdf` | Argon2id params, calibration, suite string | RFC/known-answer vectors; params parsed from the envelope, never assumed |
| `envelope` | `v1:argon2id:...` and `v2:hybrid-x25519-mlkem768:...`; strict parser | round-trip, wrong AAD, unknown version rejected, truncated input rejected |
| `item` | HKDF(context=item id) → item key; XChaCha20-Poly1305 AAD=`id||version` | decrypt with wrong id/version fails; metadata is inside the blob |
| `agent` | ML-KEM-768 + X25519 encapsulate; ML-DSA-65 verify; proof of possession | KEM KAT, tampered ciphertext, wrong agent key, revoked agent |
| `audit` | canonical JSON, SHA-256, `prev_hash`, per-record XChaCha20-Poly1305, append + `fsync`, checkpoints | tamper, reorder, truncation, first-bad-seq reporting, plaintext-migration |
| `recovery` | 256-bit recovery key, checksummed encoding, second wrap of the vault key | wrong checksum rejected, recovery unwraps, passphrase change does not touch items |

Rules: no hand-rolled primitives; entropy only from the OS; comparisons via `subtle`; keys never
cross the crate boundary as plain `Vec<u8>`. The passphrase is the only secret that arrives from
outside, and it is zeroized after the KDF call.

## 8. Daemon surfaces

GUI listener: `127.0.0.1:8710`, never a LAN address.

| Method | Path | Purpose |
| --- | --- | --- |
| POST | `/api/unlock` | passphrase → session cookie |
| POST | `/api/recover` | recovery phrase + new passphrase → session |
| POST | `/api/lock` | drop keys, clear session |
| GET | `/api/status` | locked, item count, audit head, version |
| GET | `/api/items` | metadata list |
| POST | `/api/items` | create |
| POST | `/api/items/{id}` | update |
| POST | `/api/items/{id}/delete` | tombstone + audit |
| POST | `/api/items/{id}/reveal` | explicit reveal, audited |
| GET/POST | `/api/agents` | list and enroll |
| POST | `/api/agents/{id}/revoke` | revoke |
| GET/POST | `/api/policies` | list and change |
| GET | `/api/grants` | active and historical grants |
| POST | `/api/grants/{id}/deny` | denial |
| POST | `/api/grants/{id}/revoke` | early revocation |
| GET | `/api/audit` | paginated events |
| POST | `/api/audit/verify` | run verification |
| POST | `/api/backup` | consistent snapshot |
| GET | `/api/events` | paginated audit events |

Agent listener: Unix socket `/run/lotus-bearer/agent.sock` (mode 0660, group `lotus-agents`) by
default; optional TCP `127.0.0.1:8711` or LAN with mutual TLS and `X25519MLKEM768`.

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/agent/whoami` | identity and scopes |
| GET | `/agent/items` | items the caller has a non-deny policy for |
| GET | `/agent/events` | own events only |
| POST | `/agent/request` | ask for a use grant (item, mode, purpose, ttl) |
| POST | `/agent/proxy` | daemon attaches the secret and calls an authorized IP/subnet or domain asset |
| POST | `/agent/mcp` | MCP JSON-RPC 2.0 over the agent listener |

MCP tools are `whoami`, `list_items`, `request_grant`, `proxy_request`,
`my_events` on the agent listener, plus `enroll`, `enrollment_status`, `unlock` in the local
`lotus-mcp` broker. The broker owns
the agent's ML-DSA-65 and ML-KEM-768 keys; enrollment is pending until the Bearer approves it in
the GUI. No create, delete, policy, approval, or admin tool exists on the agent surface. MCP is
served as streamable HTTP on the agent listener; `lotus mcp-stdio` remains a thin bridge, and
`lotus-mcp` is the key-owning local server.

Hardening: GUI binds loopback by default; an optional second GUI listener uses TLS on one concrete
address with a source-IP allowlist (never `0.0.0.0`, never a `/0` CIDR); Host allowlist for
`localhost`, `127.0.0.1` and the interface addresses; CSP
`default-src 'self'`; no inline script; no external assets; session cookie `HttpOnly`,
`SameSite=Strict`, short TTL; CSRF header checked on every state change; `Origin` checked.
Auto-lock after 15 minutes idle, on GUI disconnect, on suspend, and on `SIGUSR1`.

## 9. Audit write path

```
request
  → build event (decision + reason + request_id)
  → canonical JSON → SHA-256 → prev_hash
  → append to segment → fsync
  → perform the action
  → append outcome event (same request_id: complete | deny | error)
```

If the `fsync` fails, the request fails with a generic error and an operator alert fires. There
is no queue. Segments roll at 64 MiB or 24 hours; each closes with a checkpoint
`{segment, first_seq, last_seq, head_hash, ts}` signed with ML-DSA-65. The checkpoint head is
anchored off-host daily. `lotus-verify` reports the first divergent sequence number and never
repairs. `crates/lotus-core/src/audit` implements the append, checkpoint and bundle path; every
append is fsynced before it returns.

A denial with no event is a bug. Every action in the catalogue in
[`security-architecture.md`](security-architecture.md) §7 is emitted, including `auth.failure`.

## 10. Grant and proxy flow

1. Agent signs `{agent, item, mode, purpose, ttl, nonce, issued_at}` and posts it.
2. Core checks the agent is active, the request is fresh and its nonce has not been used, the
   policy is not `deny`, the item is not canary, and the rate limits are not exceeded.
3. Group membership grants access. The legacy `high_risk` field is metadata only; there is no
   approval queue in v0.12.0.
4. The daemon issues a signed grant with `ttl_s` and `uses_left`, audits `grant.issue`, and
   returns the grant id — not the secret.
5. The grant is consumed by a signed `/agent/exec` or `/agent/proxy` call. There is no redeem
   endpoint and no agent-facing path returns the secret.
6. Proxy requests never return the secret. The daemon validates the grant and the agent's
   environment access to the policy's IP/subnet or domain asset, checks a network target's address or
   the domain/wildcard match, attaches the secret, applies method and header allowlists, a body cap and a
   timeout, and audits `proxy.request`, `proxy.allow` or `proxy.deny`, and
   `proxy.upstream_error`. If no explicit proxy route exists, the daemon derives an ephemeral route
   from the credential's effective asset alignment for that URL and audits `proxy.route`; password
   credentials use form login and API tokens use a configurable header/prefix, defaulting to a raw
   `Authorization` token. The derived route is never persisted. Legacy host/path policies remain
   readable.

Canary items are checked before policy. Any read is an incident event and an alert. Repeated
denials raise an alert. Authentication failures return one uniform body and are rate-limited.

## 11. Test plan

| Invariant | Test | Layer |
| --- | --- | --- |
| INV-1 deny by default | `grant_mode_requires_ssh_alignment`, `agent_proxy_auto_route_uses_asset_alignment_without_a_proxy_policy` | core policy + integration |
| INV-2 fail closed | `sync_failure_poisons_the_log_and_rolls_back_the_line` | audit chain + injected sync failure |
| INV-3 no plaintext leaks | `plaintext_is_not_in_the_database_file`, `secret_bytes_debug_is_redacted` | store + redaction |
| INV-4 agent cannot admin | `agent_listener_exposes_no_admin_routes` | exhaustive agent-listener route probe |
| INV-5 grant bounds | `agent_proxy_auto_route_uses_asset_alignment_without_a_proxy_policy` | integration (TTL and canary) |
| INV-6 memory hygiene | `process_hardening_applies_core_and_dumpable_flags` | `/proc` flags; mlock asserted when the limit permits |
| INV-7 tamper evidence | `detects_a_one_byte_edit`, `detects_reordering`, `detects_truncation_with_a_checkpoint` | audit verifier |
| INV-8 explicit suites | `rejects_unknown_suite` | parser tests |
| INV-9 reviewed crypto | dependency review | `cargo-deny`, `cargo-audit` |
| INV-10 signer state | open: no stateful signer in v1 | — |
| INV-11 offline verify | `bundle_verifies_offline`, `ten_thousand_events_verify_offline` | `lotus-verify` bundle test with audit key |
| INV-12 reproducible release | CI `reproducible` job (`scripts/reproducible-build.sh`) | musl target, two isolated builds compared |
| INV-13 locked serves nothing | `locked_daemon_refuses_item_paths` | integration with a locked daemon |
| INV-14 restore monotonic | `restore_refuses_an_older_audit_head` | backup/restore drill |
| INV-15 uniform auth failure | `unlock_failures_are_rate_limited_and_logged_before_first_unlock` | integration |
| INV-16 encrypted audit at rest | `encrypted_segments_do_not_contain_event_text`, `legacy_plaintext_segments_are_migrated`, `encrypted_bundle_requires_the_audit_key` | audit format + migration |
| INV-17 unicast pinned destinations | `resolved_destinations_reject_local_metadata_and_multicast`, `loopback_domain_resolution_is_refused` | daemon + executor |

Rows marked **open** are known gaps, not passing guarantees.

CI jobs: `test` (`fmt`, `clippy -D warnings`, the workspace test suite), `deny` (`cargo-deny`),
`audit` (RustSec advisories) and `reproducible` (`scripts/reproducible-build.sh`, building the
musl target twice in isolated target directories and comparing every binary). A push also runs
four `cargo-fuzz` targets for two minutes each (`envelope_parse`, `recovery_phrase`,
`audit_event_line`, `signed_agent_requests`); mutation testing runs weekly and on demand. Every
release: kill -9 during append and during item write, then a restore drill
(`docs/backup-restore-drill.md`). Signed releases remain deferred; `scripts/release.sh` writes
the SBOMs and signs the binaries when a release is cut.

### Fuzzing and mutation testing

The fuzz crate is `fuzz/`; targets link `lotus-core` and assert parser round trips.

```sh
rustup toolchain install nightly --profile minimal
cargo install cargo-fuzz --locked
cargo +nightly fuzz run envelope_parse -- -max_total_time=60
cargo +nightly fuzz run recovery_phrase -- -max_total_time=60
cargo +nightly fuzz run audit_event_line -- -max_total_time=60
cargo +nightly fuzz run signed_agent_requests -- -max_total_time=60
```

Mutation testing is scoped to the parsing and key-handling files:

```sh
cargo install cargo-mutants --locked
cargo mutants -p lotus-core \
  --file crates/lotus-core/src/envelope.rs --file crates/lotus-core/src/recovery.rs \
  --file crates/lotus-core/src/kdf.rs --file crates/lotus-core/src/aead.rs \
  --file crates/lotus-core/src/vault.rs --file crates/lotus-core/src/item.rs \
  --file crates/lotus-core/src/secret.rs --file crates/lotus-core/src/backup.rs \
  --jobs 4 --timeout 120
```

## 12. Milestone acceptance

- **M0** — workspace builds; empty crates have a test; CI runs the full stage list; `cargo-deny`
  config committed.
- **M1** — create a vault, unlock with the passphrase, wrap and unwrap the vault key, encrypt and
  decrypt one item; KAT vectors pass; unknown suite is rejected.
- **M2** — item CRUD through core; kill -9 during a write leaves a consistent database; grep of
  the raw file finds no plaintext name or secret.
- **M3** — append 10,000 events, verify offline; tamper one byte, reorder two records, truncate
  the tail; each is detected at the correct sequence.
- **M4** — GUI unlocks, lists, reveals and locks; a locked daemon refuses every secret path;
  auto-lock fires; Host/Origin/CSRF probes fail.
- **M5** — an agent enrolls, requests, is denied by default, is granted one use item, exercises it
  through the proxy or SSH executor, is refused the second time, and cannot exceed its TTL. A
  canary read alerts.
- **M6** — every agent action has a REST and MCP path; every GUI verb is absent from both;
  parity test enumerates the surface.
- **M7** — backup and restore work; restoring an older database is refused because the audit
  head or counter would move backwards; the recovery key unwraps the vault.
- **M8** — static musl binary runs under the systemd sandbox; `mlockall` succeeds;
  `PR_SET_DUMPABLE` is 0; core dumps are off; two builds are byte-identical; SLH-DSA signature
  verifies; SBOM matches the binary.

## 13. Operations

Systemd unit, `lotusd.service`:

```ini
[Unit]
Description=Lotus Bearer vault daemon
After=network.target

[Service]
Type=simple
User=lotus
Group=lotus
SupplementaryGroups=lotus-agents
ExecStart=/usr/local/bin/lotusd --config /etc/lotus-bearer/config.toml
Restart=on-failure
RestartSec=5
LimitMEMLOCK=infinity
LimitCORE=0
UMask=0077
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
ProtectClock=true
ProtectHostname=true
ProtectProc=invisible
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
RestrictNamespaces=true
RestrictSUIDSGID=true
LockPersonality=true
MemoryDenyWriteExecute=true
SystemCallFilter=@system-service @memlock prctl setrlimit prlimit64
SystemCallErrorNumber=EPERM
ReadWritePaths=/var/lib/lotus-bearer /run/lotus-bearer
```

`MemoryDenyWriteExecute` and `SystemCallFilter` are verified at M8 with a real start, not assumed.
`lotus doctor` checks the data-directory and socket modes, core limit, memlock limit and active
swap. The socket group, clock skew, audit-head anchor comparison and release-manifest comparison
are still operator checks because the anchor decision is open and the release manifest is a
separate artifact.

Directories: `/var/lib/lotus-bearer` 0700 `lotus:lotus`; `/run/lotus-bearer` 2750
`lotus:lotus-agents`, socket `/run/lotus-bearer/agent.sock` 0660; `/etc/lotus-bearer/config.toml`
0640 `root:lotus`; UI under `/usr/local/share/lotus-bearer/ui`. The database lives on local disk,
never on NFS. The setgid bit on the run directory is what makes a newly bound socket inherit the
`lotus-agents` group; the daemon never needs to `chown` it.

Remote agents can use the optional TLS listener instead of an SSH tunnel:

```toml
agent_tls_bind = "203.0.113.10:9443"
agent_tls_cert = "/etc/lotus-bearer/tls/server.pem"
agent_tls_key  = "/etc/lotus-bearer/tls/server-key.pem"
agent_mtls     = false
```

The certificate is CA-signed for `vault.example.com`, the host name and the local
addresses; set `LOTUS_TLS_NAMES` to a comma-separated list when existing agents
connect through additional DNS names. Give agents the CA PEM with
`lotus mcp-stdio --url https://vault.example.com:9443 --ca lotus-ca.pem`. The listener serves only
`/agent/*`, requires agent-signed requests, and the initial seed claim is token-gated. The listener
is server-authenticated TLS by default. Set `agent_mtls = true` to require a Lotus-issued client
certificate on every agent route except enrollment and certificate renewal; Lotus signs the agent's
CSR at approval, binds the certificate to the agent ID, and the broker renews it before expiry. The
ML-DSA key remains the durable identity. The GUI listens on loopback by default; the optional
network GUI listener is opt-in, TLS-only, bound to one concrete address, and gated by a source-IP
allowlist.

Backup uses SQLite's online backup API (not a file copy of a live WAL), bundles the audit
segments and checkpoints, signs the manifest with ML-DSA-65, and records the audit head. Restore
verifies the signature and refuses any bundle whose head or counter is older than the current
state.

`scripts/release.sh` builds the static binaries, writes per-binary CycloneDX SBOMs, hashes the
artifacts and signs each binary with an offline SLH-DSA-SHA2-128s key. `scripts/reproducible-build.sh`
builds twice in isolated target directories and refuses to report success unless every binary is
byte-identical. `lotus doctor` checks the data-directory mode, socket mode, core limit, memlock
limit and swap before a deployment is declared ready.

## 14. Risks and mitigations

- **PQC crates are young.** `ml-dsa` is 0.1.x. Wrap behind traits, pin exact versions, run ACVP
  vectors, and keep an OpenSSL 3.5 FFI path in reserve.
- **Argon2 on a small host.** Calibrate to roughly one second at 256 MiB; store the chosen
  parameters in the envelope so an unlock on another machine still works.
- **`mlock` limits.** `LimitMEMLOCK=infinity` in the unit; `lotus doctor` fails loudly if the
  limit is lower than the key pages.
- **Browser holds the passphrase briefly.** No autocomplete, no persistence, clear on submit,
  strict CSP, loopback listener by default, opt-in TLS network listener, Host and Origin checks.
- **Clock skew.** TTLs use the monotonic clock; audit timestamps use wall clock; a skew check
  runs at startup.
- **Anchor availability.** If the off-host anchor is unreachable, the daemon keeps serving and
  raises an alert; it does not silently skip the anchor.
- **SQLite on network storage.** Refuse to start if the data directory is on a network
  filesystem.

## 15. Definition of done for v1

Every v1 invariant has a passing test in CI. INV-10 is the exception and is not claimed: no
stateful signer ships in v1, only the `Signer` trait. The restore drill refuses rollback. The
release is reproducible and signed, with an SBOM. Signed releases are intentionally deferred
until the operator says otherwise; this section describes the intended v1 bar, not the current
source build. `lotus-verify` validates an exported bundle
without the daemon. The threat model has had an external review, and the GUI and agent API have
had a penetration test. The user guide, agent integration guide and audit verification guide are
written.

## 16. Open decisions

From [`security-architecture.md`](security-architecture.md) §13, resolve before the milestone
that depends on them:

1. Second factor in v1: decided 2026-12-11 — passphrase plus a 24-word recovery
   phrase, with no hardware token. There is no YubiKey, and an unprivileged LXC
   cannot take a vTPM; a VM with a vTPM remains a later deployment option.
2. Where the daily anchor lives — a second host on the LAN, Stacks, or a printed sheet. Blocks the
   external-anchor step; signed local checkpoints and the offline verifier are implemented.
3. GUI as a local web app or a native window. Decided: local web app; M4 implements it.
4. Retention — 400 days proposed. Blocks retention and pruning, not the audit chain itself.

## 17. Development host

The reference build host is an unprivileged Linux container or VM with 2 vCPU, 2 GB RAM,
16 GB disk, Rust 1.100.1, the musl target, clippy/rustfmt, `build-essential` and
`musl-tools`. Keep the source of truth in the repo checkout; build artifacts and test
vaults are never committed.
