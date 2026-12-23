# Lotus Bearer security architecture

Status: design, 2026-12-11. This document is the contract. Code that cannot satisfy an
invariant here does not ship, and every invariant names the test that proves it.

## 1. Scope

One host, one human operator, a small number of agents. The vault stores passwords, API
tokens, SSH keys, recovery codes and other small secrets. A local GUI is the only place a
human adds, edits, or approves access. Agents use HTTP/MCP. An agent in a group marked
**Can unlock** may unlock the vault with its ML-KEM-768 group-key wrap; it never receives the
master passphrase and never has an admin verb. Unlocking is the only agent-visible vault
operation; all credential access remains policy-scoped.

## 2. Assets

| Asset | Why it matters | Where it lives |
| --- | --- | --- |
| Master passphrase | Unlocks everything | Human memory, never stored |
| Root key | Unwraps the vault key | Derived per unlock, mlocked, zeroized |
| Vault key | Unwraps every item key | mlocked while unlocked, never on disk in clear |
| Item secrets | The actual credentials | Encrypted blobs in SQLite |
| Signing state | Reuse breaks stateful signatures | Monotonic counter, rollback-resistant storage |
| Audit log | Proves what happened and hides event bodies from disk theft | Append-only, per-record XChaCha20-Poly1305 encrypted segments, hash-chained, signed checkpoints |
| Policies | Decide who may do what | Encrypted at rest; loaded only while unlocked |

## 3. Adversaries

In scope:

- Someone who steals the disk, a backup, or a snapshot of the VM.
- A compromised or misbehaving agent, including one being driven by prompt injection.
- A malicious web page in the same browser that has the GUI open (CSRF, XSS, DNS rebinding).
- A LAN attacker who can reach the API port.
- A malicious or compromised dependency in the build.
- A person with brief physical access to an unlocked session.
- An attacker who can read the audit log and wants to alter or delete history.

Out of scope for v1, stated so nobody pretends otherwise:

- Root compromise of the host while the vault is unlocked. The key is in RAM; that game is lost.
- Hardware side channels (power, EM, cold boot) and evil-maid attacks. TPM measured boot is a
  later addition.
- A cryptographically relevant quantum computer today. The design is prepared for one; that is
  a migration property, not a claim of present-day resistance.

## 4. Trust boundaries

```
 human
   │  passphrase, approvals (localhost only)
   ▼
 GUI (static, no framework) ──► daemon ──► SQLite (opaque blobs)
                                 │
                                 ├──► audit segments ──► signed checkpoints ──► external anchor
                                 │
 agents ──► API/MCP (separate listener, per-agent identity)
```

Rules:

- The GUI and the agent API are separate listeners with separate credentials. An agent token
  cannot unlock, change policy, approve a grant, or export the audit log.
- The daemon is the only process that sees plaintext secrets. There is no "vault SDK" in the
  agent's process.
- The browser never receives the vault key. The passphrase is sent to the daemon over
  localhost; decryption happens in the daemon.
- The audit log is written by the daemon only. Agents can read their own events through a scoped
  query; they cannot write, delete or truncate.

## 5. Invariants

Each invariant names its current test, or an explicit **open** status where no test exists. CI fails if a
named test is missing; an open row is a known gap, not a passing guarantee.

| ID | Invariant | Verified by |
| --- | --- | --- |
| INV-1 | Deny by default: an item with no policy granting the caller is unreadable, and an unknown action is refused. | `grant_mode_requires_ssh_alignment`, `agent_proxy_auto_route_uses_asset_alignment_without_a_proxy_policy` |
| INV-2 | Fail closed: if the audit record cannot be durably written, the action is not performed. | `sync_failure_poisons_the_log_and_rolls_back_the_line` |
| INV-3 | No plaintext secret appears in logs, errors, metrics, panic messages or core dumps. | `plaintext_is_not_in_the_database_file`, `secret_bytes_debug_is_redacted` |
| INV-4 | Only the GUI surface can unlock, lock, change policy, or approve. The agent surface can do none of these. | `agent_listener_exposes_no_admin_routes` |
| INV-5 | Every agent action is scoped to one item (or group), one mode, a TTL and a use count. | `agent_proxy_auto_route_uses_asset_alignment_without_a_proxy_policy` |
| INV-6 | Keys are held in mlocked memory, zeroized on drop, never swapped, and core dumps are disabled. | `process_hardening_applies_core_and_dumpable_flags` |
| INV-7 | The audit log is append-only and hash-chained; any edit, deletion or reorder is detectable. | `detects_a_one_byte_edit`, `detects_reordering`, `detects_truncation_with_a_checkpoint` |
| INV-8 | Every ciphertext carries a suite identifier and parameters; no implicit algorithm. | `rejects_unknown_suite` |
| INV-9 | Only audited crypto libraries are linked; no hand-rolled primitives. | dependency review + `cargo-deny` |
| INV-10 | A stateful signer persists its counter before releasing a signature and refuses to sign when state is uncertain. | open: no stateful signer in v1 |
| INV-11 | An exported audit log verifies offline with the audit key derived from the bundle vault, without the running daemon. | `bundle_verifies_offline`, `ten_thousand_events_verify_offline` |
| INV-12 | Reproducible, signed releases are a goal, not a current guarantee. | CI `reproducible` job (`scripts/reproducible-build.sh`); signed release deferred |
| INV-13 | A locked vault serves no secret and holds no key material. | `locked_daemon_refuses_item_paths` |
| INV-14 | Backup and restore cannot roll back the signing counter or the audit head. | `restore_refuses_an_older_audit_head` |
| INV-15 | Every authentication failure is logged, rate-limited, and indistinguishable to the caller. | `unlock_failures_are_rate_limited_and_logged_before_first_unlock` |
| INV-16 | Audit event bodies are encrypted at rest; a legacy plaintext segment is migrated on the next unlock. | `encrypted_segments_do_not_contain_event_text`, `legacy_plaintext_segments_are_migrated`, `encrypted_bundle_requires_the_audit_key` |
| INV-17 | Domain destinations resolve once and every answer is unicast; loopback, link-local, metadata, multicast and broadcast answers are refused. | `resolved_destinations_reject_local_metadata_and_multicast`, `loopback_domain_resolution_is_refused` |

## 6. Cryptography

### Key hierarchy

```
passphrase ──Argon2id(64–256 MiB, t=3, p=1)──► root key (32 B)
root key ──XChaCha20-Poly1305 unwrap──► vault key (32 B, random)
vault key ──HKDF-SHA-256(context=item id)──► item key (32 B)
item key ──XChaCha20-Poly1305(AAD=id||version)──► item blob
audit seed ──HKDF-SHA-256(audit-encryption)──► audit key (32 B)
audit key ──XChaCha20-Poly1305(AAD=segment||seq)──► audit record
```

- The vault key is random and wrapped, never derived from the passphrase. Changing the
  passphrase rewraps one key; it does not re-encrypt the vault.
- Per-item keys mean one item can be rekeyed, shared or shredded without touching the rest.
- Metadata (name, username, URL, notes) is encrypted in the same blob. The clear index holds
  only a random item id, a coarse type, and timestamps.
- Recovery: a random 256-bit recovery key, printed once and stored offline, wraps the vault key
  a second time. It is never derivable from the passphrase.

### Post-quantum envelope

- Transport: TLS 1.3 with `X25519MLKEM768` (RFC 10024). Classical fallback only for clients that
  cannot negotiate it, and the downgrade is logged.
- Agent unlock: a group unlock key is wrapped to each active member's ML-KEM-768 public key —
  ML-KEM encapsulation, then XChaCha20-Poly1305 under the shared secret. Agents never receive
  vault secrets; brokered use stays in the daemon and executor.
- Audit signatures: ML-DSA-65 (FIPS 204). Checkpoints every 1,000 events or 24 hours.
- Release signing: SLH-DSA (FIPS 205), where size does not matter and hash-only assumptions do.
- HQC is tracked, not used. The KEM interface takes a suite id so it can be added when the
  standard lands (expected 2027).

### Crypto agility

Every stored ciphertext and every wrapped key is a tagged envelope:

```
v1:argon2id:m=262144,t=3,p=1:<salt>:<nonce>:<ciphertext>
v2:hybrid-x25519-mlkem768:<ephemeral pk>:<kem ct>:<nonce>:<ciphertext>
```

Parsers reject unknown versions rather than guessing. New suites are additive; old data is
re-encrypted lazily, item by item, with progress tracked in the audit log. The `v2` hybrid
envelope is reserved and parse-only in this release; no stored record uses it yet.

### What PQC does not fix

At rest, the cipher is AES-256 or XChaCha20, which Grover does not break. The passphrase is the
weak link, which is why Argon2id parameters are calibrated and the recovery key exists. PQC
protects transport, archives and long-lived signatures.

## 7. Audit model

### Event

The canonical schema is `docs/audit-event.schema.json`. Every record carries:

```json
{
  "v": 1,
  "seq": 1042,
  "ts": "2026-12-11T18:04:22Z",
  "actor_type": "agent",
  "actor_id": "example-agent",
  "action": "proxy.allow",
  "target": "item:9f2c…",
  "decision": "allow",
  "reason": "policy:research-read",
  "grant_id": "grant:7d1a…",
  "request_id": "req:0b31…",
  "source": {"surface": "mcp", "addr": "192.0.2.12"},
  "detail": {"mode": "proxy", "ttl_s": 300},
  "prev_hash": "…64 hex…",
  "hash": "…64 hex…"
}
```

Rules:

- The JSON above is the canonical event before encryption. On disk, each event
  is stored as an XChaCha20-Poly1305 record; only `seq`, `hash`, the nonce and
  ciphertext are visible.
- `hash = SHA-256(canonical_json(event without hash))`. Canonicalization is fixed and versioned;
  the verifier ships in the repo and in the release binary.
- `prev_hash` is the previous event's `hash`; the first event uses 32 zero bytes.
- `detail` is an allowlist per action. Secret values, passphrases and token material are never
  fields, not even hashed.
- `seq` is monotonic per segment. Gaps are a verification failure.

### Event catalogue — everything that changes state or crosses a boundary

- `vault.unlock` (allow/deny), `vault.lock`, `vault.autolock`
- `item.create`, `item.update`, `item.delete`, `item.metadata_read`, `item.reveal`
- `policy.create`, `policy.update`, `policy.delete`
- `agent.enroll`, `agent.revoke`, `agent.key_rotate`
- `grant.request`, `grant.approve`, `grant.deny`, `grant.issue`,
  `grant.expire`, `grant.revoke`
- `proxy.request`, `proxy.route`, `proxy.allow`, `proxy.deny`, `proxy.upstream_error`
- `sign.request`, `sign.allow`, `sign.deny`, `sign.complete`
- `backup.create`, `backup.restore`, `key.rotate`, `recovery.use`
- `config.change`, `audit.export`, `audit.verify`
- `auth.failure` (uniform body, rate-limited)

Every event records a decision, including denials. A denial with no record is a bug.

### Write path (fail closed)

1. Build the event, compute its hash.
2. Encrypt the canonical event with XChaCha20-Poly1305 and append one framed record to the current segment; `fsync`.
3. Only then perform the action.
4. Append the outcome event (`*.complete`, `*.deny`) with the same `request_id`.

If step 2 fails, the request fails with a generic error and an operator alert. There is no
"log later" queue: a queue is a place secrets leak and actions happen unrecorded.

### Tamper evidence

- Segments roll at 64 MiB or 24 hours. Each segment ends with a checkpoint:
  `{segment, first_seq, last_seq, head_hash, ts}` signed with ML-DSA-65.
- Every event is encrypted before it reaches disk. The record carries only the
  sequence number, the event hash, a random nonce and the ciphertext; the AEAD
  AAD binds the segment index and sequence number. The audit key is derived
  from the audit signing seed, which is sealed under the vault key; locking the
  vault drops both the signing key and the audit key.
- A legacy plaintext segment is rewritten in place with encrypted records on
  the next unlock. The replacement is fsynced and atomically renamed; existing
  checkpoints remain valid because they cover the plaintext chain head, not the
  file bytes.
- The checkpoint head is anchored off-host daily: written to a second machine (or to Stacks)
  and optionally printed. An attacker with root on the vault host can rewrite the local log, but
  cannot rewrite the anchor without also compromising the second system.
- Verification recomputes every hash, decrypts every record when given the audit
  key, checks every checkpoint signature, and reports the first divergence by
  sequence number. It never repairs automatically. Without the key, an encrypted
  bundle fails verification rather than pretending the missing plaintext is valid.
- Implementation: `crates/lotus-core/src/audit` writes the chain; `lotus-verify <bundle-dir>
  --passphrase-file <file>` (or `--key-file <seed-hex>`) verifies an exported bundle offline. The
  Python reference in `prototype/audit_chain.py` remains the format cross-check for the chain;
  it does not implement the encrypted record format.
- The off-host anchor is still open (§13). Until it exists, deleting a whole trailing segment and
  its checkpoint leaves a shorter chain that is internally consistent; the external head
  comparison is what closes that gap.
- **A hash chain detects edits and reordering, not truncation.** Deleting the newest records
  leaves a shorter chain that is internally consistent. Verification must be given the most
  recent signed checkpoint; the head comparison is what catches a truncated tail. The reference
  implementation in `prototype/audit_chain.py` demonstrates both cases.

### Retention and access

- Default retention: 400 days, then sealed segments are archived and optionally pruned. Pruning
  is itself an audited action (`audit.prune`) and requires human approval.
- Agents may query only their own events, through a read-only scope.
- Export produces a single verifiable bundle: segments plus checkpoints plus the verifier's
  instructions. It contains no secret material.

## 8. Agent authorization

Three modes per item, per agent:

- **Deny** — default, including unknown agents.
- **Grant** — value released for a TTL and a use count, then revoked. Suitable for
  interactive use where the agent must hold the secret.
- **Proxy** — the agent never receives the value; the daemon attaches it to an outbound request
  to an authorized URL asset. The only mode that remains safe when the agent is fully
  compromised.

Supporting controls:

- Per-agent keypairs; requests are signed, and capability tokens are bound to the key
  (proof of possession). A token copied from an MCP config file is useless alone.
- Policies are deny-by-default **and use-only**, versioned, and audited. New policies created by
  group apply, direct grants or enrollment grant only brokered use; no policy field permits raw
  secret delivery, and there is no agent-facing secret-return endpoint. An agent exercises a credential through
  `ssh_exec` or `proxy_request`. Changing policy access requires the GUI. The Bearer can still
  reveal an item in the admin GUI for vault management; that route is not exposed to agents.
- Access groups may link credential groups. Effective membership is the union of direct
  credentials and the current members of every linked credential group (`group_effective_items`);
  a credential-group edit changes effective access immediately. Apply still creates the missing
  policies, and removing a member does not revoke an existing policy.
- `agents.last_seen_at` records the last authenticated agent request. It is operational metadata,
  never an authorization input, and is updated only after the signature or internal token checks.
- Group membership grants access. The legacy `high_risk` field is metadata only; there is no
  approval queue in v0.12.0. Group apply creates missing use policies and never changes a
  credential's disclosure setting because disclosure is not configurable.
- **Access modes no longer affect disclosure.** A group or agent may be marked `inherit` or
  `brokered`; both resolve to brokered use. Legacy `plaintext` rows normalize to `brokered` on
  read. An agent may set `unlock_mode = allowed` for a direct per-agent ML-KEM wrap, `inherit`
  for group unlock wraps, or `denied`; group membership is no longer required for an allowed
  agent.
- **Group schedules gate group-derived access.** A group may carry the same recurring window,
  expiry and auto-delete fields as an agent. The schedule gates credentials granted through that
  group and the group's unlock path; direct agent grants are unaffected. An item reachable through
  multiple groups is open when any of those groups is open. Group auto-delete removes the group
  and audits `group.autoprune`; it does not revoke existing policies.
- Rate limits per agent and per item; repeated denials raise an alert.
- Canary items: fake credentials that no legitimate workflow needs. Any read is an incident.

### Brokered SSH and assets

Authorization is **agent + credential + asset inside an environment**, never a command allowlist.
An asset is an IP/subnet (`network`) or a domain (`domain`, optionally `*.parent`). Legacy `host`
and `url` rows remain readable for existing deployments, but are not the new asset model. A
credential may align to many assets and asset groups;
alignment says what the credential can open. An environment authorizes agents, credentials and
assets; the target is reachable only when all four edges exist, and removing any edge closes the
path immediately. Saving an environment aligns each of its credentials to every target the
environment authorizes, so adding an IP/subnet, domain or asset group does not leave those
credentials stranded. A network asset authorizes any IP and any port inside its CIDR; the agent
chooses the concrete target at execution.

For an SSH or password credential, the agent cannot receive the secret; it calls `ssh_exec` with
an `asset_id`, a target (for a network asset), an optional port, and a command. The daemon checks
the signed `ExecRequest`, including its `issued_at` and nonce, before spending a one-use grant, then
verifies `access_asset_allows(agent, item, asset)` and that the target is inside the network CIDR.
A domain asset pins the name (or wildcard subtree); a network asset lets the agent choose any IP
and port inside it. Both proxy and Brokered SSH resolve a domain once, immediately before the
connection. Every answer must be a unicast address: loopback, unspecified, link-local (including
`169.254.169.254`), multicast and broadcast answers are refused, and one bad answer rejects the
whole set. Private, CGNAT and ULA space is refused unless the asset's `allow_private` flag is set;
new domain assets default to false, while assets created before schema 15 migrate with the flag set
so existing homelab targets keep working. The proxy pins the validated addresses in its HTTP client, and the executor connects to the
pinned literal IP with `HostKeyAlias` preserving the authorized name for `known_hosts`. The credential supplies
the username and authentication kind. Command arguments are data after the destination: the daemon
does not match them against an allowlist and does not reject shell metacharacters, because the
broker is not a command-control system. `lotus-exec` runs the command with pinned `known_hosts`,
no local shell, a capped output and a timeout that kills the local process group. A timed-out
remote command may continue on the target; the executor cannot reliably terminate it.

Sudo escalation is a per-credential capability, not a separate policy. A password or SSH
credential may carry an optional encrypted `sudo_password` field. When the signed `ExecRequest`
sets `sudo: true`, the daemon requires that field (denying with reason `sudo_password` when it is
absent) and passes it to the executor; the executor runs the remote command through
`sudo -S -k -p ''` and writes the password to stdin, never argv or the environment. Sudo requests
carry a `:sudo` suffix on the audited exec target. The host's sudoers remains the command policy;
Lotus adds no allowlist. A credential with a sudo password is root-equivalent on its aligned
assets and belongs in a restricted access group.

Unknown or changed host keys fail closed. The executor scans the presented key without
authenticating, the daemon stages a `host_key.trust` proposal with the SHA-256 fingerprint, and
the Bearer approves it before the key is used. Approved public keys live in the clear `host_keys`
table and are supplied to the executor per request; the operator-maintained base
`/etc/lotus-bearer/known_hosts` remains supported. No agent path can auto-trust a host key.

For HTTP, a proxy policy names an IP/subnet or domain asset instead of a host/path allowlist. An
IP/subnet allows any IP and port inside its CIDR; a domain allows that name (or wildcard) on any
port. Legacy URL assets keep their scheme, host, port and path boundary. All require environment
access to the asset. When no explicit proxy route exists, the daemon derives an ephemeral route
from the credential's effective asset alignment: password credentials use form login (default
`/login`, `username`/`password`, `rememberMe=true`); API tokens use a configurable header and
optional prefix, defaulting to a raw `Authorization` token. The route is not persisted; every
request re-evaluates the current group, credential and asset graph and audits `proxy.route`. Explicit routes remain the override for custom auth. Legacy
host/path policies remain readable. The daemon attaches the secret and returns only the upstream
response; the agent never sees the credential.

Item types declare their supported use modes. `password` supports proxy and SSH exec;
`token` supports proxy; `ssh` supports SSH exec; notes and recovery codes expose no use mode. `GET
/api/items` and the detail response expose `use_modes`, and proxy policy creation rejects a type
that cannot be proxied.

## 9. Memory and process hygiene

- `mlockall(MCL_CURRENT | MCL_FUTURE)` at startup; refuse to start if it fails.
- `prctl(PR_SET_DUMPABLE, 0)`; no core dumps; `RLIMIT_CORE=0`.
- No swap on the host, or encrypted swap only. The deployment check fails otherwise.
- Secrets in `SecretBox`/`Zeroizing<Vec<u8>>`; zeroized on drop; no `Clone` on key types.
- Panic handler aborts without unwinding through secret-holding frames.
- Auto-lock after 15 minutes idle, on GUI disconnect, on suspend, and on `SIGUSR1`.
- The daemon runs as a dedicated unprivileged user with a systemd sandbox
  (`ProtectSystem=strict`, `NoNewPrivileges`, `MemoryDenyWriteExecute`, `SystemCallFilter`,
  `RestrictAddressFamilies=AF_UNIX AF_INET`).

## 10. Supply chain and build

- Rust, pinned toolchain (`rust-toolchain.toml`), `Cargo.lock` committed.
- Dependencies pinned by version and reviewed; `cargo-deny` (licenses, advisories, sources) and
  `cargo-audit` run in CI and fail the build.
- `unsafe` forbidden except in one audited FFI module; `#![forbid(unsafe_code)]` elsewhere.
- SBOM generated (`cargo-cyclonedx`) and published with each release.
- Reproducible builds are not yet implemented in CI. Signed releases are intentionally deferred
  until the operator says otherwise; the current source build is not a signed release.
- No network access from the daemon except the proxy's allowlisted destinations. DNS for the
  proxy resolves through the LAN resolver; egress is denied by default.

## 11. Assurance plan

| Layer | What runs | Gate |
| --- | --- | --- |
| Unit | Invariant tests above, canonicalization, envelope parsing | every commit |
| Property | Policy/grant state machine; no sequence of operations yields an unauthorized read | every commit |
| Fuzz | Audit parser/verifier, envelope decoder, API body parser | nightly, 10 min each |
| Known answers | ML-KEM, ML-DSA, SLH-DSA ACVP vectors; Argon2 vectors | every commit |
| Mutation | `cargo-mutants` on authz and audit modules; survivors reviewed | weekly |
| Fault injection | Kill -9 during audit append and during item write; verify no unrecorded action | every release |
| Restore | Backup/restore, counter rollback attempt, audit head rollback attempt | every release |
| Static | `clippy -D warnings`, `miri` on unsafe module | every commit |
| Dependency | `cargo-audit`, `cargo-deny`, SBOM diff | every commit |
| External | Threat-model review, code audit, GUI/API penetration test | before v1 |

The audit log itself is part of the test surface: CI generates events, exports the bundle,
verifies it with the standalone verifier, tampers with one byte in three different positions,
and asserts the verifier reports the correct first-bad sequence.

## 12. What "audit everything" cannot promise

- With root on the host, an attacker can stop the daemon and forge a fresh log. The external
  daily anchor is what bounds that: they can hide activity after the last anchor, not before it.
- A grant hands the secret to the agent; whatever the agent does next is outside the vault's
  sight. Proxy mode exists for that reason.
- Audit records prove what the vault decided. There is no high-risk approval queue in v0.12.0;
  group membership is the access boundary, and the legacy `high_risk` field is metadata only.
- The audit log contains sensitive metadata (who accessed what, when). Event bodies are encrypted
  with XChaCha20-Poly1305 under the audit key; segments expose only sequence numbers, event hashes,
  random nonces and signed checkpoint metadata. The key is sealed under the vault key and dropped
  on lock, so exported bundles and backups contain ciphertext, not event text. They still reveal
  access volume and timing and should be protected as sensitive. Backups created before migration
  remain plaintext until replaced.

## 13. Open decisions

The name is decided: `Lotus Bearer`; the policy line is **LOTUS — Let Only The User See**.

1. Second factor in v1: decided — passphrase plus a 24-word recovery phrase. No hardware
   second factor ships in v1. There is no YubiKey, and the unprivileged LXC cannot take a vTPM;
   a small VM with a vTPM is a later deployment option.
2. Where the daily anchor lives: a second host on the LAN, Stacks, or a printed sheet.
3. GUI: decided — local web app on `127.0.0.1:8710`.
4. Retention: 400 days proposed; longer means more metadata at rest.
