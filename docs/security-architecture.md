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
| Audit log | Proves what happened | Append-only segments, hash-chained, signed checkpoints |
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

Each invariant is a property test or an integration test. CI fails if the test is missing.

| ID | Invariant | Verified by |
| --- | --- | --- |
| INV-1 | Deny by default: an item with no policy granting the caller is unreadable, and an unknown action is refused. | `authz_default_deny` |
| INV-2 | Fail closed: if the audit record cannot be durably written, the action is not performed. | `audit_fail_closed` (fault-injected fsync failure) |
| INV-3 | No plaintext secret appears in logs, errors, metrics, panic messages or core dumps. | `redaction_no_secret_leak`, fuzz + grep over fixtures |
| INV-4 | Only the GUI surface can unlock, lock, change policy, or approve. The agent surface can do none of these. | `agent_cannot_admin` |
| INV-5 | Every agent action is scoped to one item (or group), one mode, a TTL and a use count. | `grant_bounds` |
| INV-6 | Keys are held in mlocked memory, zeroized on drop, never swapped, and core dumps are disabled. | `memory_hygiene` (process flags + canary) |
| INV-7 | The audit log is append-only and hash-chained; any edit, deletion or reorder is detectable. | `audit_tamper_detected` |
| INV-8 | Every ciphertext carries a suite identifier and parameters; no implicit algorithm. | `envelope_suite_required` |
| INV-9 | Only audited crypto libraries are linked; no hand-rolled primitives. | dependency review + `cargo-deny` |
| INV-10 | A stateful signer persists its counter before releasing a signature and refuses to sign when state is uncertain. | `signer_state_rollback_refused` |
| INV-11 | An exported audit log verifies offline, without the daemon or its keys. | `audit_offline_verify` |
| INV-12 | Releases are reproducible and signed; the SBOM matches the binary. | `reproducible_build` in CI |
| INV-13 | A locked vault serves no secret and holds no key material. | `locked_vault_serves_nothing` |
| INV-14 | Backup and restore cannot roll back the signing counter or the audit head. | `restore_state_monotonic` |
| INV-15 | Every authentication failure is logged, rate-limited, and indistinguishable to the caller. | `auth_failure_uniform` |

## 6. Cryptography

### Key hierarchy

```
passphrase ──Argon2id(64–256 MiB, t=3, p=1)──► root key (32 B)
root key ──XChaCha20-Poly1305 unwrap──► vault key (32 B, random)
vault key ──HKDF-SHA-256(context=item id)──► item key (32 B)
item key ──XChaCha20-Poly1305(AAD=id||version)──► item blob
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
- Agent delivery: when a secret must reach an agent process, it is encrypted to that agent's
  ML-KEM-768 public key, hybrid with X25519, HKDF-derived into XChaCha20-Poly1305. A
  TLS-terminating proxy cannot read it.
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
re-encrypted lazily, item by item, with progress tracked in the audit log.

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
  "action": "grant.redeem",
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
- `grant.request`, `grant.approve`, `grant.deny`, `grant.issue`, `grant.redeem`,
  `grant.expire`, `grant.revoke`
- `proxy.request`, `proxy.allow`, `proxy.deny`, `proxy.upstream_error`
- `sign.request`, `sign.allow`, `sign.deny`, `sign.complete`
- `backup.create`, `backup.restore`, `key.rotate`, `recovery.use`
- `config.change`, `audit.export`, `audit.verify`
- `auth.failure` (uniform body, rate-limited)

Every event records a decision, including denials. A denial with no record is a bug.

### Write path (fail closed)

1. Build the event, compute its hash.
2. Append to the current segment; `fsync`.
3. Only then perform the action.
4. Append the outcome event (`*.complete`, `*.deny`) with the same `request_id`.

If step 2 fails, the request fails with a generic error and an operator alert. There is no
"log later" queue: a queue is a place secrets leak and actions happen unrecorded.

### Tamper evidence

- Segments roll at 64 MiB or 24 hours. Each segment ends with a checkpoint:
  `{segment, first_seq, last_seq, head_hash, ts}` signed with ML-DSA-65.
- The checkpoint head is anchored off-host daily: written to a second machine (or to Stacks)
  and optionally printed. An attacker with root on the vault host can rewrite the local log, but
  cannot rewrite the anchor without also compromising the second system.
- Verification recomputes every hash, checks every checkpoint signature, and reports the first
  divergence by sequence number. It never repairs automatically.
- Implementation: `crates/lotus-core/src/audit` writes the chain; `lotus-verify <bundle-dir>`
  verifies an exported bundle offline. The Python reference in `prototype/audit_chain.py` remains
  the format cross-check.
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
  to an allowlisted host and path. The only mode that remains safe when the agent is fully
  compromised.

Supporting controls:

- Per-agent keypairs; requests are signed, and capability tokens are bound to the key
  (proof of possession). A token copied from an MCP config file is useless alone.
- Policies are deny-by-default, versioned, and audited. Changing one requires the GUI.
- Human approval for items tagged `high-risk`; approval happens in the GUI, never in chat.
- Rate limits per agent and per item; repeated denials raise an alert.
- Canary items: fake credentials that no legitimate workflow needs. Any read is an incident.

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
- Reproducible builds in a pinned container; release binaries signed with SLH-DSA; the signing
  key is offline.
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
- Audit records prove what the vault decided, not that the human approved with full
  understanding. The GUI must show the item, the agent, the purpose and the TTL at approval time.
- The audit log contains sensitive metadata (who accessed what, when). It is encrypted at rest
  and exported only on request.

## 13. Open decisions

The name is decided: `Lotus Bearer`; the policy line is **LOTUS — Let Only The User See**.

1. Second factor in v1: decided — passphrase plus a 24-word recovery phrase. No hardware
   second factor ships in v1. There is no YubiKey, and the unprivileged LXC cannot take a vTPM;
   a small VM with a vTPM is a later deployment option.
2. Where the daily anchor lives: a second host on the LAN, Stacks, or a printed sheet.
3. GUI: decided — local web app on `127.0.0.1:8710`.
4. Retention: 400 days proposed; longer means more metadata at rest.
