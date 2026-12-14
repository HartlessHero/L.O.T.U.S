<p align="center">
  <img src="docs/assets/logo-lockup-v2.png" alt="Lotus Bearer" width="280">
</p>

<h1 align="center">Lotus Bearer</h1>

<p align="center"><strong>Let only the user see.</strong></p>

<p align="center">
  A local credential vault for one human and the agents that work for them.
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#mcp-for-agents">MCP</a> ·
  <a href="#documentation">Documentation</a>
</p>

---

Lotus Bearer keeps credentials encrypted on a host you control. The human — the
Bearer — unlocks the vault in a local GUI and is the only party that ever sees a
secret in the clear. Agents authenticate with their own keys, receive scoped,
one-use grants, and never hold the vault key.

It is built for the case where one person runs several agents and needs to give
them access to real systems without putting passwords in prompts, environment
files, or an agent framework's memory.

**Status: v0.12.0.** The suite contains 128 tests; formatting and clippy are
clean. The daemon is a source build; the last
signed release was 0.10.7. This code has not had an external security audit, and
the off-host audit anchor is still an open design decision.

## What it gives you

- **Generated credentials.** Ed25519 SSH keys can be generated in the credential
  form. The private key stays encrypted in the vault; the public key is ready to
  paste into GitHub or an `authorized_keys` file.
- **A human gate.** The GUI binds to `127.0.0.1`; the vault serves nothing until
  the Bearer unlocks it. Locking is one click, and the daemon auto-locks after
  15 minutes idle.
- **Group-scoped access, not a policy editor.** A group bundles credentials and
  agents. Membership is the access boundary. There is no approval queue and no
  per-agent policy form.
- **Editable agent access.** Selecting an agent in Environment opens its access
  sheet, where direct credentials can be granted or removed in place.
- **One-use grants.** An authorized agent asks for a credential, receives a
  short-lived grant, redeems it once, and gets only that secret. The model never
  sees the vault key.
- **Use-only SSH.** An SSH or password credential can carry a policy that
  confines agents to exact hosts, users and argument lists. The agent receives
  only command output; `lotus-exec` holds the key or password and enforces the
  policy. It is opt-in per credential and requires the separate executor service.
- **Agent-owned identity.** ML-DSA-65 signs requests. ML-KEM-768 wraps the
  unlock key for agents in an **unlock group**, so an agent can wake the vault
  without ever receiving the passphrase.
- **MCP-native brokering.** `lotus-mcp` is a local stdio MCP server that owns the
  agent's private keys. An MCP client calls `enroll`, `unlock`,
  `list_credentials`, `request_credential`, and `redeem_credential`; key
  material stays inside the broker process.
- **A tamper-evident local audit trail.** Every request, denial, issue, redeem,
  enrollment, and revocation is appended to a hash-chained, signed, encrypted
  audit log before the action takes effect. The local chain is not a substitute
  for an off-host anchor; that work is still open.

## How it works

```mermaid
flowchart LR
    Human([Bearer]) -->|passphrase| GUI[Lotus GUI<br/>127.0.0.1]
    GUI --> Daemon[lotusd]
    Agent[Agent] --> Broker[lotus-mcp<br/>owns agent keys]
    Broker -->|HTTPS + ML-DSA<br/>signed request| Daemon
    Daemon --> Vault[(Encrypted SQLite)]
    Daemon --> Audit[(Hash-chained<br/>audit log)]
    Vault -.->|one-use grant| Broker
    Broker -.->|secret, once| Agent
```

The daemon has two surfaces:

| Surface | Default | Purpose |
| --- | --- | --- |
| GUI | `127.0.0.1:8710` | Human unlock, groups, credentials, enrollment, backups |
| Agent TLS | `:9443` when enabled | Signed agent requests, MCP bridge, unlock groups |

The agent listener has no admin verbs. A credential is encrypted under a key
derived from the vault key; the vault key is wrapped by the passphrase and,
separately, by the recovery phrase. See
[`docs/security-architecture.md`](docs/security-architecture.md) for the threat
model and the invariant-to-test map.

## Quick start

Requirements: Rust 1.100.1 or newer, a Linux host, and enough `RLIMIT_MEMLOCK`
for the daemon to lock its key pages. For a full deployment, use the provided
systemd unit rather than running the daemon as your login user.

```sh
git clone git@github.com:hodlhart/lotusbearer.git
cd lotusbearer

cargo build --release

# Local development data directory and GUI on loopback.
mkdir -p ./data
chmod 700 ./data
./target/release/lotusd --data-dir ./data
```

Open <http://127.0.0.1:8710>, create the vault, and save the 24-word recovery
phrase. The recovery phrase is shown once and is never stored by the daemon.

For a systemd deployment, copy `deploy/config.toml` and
`deploy/lotusd.service` into place, create the `lotus` and `lotus-agents`
accounts and directories described in [`docs/build.md`](docs/build.md), install
the `lotusd`, `lotus`, and `lotus-mcp` binaries, then:

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now lotusd
```

## MCP for agents

`lotus-mcp` is the key-owning broker. It is a stdio MCP server, so the MCP
client starts it; the model never gets a private seed or a vault passphrase.

```sh
lotus-mcp \
  --vault https://vault.example.com:9443 \
  --key-dir ~/.lotus/agent \
  --name my-agent \
  --ca ~/.lotus/lotus-ca.pem
```

Point any MCP client at that command:

```yaml
mcp_servers:
  lotus:
    command: /home/user/.local/bin/lotus-mcp
    args:
      - --vault
      - https://vault.example.com:9443
      - --key-dir
      - /home/user/.lotus/agent
      - --name
      - my-agent
      - --ca
      - /home/user/.lotus/lotus-ca.pem
    timeout: 60
    connect_timeout: 20
```

The broker exposes nine tools:

| Tool | Purpose |
| --- | --- |
| `enroll` | Generate the agent keypairs and start a pending enrollment |
| `enrollment_status` | Poll until the Bearer approves the request |
| `whoami` | Confirm the enrolled agent identity |
| `list_credentials` | List metadata for credentials this agent may request |
| `unlock` | Unlock the vault with the agent's ML-KEM group wrap |
| `request_credential` | Ask for a one-use grant for an item |
| `redeem_credential` | Redeem the grant and return the secret once |
| `ssh_exec` | Use an SSH item without receiving its key or password; exact host, user and argv policy |
| `proxy_request` | Make an HTTP request without receiving the token; host, path and method policy apply |

Enrollment is GUI-approved. The agent prints a six-digit code; the Bearer
compares it in **Agents → Pending agents**, approves the request, and adds the
agent to an access group. Ticking **Allow members to unlock the vault** wraps
that group's unlock key to every member's ML-KEM public key. The agent can then
unlock without the passphrase.

See [`docs/agent-enrollment.md`](docs/agent-enrollment.md) for the full
enrollment and unlock flow.

## Security boundaries

- Private keys are generated and held by `lotus-mcp`, not by the model or the
  MCP client's prompt.
- The GUI is loopback-only. Remote agents use the TLS listener with a
  server-authenticated certificate; the listener exposes no admin routes.
- Grants are one-use, TTL-bounded, rate-limited, and signed by the daemon.
- Use-only SSH items refuse redemption and require an exact host, user and argv
  policy. Command arguments are validated, `known_hosts` is pinned, and the
  executor never reads the vault.
- A disabled or revoked agent is refused by every agent route. Removing an
  agent from a group prevents future unlocks, but does not retroactively revoke
  an already-issued grant.
- Audit event bodies are encrypted per record at rest. The audit key is sealed
  under the vault key and dropped on lock; new backups and exported bundles
  contain ciphertext, while sequence numbers, hashes and checkpoint metadata
  remain visible. Older plaintext backups remain sensitive. The verifier needs
  the audit key or the vault passphrase.
- This is not a hardware-backed vault. A compromised host with the vault
  unlocked can read what the daemon can read. The off-host audit anchor is not
  implemented, so a whole trailing audit segment deletion is not detected by a
  remote witness.

## Documentation

- [Security architecture](docs/security-architecture.md) — threat model,
  cryptography, invariants, assurance plan.
- [Build plan](docs/build.md) — milestones, crate layout, schema, deployment.
- [Agent enrollment](docs/agent-enrollment.md) — MCP and manual enrollment,
  unlock groups, credential use.
- [Audit event schema](docs/audit-event.schema.json) — hash-chain record format.
- [Naming](docs/naming.md) — product vocabulary and the LOTUS acronym.

## Repository layout

```
crates/lotus-core   cryptography, envelopes, encrypted SQLite store, audit
crates/lotusd       daemon: GUI, agent listener, MCP bridge, TLS
crates/lotus        CLI and the lotus-mcp broker
crates/lotus-release offline release signer
crates/lotus-verify standalone audit verifier
ui/                 embedded HTML/CSS/JS; no framework and no CDN
docs/               architecture, build and enrollment documentation
deploy/             systemd unit and daemon configuration
```
