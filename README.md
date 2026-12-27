<p align="center">
  <img src="docs/banner.png" alt="L.O.T.U.S — let only the user see" width="100%">
</p>

<p align="center">
  A quantum-resistant password vault and dynamic proxy broker for AI agents.
  Credentials stay encrypted on a host you control; agents receive scoped,
  one-use grants and brokered access to the assets you authorize — never the
  secrets themselves.
</p>

> **Pre-release — not for production.** L.O.T.U.S is under active development
> and has not had an external security audit. Do not use it with production
> credentials or in a production environment. The schema, APIs and storage
> format may change without notice. See [License and legal](#license-and-legal)
> and [`LEGAL.md`](LEGAL.md).

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#mcp-for-agents">MCP</a> ·
  <a href="#documentation">Documentation</a>
</p>

## What it gives you

- **Generated credentials.** Ed25519 SSH keys can be generated in the credential
  form. The private key stays encrypted in the vault; the public key is ready to
  paste into GitHub or an `authorized_keys` file.
- **A local-first unlock gate.** The GUI binds to `127.0.0.1` and the vault serves
  nothing until it is unlocked. Locking is one click, and the daemon auto-locks
  after 15 minutes idle.
- **Network GUI, off by default.** You can enable a second HTTPS listener on one
  concrete interface address — a LAN address or a public IP — and restrict it to
  a source-IP allowlist. It never binds `0.0.0.0`, refuses a `0.0.0.0/0`
  allowlist, and keeps loopback available for local recovery. The listener uses
  its own certificate and serves the CA at `/api/tls/ca.pem` so you can install
  it on the device you use. Settings live in `gui.json` (0600), and enabling or
  disabling the listener is audited.
- **Assets, not command policy.** An asset is an IP/subnet or a domain
  (optionally `*.parent`). It authorizes any IP and port in that scope, and
  the MCP client chooses the concrete target. A credential can be aligned to
  many assets and asset groups; an environment authorizes which of those
  targets its agents may reach. There is no command allowlist, because the
  broker does not police what the remote account can do once it is authorized.
- **Group-scoped access, not a policy editor.** An environment bundles
  credentials, agents and target assets. Membership is the access boundary;
  there is no approval queue and no per-agent policy form.
- **Editable agent access.** Selecting an agent in Graft opens its access
  sheet, where direct credentials can be granted or removed in place.
- **One-use use grants.** An authorized agent asks for a short-lived grant, then
  exercises it through `ssh_exec`, `snmp_request` or `proxy_request`; the secret
  stays in the daemon.
- **Brokered SSH.** An SSH or password credential is aligned to an IP/subnet or domain asset.
  The agent receives command output only; `lotus-exec` holds the key or password
  and opens the connection. It requires the separate executor service. A Cisco
  credential can also carry an enable password; when present, the executor enters
  enable mode over the same interactive session and strips the exchange from the
  output. A password or SSH credential can carry an optional sudo password;
  `ssh_exec` with `sudo: true` runs the command through `sudo -S` on the target,
  with the password sent over stdin, never in argv or the environment. A
  sudo-capable credential is root-equivalent on its aligned assets; keep it in a
  restricted access group.
- **Host-key approval.** Brokered SSH never trusts a host on first use. An
  unknown or changed host key is scanned without credentials and staged as a
  `host_key.trust` proposal with its SHA-256 fingerprint; the User compares it
  with the host console and approves it in **Proposals** before the key is used.
- **Brokered SNMPv3.** An SNMP credential is aligned to an asset. The agent asks
  for `get` or `walk` against numeric OIDs and receives typed varbinds; the
  executor holds the v3 auth and privacy passwords. SNMPv1 and v2c are not
  brokered, and the credential form only accepts v3.
- **Brokered HTTP with automatic routes.** A token or password credential is
  aligned to an IP/subnet or domain asset. The daemon verifies the target scope,
  attaches the secret, and returns only the upstream response. When no explicit
  route exists, it builds an ephemeral route from the credential's effective
  asset alignment and the requested URL. Password credentials use form login;
  tokens use a configurable header and optional prefix, defaulting to a raw
  `Authorization` header. The route is re-checked on every request and never
  persisted.
- **Requests live in Activity.** SSH and proxy calls appear in the audit bloom:
  SSH petals are green, proxy petals gold, and denials red. Automatic route
  creation is logged as `proxy.route`; there is no separate Requests page.
- **Agent-owned identity.** ML-DSA-65 signs requests. ML-KEM-768 wraps the
  unlock key for agents in an **unlock group** — a Graft marked to unlock, an
  agent group marked to unlock, or a single agent with its own wrap — so an
  agent can wake the vault without ever receiving the passphrase.
- **MCP-native brokering.** `lotus-mcp` is a local stdio MCP server that owns the
  agent's private keys. An MCP client calls `enroll`, `unlock`,
  `list_credentials`, `ssh_exec`, `snmp_request` and `proxy_request`; key material
  stays inside the broker process and credential secrets never leave the daemon.
- **A tamper-evident local audit trail.** Every request, denial, issue, use,
  enrollment, and revocation is appended to a hash-chained, signed, encrypted
  audit log before the action takes effect. The local chain is not a substitute
  for an off-host anchor; that work is still open.

## How it works

```mermaid
flowchart LR
    GUI[Lotus GUI<br/>127.0.0.1<br/>optional TLS] -->|passphrase unlock| Daemon[lotusd]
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
| GUI | `127.0.0.1:8710` | Vault unlock, groups, credentials, enrollment, backups |
| GUI network | one interface IP:8710, TLS, off | Same GUI, allowlisted source IPs only |
| Agent TLS | `:9443` when enabled | Signed agent requests, MCP bridge, unlock groups |

The agent listener has no admin verbs. A credential is encrypted under a key
derived from the vault key; the vault key is wrapped by the passphrase and,
separately, by the recovery phrase. See
[`docs/security-architecture.md`](docs/security-architecture.md) for the threat
model and the invariant-to-test map.

## Quick start

Requirements: Rust 1.100.1 or newer and a Linux host. Release builds refuse to
start unless `mlockall` succeeds; local development uses the debug build, which
only warns when the default `RLIMIT_MEMLOCK` is too small. For a full deployment,
use the provided systemd units and their `LimitMEMLOCK=infinity` setting rather
than running the daemon as your login user.

```sh
git clone https://github.com/HartlessHero/L.O.T.U.S.git
cd L.O.T.U.S

# Local development build (tolerates the usual 8 MiB memlock limit).
cargo build -p lotusd

# Local development data directory and GUI on loopback.
mkdir -p ./data
chmod 700 ./data
./target/debug/lotusd --data-dir ./data
```

Open <http://127.0.0.1:8710>, create the vault, and save the 24-word recovery
phrase. The recovery phrase is shown once and is never stored by the daemon.
For a screen-by-screen walkthrough with sample data, see
[`docs/setup.md`](docs/setup.md).
To reach the GUI from another device, open **Settings → Network access** and
enable the TLS listener on one interface address with a source-IP allowlist. It
is off by default and never binds `0.0.0.0`.

### Reaching the GUI before the network listener exists

The first setup and unlock always happen on the loopback listener. When
`lotusd` runs on another machine, forward that port over SSH from the machine
that has the browser:

```sh
ssh -N -L 8710:127.0.0.1:8710 admin@vault.example
```

Then open <http://127.0.0.1:8710>. Keep the local port at `8710`: the daemon's
Host allowlist matches `127.0.0.1:8710` exactly. If the port is already in use,
stop the process holding it rather than moving the forward to another port.

When the vault is behind a jump host:

```sh
ssh -J root@jump.example -L 8710:127.0.0.1:8710 admin@vault.example
```

Run the forward on the laptop, not inside a container or on the vault host:
a forward opened in a service container binds a port the browser cannot see.
This SSH path is for administration. It is separate from the optional network
GUI listener and from the agent TLS listener.

For a systemd deployment, copy `deploy/config.toml`, `deploy/lotusd.service` and
`deploy/lotus-exec.service` into place, create the `lotus`, `lotusexec` and
`lotus-agents` accounts and directories described in [`docs/build.md`](docs/build.md),
seed `/etc/lotus/known_hosts` for the executor, install the `lotusd`,
`lotus`, `lotus-mcp` and `lotus-exec` binaries, then:

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now lotusd lotus-exec
```

## Updates

Back up before every update. Schema changes are forward-only: a newer daemon
migrates the vault on startup, and an older daemon cannot restore a backup made
by a newer schema. Review [`CHANGELOG.md`](CHANGELOG.md) first.

### Manual updates

Manual updates work from the tracked `main` branch, from a signed GitHub
release, or from an update the GUI staged after verification.

1. Create a backup from **Backups** in the GUI, or from the CLI:

   ```sh
   lotus backup --data-dir /var/lib/lotus \
     --out ~/lotus-backup.lotus --passphrase-file ~/.lotus-pass
   ```

2. Fetch and build the current `main` branch:

   ```sh
   git pull --ff-only
   cargo build --release --locked
   ```

   Until tagged release artifacts are published, `main` is the update source.

3. Stop the services, replace the binaries, and restart:

   ```sh
   sudo systemctl stop lotusd lotus-exec
   sudo install -m 0755 \
     target/release/lotus target/release/lotusd target/release/lotus-mcp \
     target/release/lotus-exec target/release/lotus-verify target/release/lotus-release \
     /usr/local/bin/
   sudo systemctl start lotusd lotus-exec
   sudo systemctl status --no-pager lotusd lotus-exec
   ```

4. Verify the daemon and the deployment:

   ```sh
   curl -fsS http://127.0.0.1:8710/api/status
   lotus doctor --data-dir /var/lib/lotus --socket /run/lotus/agent.sock
   ```

To update from a signed GitHub release instead of building from source, use the
release directory produced by `scripts/release.sh` (binaries under `bin/`,
signatures beside `SHA256SUMS`), verify it, then install the same way:

```sh
sha256sum -c SHA256SUMS
for name in lotus lotusd lotus-mcp lotus-exec lotus-verify lotus-release; do
  lotus-release verify --pub release.pub --in "bin/$name" --sig "$name.sig"
done
```

Verify `release.pub` out of band before trusting a downloaded release. If the GUI
staged an update under `<data-dir>/updates/<version>/bin`, install those verified
binaries the same way and restart the services.

For a user-level install, use `systemctl --user` for the same stop/start
commands on the units you installed, and install the binaries into
`~/.local/bin` instead of `/usr/local/bin`.

### Update checks in the GUI

**Settings → Software updates** has an off-by-default toggle, **Check GitHub for
updates when I sign in**. When it is on, the daemon asks the public GitHub repository for
the latest release on each successful sign-in and shows a banner when a newer version is
available. Until tagged releases exist, the check falls back to the workspace version in
`Cargo.toml` on `main` and links to the repository; it does not auto-install source-only
versions.

To enable verified in-app updates, publish a GitHub release whose assets contain all six
binaries (`lotus`, `lotusd`, `lotus-mcp`, `lotus-exec`, `lotus-verify`, `lotus-release`),
each `<name>.sig`, `SHA256SUMS` and `release.pub`; `scripts/release.sh` writes these files
under `dist/lotus-<version>/`. On **Update now**, the daemon downloads the assets over
HTTPS, checks every binary against `SHA256SUMS` and its SLH-DSA-SHA2-128s signature under
`<data-dir>/update-release-key.pub`, and stages the verified copy under
`<data-dir>/updates/<version>/bin`. The first verified release pins that public key;
pre-place the key file to pin it in advance. Existing binaries in the daemon's own
directory are replaced atomically when that directory is writable; otherwise the update
is staged and an administrator must install its `bin/` files. Restart `lotusd` (and
`lotus-exec` when it was replaced) to run the new version. A system service under
`/usr/local/bin` is normally root-owned, so expect the staged path there.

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

The broker exposes twelve tools:

| Tool | Purpose |
| --- | --- |
| `enroll` | Generate the agent keypairs and start a pending enrollment |
| `enrollment_status` | Poll until the local GUI approves the request |
| `whoami` | Confirm the enrolled agent identity |
| `list_credentials` | List metadata for credentials this agent may request |
| `unlock` | Unlock the vault with the agent's ML-KEM group wrap |
| `ssh_exec` | Use an SSH item against an authorized IP/subnet or domain target without receiving its key or password; pass `sudo: true` to run through `sudo -S` with the credential's sudo password |
| `snmp_request` | Use an SNMPv3 credential against an authorized asset without receiving its auth or privacy passwords |
| `proxy_request` | Make an HTTP request without receiving the token. An explicit route is used when present; otherwise the broker builds an ephemeral route from the credential's effective asset alignment. |
| `propose_change` | Stage a credential, target, asset-group, environment or host-key change for the User to review and approve. Credential proposals may include a write-only secret; `host_key.trust` stages a public SSH host key and fingerprint. |
| `list_proposals` | List this agent's staged proposals and their status. |
| `get_proposal` | Read one proposal with the server-generated current-versus-proposed diff. |
| `withdraw_proposal` | Withdraw a pending proposal owned by the calling agent. |

Enrollment is approved in the local GUI. The agent prints a six-digit code; the
GUI shows the same code, and approving the request adds the agent. Add it to an
agent group on the Agents page afterward. Ticking **Allow members to unlock the vault**
wraps that group's unlock key to every member's ML-KEM public key. The agent can
then unlock without the passphrase.

See [`docs/agent-enrollment.md`](docs/agent-enrollment.md) for the full
enrollment and unlock flow.

## Automatic proxy routes

The agent does not need a route page or a separate manual setup step. It calls
`proxy_request` with an item id, method and URL. The daemon resolves the
credential's effective assets through the agent's access groups, matches the
URL to an authorized IP/subnet, domain or URL asset, and builds a route for that
request only.

- **Password credentials** use form login. The automatic route defaults to
  `/login`, the `username` and `password` fields, and `rememberMe=true`.
- **Token credentials** attach the token in a configurable header. The default
  is a raw `Authorization` token; set `header` and optional `prefix` for APIs
  such as `X-Api-Key` or `Authorization: Bearer`.
- The requested method is the only method allowed by the generated route.
- If an explicit proxy route exists, it is used instead; that is still the
  override for custom login paths, field names or headers.
- The route is never written to the vault. The daemon re-evaluates the current
  group, credential and asset graph on every request, so removing access takes
  effect immediately for future requests.
- Creating the route is audited as `proxy.route`; the call then records
  `proxy.request`, `proxy.allow` or `proxy.deny`, and any upstream error.
- Activity is the request log. SSH and proxy calls are separated by petal color
  (green and gold); denied events stay red.

## Security boundaries

- Private keys are generated and held by `lotus-mcp`, not by the model or the
  MCP client's prompt.
- The GUI is loopback-only by default. The optional network listener uses TLS,
  binds one concrete address, and admits only sources in its IP allowlist;
  loopback stays available for recovery. Remote agents use the separate TLS
  listener, which exposes no admin routes. Agent mTLS is opt-in: Lotus issues a
  certificate per agent at approval and the listener can require it on every
  route except enrollment and renewal, while the ML-DSA request signature
  remains the identity check.
- Grants are one-use, TTL-bounded, rate-limited, and signed by the daemon.
- Brokered SSH and HTTP run through the daemon or executor; the agent receives
  output or the response, not the secret. Access is limited by the assets
  authorized for the agent and credential. Automatic proxy routes are derived
  per request and never stored; SSH host keys require User approval and pinned
  `known_hosts`.
- Domain destinations are resolved once at use and pinned. Loopback, link-local,
  multicast and broadcast answers are refused, and private/ULA answers require the
  asset's **Allow private network addresses** flag, so a rebinding DNS answer cannot
  turn an authorized public domain into a local broker target.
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

## License and legal

L.O.T.U.S is free and open source, available under either the **MIT
License** or the **Apache License, Version 2.0**, at your option. Copyright ©
2026 the L.O.T.U.S authors. See [`LICENSE-MIT`](LICENSE-MIT) and
[`LICENSE-APACHE`](LICENSE-APACHE). Contributions are accepted under the same
terms.

**Legal review is pending.** This repository is a pre-release engineering
artifact, not legal advice, and it has not been reviewed for export-control,
privacy, employment, or sector-specific compliance. Cryptography is subject to
export and import laws in many jurisdictions. Third-party dependencies remain
under their own licenses; see `Cargo.lock` and `deny.toml`. Do not deploy this
software with real credentials, regulated data, or in a production environment
until the legal and security reviews are complete. See [`LEGAL.md`](LEGAL.md).

## Documentation

- [Setup guide](docs/setup.md) — screen-by-screen first run to a three-agent lab.
- [Security architecture](docs/security-architecture.md) — threat model,
  cryptography, invariants, assurance plan.
- [Build plan](docs/build.md) — milestones, crate layout, schema, deployment.
- [Backup and restore drill](docs/backup-restore-drill.md) — round trip, recovery phrase, guardrails.
- [Mutation testing](docs/mutation-testing.md) — scope, results and accepted survivors.
- [Agent enrollment](docs/agent-enrollment.md) — MCP and manual enrollment,
  unlock groups, credential use.
- [Audit event schema](docs/audit-event.schema.json) — hash-chain record format.
- [Naming](docs/naming.md) — product vocabulary and the LOTUS acronym.
- [Legal notice](LEGAL.md) — pre-release status, licensing and review notes.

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
