# Setup guide: from empty vault to a three-agent lab

This walkthrough takes Lotus Bearer from an empty data directory to a working
multi-agent vault: credentials and assets, access groups, three enrolled agents,
a working-hours schedule, agent-staged proposals, a populated activity pond and
a local backup.

The examples use one fictional organization, **Northwind Lab**. Every name,
password, address and hostname is fake. Addresses come from the RFC 5737
documentation ranges (`192.0.2.0/24` and `198.51.100.0/24`) and every hostname
ends in `.example`. Do not reuse the demo passphrase or the recovery phrase
shown in the screenshots; both belong to a throwaway demo vault.

> **Pre-release.** Lotus Bearer has not had an external security audit. Do not
> use it with production credentials. See [`../LEGAL.md`](../LEGAL.md).

The screenshots show the finished demo vault, so a few rows (the metrics
entries, for example) appear before the step that creates them.

## What you will build

| Object | Name | What it is |
| --- | --- | --- |
| Agents | Atlas, Birch, Cirrus | Three MCP agents, each with its own key directory |
| Agent groups | Ops agents, Docs agents | Atlas + Birch; Cirrus |
| Credential group | Platform secrets | Wiki admin password, Deploy API token, Build host SSH key |
| Asset group | Lab estate | Build host, Lab subnet |
| Access groups | Northwind operations, Northwind docs | The two Graft groups that grant access |

## 1. Build and start the daemon

You need Rust 1.100.1 or newer and a Linux host.

```sh
git clone https://github.com/hodlhart/lotusbearer.git
cd lotusbearer
cargo build -p lotusd -p lotus -p lotus-mcp

sudo install -d -m 0700 /var/lib/lotus-bearer
./target/debug/lotusd \
  --data-dir /var/lib/lotus-bearer \
  --bind 127.0.0.1:8710 \
  --agent-tls-bind 127.0.0.1:9443
```

`--agent-tls-bind` turns on the agent listener and generates the private CA and
server certificate on first start. Leave the vault data directory at
`/var/lib/lotus-bearer`; the screenshots use it. For a production deployment
use the systemd units described in [`build.md`](build.md) instead of running
the debug binary as a login user.

Open <http://127.0.0.1:8710>.

## 2. Create the vault

Choose a passphrase you do not use anywhere else and type it twice. It is not
stored; it derives the key that unwraps the vault key.

![First-run screen: Create the vault](setup/01-setup.png)

Click **Create vault**. Key derivation takes a few seconds.

## 3. Save the recovery phrase

The daemon shows 24 words once.

![The recovery phrase screen with the three confirmation fields](setup/02-recovery-phrase.png)

Write them down in order and keep them offline. Confirm **Word 1**, **Word 12**
and **Word 24**, then click **I saved the phrase**. The phrase in this
screenshot belongs to the throwaway demo vault.

The vault is now unlocked and opens on **Graft**. Every tab is empty at this
point.

## 4. Add credentials

Open **Credentials** and click **+ New credential** for each row below. The
secret field is encrypted before it is sent; it is never shown again.

| Name | Type | Account or username | Host or URL | Notes |
| --- | --- | --- | --- | --- |
| Wiki admin password | Login | `wiki-admin` | `https://wiki.example` | Internal wiki administrator |
| Deploy API token | API token | — | `https://deploy.example/api` | Set header `X-Api-Key`; token `nw_deploy_7f3a9c2e5b` |
| Build host SSH key | SSH key | `deploy` | `ssh://build.example` | Click **Generate SSH key**, then save |
| Status page password | Login | `status-viewer` | `https://status.example` | Read-only status page account |

For the SSH key, the **Generate SSH key** button fills in a fresh Ed25519 key
pair. Copy the public key into `authorized_keys` or a Git host; only the
encrypted private key stays in the vault.

Then click **+ New group**, name the group **Platform secrets**, and add the
Wiki admin password, Deploy API token and Build host SSH key. Credential groups
are organizational: they do not grant access by themselves. The Status page
password stays ungrouped for now.

Each group row on **Credentials**, **Assets** and **Agents** has its own **+**
button. It opens the same New sheet with that group already targeted, so the
record is added to the group when you save. The copy button beside it duplicates
the record or group and puts **(copy)** in the name; copying a group carries its
members with it. To move an existing record into a group, click the record and
then click the target group — the same select-and-click placement used in
Graft. Click the record again to cancel.

![Credentials tab with the Platform secrets group controls visible](setup/05-credentials.png)

## 5. Add assets and an asset group

Open **Assets** and click **+ New asset**.

| Name | Kind | Address | Notes |
| --- | --- | --- | --- |
| Build host | IP or subnet | `192.0.2.25` | Primary build machine |
| Lab subnet | IP or subnet | `192.0.2.0/24` | Northwind lab network |
| Internal wiki | Domain | `wiki.example` | Internal documentation |
| Deploy API | Domain | `deploy.example` | Release deploy API |
| Status page | Domain | `status.example` | Public status page |
| Metrics host | IP or subnet | `192.0.2.40` | Arrives in step 9 from an approved proposal |

A single IP is saved as a `/32`; the screenshot shows `192.0.2.25/32`.

Click **+ New group**, name it **Lab estate**, and add **Build host** and
**Lab subnet**. Copying an asset opens the sheet with **(copy)** in the name
and the address and port left blank; two assets cannot share the same target,
so enter the new address before saving.

![Assets tab with the Lab estate group controls visible](setup/06-assets.png)

Credentials are aligned to the assets of each access group when you place them
in Graft in step 7: each placement saves and applies the group, which aligns
every credential in the group to the group's targets.

## 6. Enroll three agents

Each agent runs its own `lotus-mcp` broker with a separate key directory and
connects to the agent TLS listener. Download the CA first: **Settings → Remote
access (TLS) → Download lotus-ca.pem**. Save it as `~/.lotus/lotus-ca.pem` on
each agent host.

Use this MCP command for Atlas; change the name and key directory for Birch and
Cirrus:

```sh
lotus-mcp \
  --vault https://127.0.0.1:9443 \
  --key-dir ~/.lotus/agents/atlas \
  --name atlas \
  --ca ~/.lotus/lotus-ca.pem
```

Point the agent's MCP client at that command. When the client calls the
broker's `enroll` tool, the broker creates two keypairs locally and sends only
the public keys. In the GUI open **Agents → Pending agents**, compare the
six-digit code and key fingerprints with the agent host, and click **Approve**.
Repeat for **Atlas**, **Birch** and **Cirrus**.

Then create two agent groups from the same tab: **Docs agents** (Cirrus) and
**Ops agents** (Atlas and Birch). Copying an agent record keeps the same public
key and appends **(copy)**; use **+ New agent** when you need a separate
identity with its own key.

![Agents tab with three active agents and Atlas selected](setup/07-agents.png)

The padlock on Atlas and Birch marks agents whose group can unlock the vault;
Cirrus has no unlock right.

## 7. Build the access groups in Graft

Open **Graft**. The left canvas is the inheritance tree; the right rail is the
**INVENTORY**. Click an inventory item, then click the group row to add it.
The status line confirms the selection ("Selected Atlas. Click an access group
to add it.") and the tree updates after the second click.

Click **+ New Graft** in the INVENTORY header, enter **Northwind operations**
and confirm. The empty group appears in the tree.

**Northwind operations** — add each of these by clicking it in the inventory
rail and then clicking the **Northwind operations** row:

- **Ops agents** (under **AGENT GROUPS**)
- **Platform secrets** (under **CREDENTIAL GROUPS**)
- **Build host**, **Lab subnet**, **Deploy API** and **Internal wiki** (under
  **ASSETS**)

Click **+ New Graft** again, enter **Northwind docs**, then add:

- **Cirrus** (under **AGENTS**)
- **Wiki admin password** and **Status page password** (under **CREDENTIALS**)
- **Internal wiki** and **Status page** (under **ASSETS**)

Expand both groups (and the nested agent and credential group nodes) to check
the result.

![Graft with both access groups expanded](setup/04-graft.png)

The demo's Northwind operations group also carries the unlock flag — the amber
**admin · unlock** badge — which wraps the group unlock key to each member with
ML-KEM-768, so Atlas and Birch can wake the vault without the passphrase. The
padlock icons on their rows come from the same right.

**Why Northwind docs lists four credentials.** Both credentials added to it
belong to the **Platform secrets** credential group, and Graft treats a direct
credential that belongs to a credential group together with its group mates.
The two extra entries are expected. Use an exclusion on the group if a
specific sibling should not be reachable.

## 8. Set a working-hours schedule

Open **Schedules**. Choose **Atlas (active)** under **Agent or group**, set
**Access** to **Certain days and times**, select Monday through Friday, set
**From** `08:00`, **Until** `18:00` and **Timezone** Central, then click
**Save schedule**.

![Schedules tab with Atlas set to weekdays 08:00-18:00 Central](setup/08-schedules.png)

Outside the window the vault refuses requests from that agent. The form also
supports optional expiry and auto-delete dates.

## 9. Let the agents work, then review proposals

With the vault unlocked, the agents use their MCP tools: `whoami`,
`list_credentials`, and `unlock` (Atlas and Birch can wake the vault without
the passphrase). The brokers keep the keys and the daemon keeps the secrets.

An agent can also stage a change instead of applying it. In the demo:

- **Atlas** called `propose_change` to add a **Metrics viewer password**
  credential. You approved it in **Proposals**; the credential now appears in
  the inventory.
- **Birch** proposed a **Metrics host** asset at `192.0.2.40`; you approved
  that too.
- **Cirrus** has one pending proposal, **Add status API token**. Its secret is
  encrypted and shown only as `***` in the diff.
- Cirrus also staged and then withdrew a staging-network proposal.

Open **Proposals** to review a pending change. The two-column diff shows the
current and proposed values; **Approve and apply** is the only path that
changes the vault.

![Proposals tab with one pending change and its diff](setup/10-proposals.png)

## 10. Read the activity pond

Open **Activity**. Every vault change, request and decision is in the
hash-chained audit log. In **BLOOM** view each actor gets one flower: Atlas,
Birch and Cirrus appear as agent blooms, the admin GUI gets its own bloom, and
one red petal marks the SSH request Cirrus made for a host it is not authorized
to reach.

![Activity tab in Bloom view with four actors and one denied petal](setup/09-activity.png)

- **BLOOM / LIST** switches between the picture and the event table.
- **Verify chain** checks the local hash chain.
- The legend distinguishes agent, SSH, proxy, admin GUI and denied petals.
- Use the filter box and **Per page** to narrow the view.

The audit trail records the request, the decision and the grant before the
action takes effect.

## 11. Backups

Open **Backups**. Choose **This server** for a local backup, or an NFS or SMB
share for an off-host copy; remote credentials are sealed under the vault key.
Pick **Off**, **Daily** or **Weekly**, then click **Save backup settings**.
**Back up now** creates a copy immediately.

![Backups tab with one successful local backup](setup/11-backups.png)

The newest local backup is never pruned. Automatic pruning only deletes older
local copies when the disk crosses the chosen ratio. A backup contains the
encrypted vault and the audit chain; without the passphrase or recovery phrase
it is unreadable.

## 12. Remote access and the web GUI

Open **Settings**.

![Settings tab with agent TLS enabled and the GUI kept local](setup/12-settings.png)

**Remote access (TLS)** is on because the daemon was started with
`--agent-tls-bind`. The endpoint is `https://127.0.0.1:9443` in this local
walkthrough; in a deployment, bind the host's LAN address and give agents that
endpoint. **Download lotus-ca.pem** returns the CA each agent pins.

**Web GUI access** stays **LOCAL**: the management GUI is reachable only on
`127.0.0.1:8710`. Enabling the network GUI requires TLS, a concrete interface
address (never `0.0.0.0`) and a source-IP allowlist, and the loopback listener
always remains as the recovery path. Keep the GUI local unless you need to
administer the vault from another device.

## 13. Locking and reopening

The vault locks after 15 minutes idle, or immediately from **Lock** at the
bottom of the sidebar. While locked the GUI and the agent listener serve no
secrets; an agent in an unlock group can wake the vault for brokered use, after
which the management GUI asks for the passphrase again.

![Locked vault screen](setup/03-unlock.png)

Enter the passphrase to reopen the management session. **Use the recovery
phrase** resets a forgotten passphrase without the old one.

## 14. Verify and continue

Confirm the daemon is serving:

```sh
curl -fsS http://127.0.0.1:8710/api/status
```

The response shows `"initialized":true` and the current lock state. From the
command line you can also run the doctor:

```sh
lotus doctor --data-dir /var/lib/lotus-bearer --socket /run/lotus-bearer/agent.sock
```

The vault is now complete: three agents, two access groups, a schedule,
proposals, backups and a populated activity pond.

For the next topics see:

- [`agent-enrollment.md`](agent-enrollment.md) — enrollment, certificates, mTLS,
  unlock groups, credential use.
- [`security-architecture.md`](security-architecture.md) — threat model,
  cryptography, invariants.
- [`backup-restore-drill.md`](backup-restore-drill.md) — restore and recovery
  phrase round trip.
- [`build.md`](build.md) — systemd deployment and the full build plan.

To stop the demo daemon press `Ctrl-C` in its terminal. The data stays in
`/var/lib/lotus-bearer`; delete that directory if you do not want to keep the
demo vault.
