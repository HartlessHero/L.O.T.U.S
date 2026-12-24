# Naming

**L.O.T.U.S** is the product and its public brand. The dotted initialism is the wordmark for the
repository, the GUI, the banner and release artifacts; in running text the project is generally
called **Lotus**.

**LOTUS — Let Only The User See.** The acronym is a sentence, not a list. It states the
boundary the architecture enforces: the human — the User — is the only one who ever sees a
secret in the clear. Agents act through scoped grants and never receive the flower.

## Vocabulary

- **the lotus** — the vault.
- **the User** — the human owner; holder of the root key.
- **a petal** — one scoped, time-bound grant handed to an agent. It falls when spent.
- **the keep** — the innermost compartment holding the root key.
- **the merkle** — the audit tree; every event is a leaf.
- **the warren** — the item store.
- **dreys** — per-agent workspaces.
- **the monolith** — the sealed encrypted database file.
- **a season** — the recurring days and times when an agent may act, with optional expiry and
  auto-delete dates. Outside its season, every agent request is refused.
- **sow** — create a credential or group.
- **cultivate** — enroll an agent.
- **graft** — apply a group to its agents, creating the missing privileges.
- **tend** — edit a group or a season.
- **reap** — claim a one-time agent seed or its token.
- **harvest** — retrieve a secret from the vault.
- **prune** — delete a credential, group or agent.
- **wither** — the state of an expired seed or an access season that has ended.

Keep **revoke** and **disable** explicit: they are security states with exact meanings and should
not be disguised as gardening metaphors.

## Code names

Crates, binaries, services and system paths use `lotus` — `lotusd`, `lotus-exec`, `lotus-mcp`,
`/var/lib/lotus`, `/etc/lotus`, `/run/lotus` and `/run/lotus-exec`. Cryptographic domain strings
such as `lotus-bearer:item:v1` and the backup format tag `lotus-bearer-backup-v1` are format
identifiers, not branding: leave them unchanged or existing vaults and backups stop decrypting
and restoring.

## Struck

Earlier names are struck. **Lotus Bearer** (the original working name, used for both the product
and the human) is retired; the human role is now **the User**. `Iron Lattice` is the one to
remember not to revisit: the name belongs to IronLattice, a Houston semiconductor-memory company.

## Logo

Provisional, v3, 2026-12-23. The full lockup is `docs/assets/logo.png`; the emblem-only icon
set lives in `docs/assets/` and `ui/assets/`. The wordmark reads **L.O.T.U.S**.
