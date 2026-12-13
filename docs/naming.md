# Naming

**Lotus Bearer** — the product and the person who bears it.

**LOTUS — Let Only The User See.** The acronym is a sentence, not a list. It states the
boundary the architecture enforces: the human — the Bearer — is the only one who ever sees a
secret in the clear. Agents act through scoped grants and never receive the flower.

## Vocabulary

- **the lotus** — the vault.
- **the Bearer** — the human owner; holder of the root key.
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

## Struck

Earlier candidates are struck. `Iron Lattice` is the one to remember not to revisit: the name
belongs to IronLattice, a Houston semiconductor-memory company.

## Logo

Provisional, v2, 2026-12-11. The full lockup is `docs/assets/logo.png`; the emblem-only icon
set lives in `docs/assets/` and `ui/assets/`. A simplified 32 px mark is still to be drawn.
