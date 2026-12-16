# Backup and restore drill — 2026-12-16

Scope: end-to-end exercise of `lotus backup`, `lotus-verify` and `lotus restore` on a disposable
instance. Production CT 133 was not used: its vault was locked, and a backup needs the passphrase.

- Host: CT 140 `lotus-drill` (unprivileged clone of the 26.04 template, 2 vCPU, 1 GB, 8 GB disk),
  `lxc.prlimit.memlock: unlimited`.
- Build: 0.29.0 musl binaries copied from CT 133 (`lotusd`, `lotus`, `lotus-verify`, `lotus-exec`,
  `lotus-mcp`, `lotus-release`).
- Data root: `/home/admin/drill`, directories `0700`.

## Steps and results

1. **Fresh vault A** on `127.0.0.1:8720`. Setup returned a 24-word recovery phrase. Created two
   credentials (a password and a token), one host asset, one agent with a vault-generated seed, and
   one access group; applied the group. Result: 2 items, 1 agent, 1 asset, 1 group, 9 audit events
   with head `seq 8`.
2. **Backup** with the daemon stopped:
   `lotus backup --data-dir vault-a --out bundle-a --passphrase-file …`.
   Bundle: `vault.db`, `manifest.json`, `manifest.sig`, `audit/{manifest.json,pubkey.json,segments/,
   checkpoints/}`; 360 KB.
3. **Offline verification**: `lotus-verify bundle-a --passphrase-file …` →
   `ok: 9 events in 1 segment(s), head seq 8`.
4. **Restore to vault B**: `lotus restore --data-dir vault-b --bundle bundle-a --passphrase-file …`
   → `restored vault 732de78b4e537eb9fee36dba58f7d754 at audit head Some(8)`.
   Daemon on `127.0.0.1:8721`; unlock succeeded. Verification: 2 items with both secrets
   byte-identical, 1 agent with the same id, public key and `active` status, 1 group, 1 asset.
   The audit chain continued with new events after the restore.
5. **Recovery phrase**: restored the same bundle to vault C, then `POST /api/recover` with the
   recorded 24 words and a new passphrase → `200`. After a lock, the old passphrase returned `401`
   and the new passphrase returned `200`; both items were still readable. Recovery replaces the
   passphrase wrap only.
6. **Guards**:
   - restore onto vault C after it had newer events → `restore would move the audit head backwards`;
   - restore bundle A into a second, independently initialized vault → `backup belongs to a
     different vault`;
   - restore while a live agent socket existed → `the daemon appears to be running`.

## Finding and fix

A stopped daemon leaves `<data-dir>/agent.sock` on disk, and restore refused based only on that
file's existence, so a clean stop blocked the next restore until the socket was removed by hand.
`restore_bundle_inner` now connects to the socket: only a successful connect reports
`DaemonRunning`; `ConnectionRefused` and `NotFound` are treated as stale, and a permission error
fails closed. Regression test:
`restore_distinguishes_a_live_daemon_from_a_stale_socket`.

## Release-build re-run (0.29.1, 2026-12-16)

Repeated on the installed 0.29.1 musl binaries from CT 133, with a fresh `vault-a` on port 8720:

- Setup: 2 items, 1 asset, 1 agent with a stored seed, 1 group, 9 events, head `seq 8`, new
  24-word phrase.
- `lotus backup` wrote `bundle-a`; `lotus-verify` reported `ok: 9 events in 1 segment(s), head seq 8`.
- With the daemon stopped and its `agent.sock` still on disk, `lotus restore` into the same data
  directory **succeeded** (`restored vault … at audit head Some(8)`). This is the fixed path; the
  0.29.0 drill refused here.
- A fresh restore to `vault-c` booted on 8722. `POST /api/recover` with the 24 words returned `200`;
  after a lock the old passphrase returned `401` and the new one `200`, with both items intact.
- Restoring while that daemon was live still refused: `the daemon appears to be running; stop it
  before restoring`.
- Pass the bundle's passphrase, not the post-recovery one: a mismatch reports
  `authentication failed` before the daemon check.

## Not covered

- Remote backup targets (NFS/SMB) and scheduled backups.
- A production bundle, which needs the Bearer's passphrase while the vault is unlocked.
