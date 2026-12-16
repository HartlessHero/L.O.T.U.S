# Mutation testing — 2026-12-16

`cargo-mutants` is scoped to the parsing and key-handling files in `lotus-core`:

```sh
cargo mutants -p lotus-core \
  --file crates/lotus-core/src/envelope.rs --file crates/lotus-core/src/recovery.rs \
  --file crates/lotus-core/src/kdf.rs --file crates/lotus-core/src/aead.rs \
  --file crates/lotus-core/src/vault.rs --file crates/lotus-core/src/item.rs \
  --file crates/lotus-core/src/secret.rs --file crates/lotus-core/src/backup.rs \
  --jobs 4 --timeout 120 -- -- --skip ten_thousand_events_verify_offline
```

The final `--` passes `--skip` to the test binary. Without it every mutant pays the fsync-bound
10k-event test and the run takes hours.

## First full run

183 mutants: **120 caught, 38 missed, 25 unviable**.

The misses clustered in three groups:

- **Real test gaps** in backup defaults, manifest version/format and audit-head agreement, the
  restore head comparisons, the foreign-vault check, envelope field and ciphertext boundaries, KDF
  duplicate keys and salt bounds, recovery payload length, and redacted `Debug` output.
- **One dead check**: the hybrid envelope parser tested `ephemeral_key.is_empty()` after `decode`
  had already rejected an empty base64 field. Removed.
- **Unobservable internals**: `secret.rs` `mlock`/`munlock`/`Drop` mutants need `/proc/self/status`
  `VmLck` sampling to see, which is environment-dependent; they are not asserted.

## Fix round

Tests were added for every real gap; see `backup.rs`, `envelope.rs`, `kdf.rs` and `recovery.rs` in
the test modules. Rerunning those four files:

- 149 mutants: **128 caught, 2 missed**.
- One miss was a test bug: the "newer bundle" case restored into a data directory that was already
  at the newer head, so the first match arm was never taken. The test now builds a target at the
  older head; applying the mutation by hand makes it fail (`Rollback`).
- The other is equivalent: replacing `backup_seq == current_seq` with `true` changes nothing,
  because the preceding arm already handles `>`, and a `<` case cannot match the stored hash.

A backup-only rerun after that test fix: **53 caught, 1 equivalent missed, 9 unviable**.

## Accepted survivors

- `backup.rs:362` `==` guard → `true`: equivalent, as explained above.
- `secret.rs` `lock`/`unlock`/`Drop` mutations: observing them requires reading the process's
  locked-memory total, which varies with the kernel and the test runner. The code paths are covered
  by key-generation tests; the mutants are left visible rather than papered over.

CI runs the scoped set weekly and on demand (`.github/workflows/mutants.yml`).
