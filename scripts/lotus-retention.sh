#!/bin/sh
set -eu

# Retention for Lotus Bearer recovery artifacts and host journal logs.
# Audit segments are intentionally excluded: pruning them requires the
# documented human-approved `audit.prune` action.

backup_root="${LOTUS_BACKUP_ROOT:-/var/backups/lotus-bearer}"
keep_dirs="${LOTUS_BACKUP_KEEP_DIRS:-10}"
keep_files="${LOTUS_BACKUP_KEEP_FILES:-10}"
journal_days="${LOTUS_JOURNAL_DAYS:-90}"
journal_size="${LOTUS_JOURNAL_SIZE:-500M}"

[ -d "$backup_root" ] || exit 0

# Keep the newest complete recovery directories.
find "$backup_root" -mindepth 1 -maxdepth 1 -type d -printf '%T@ %p\n' \
  | sort -nr \
  | tail -n +"$((keep_dirs + 1))" \
  | while IFS=' ' read -r _ path; do
      rm -rf -- "$path"
    done

# Keep the newest flat recovery files (tarballs and database snapshots).
find "$backup_root" -mindepth 1 -maxdepth 1 -type f \
  \( -name '*.tgz' -o -name '*.db' \) -printf '%T@ %p\n' \
  | sort -nr \
  | tail -n +"$((keep_files + 1))" \
  | while IFS=' ' read -r _ path; do
      rm -f -- "$path"
    done

# Bound the system journal without touching the audit chain.
if command -v journalctl >/dev/null 2>&1; then
  journalctl --vacuum-time="${journal_days}d" --vacuum-size="$journal_size" >/dev/null 2>&1 || true
fi
