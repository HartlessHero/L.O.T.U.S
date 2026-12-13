#!/bin/sh
# Build the workspace twice in isolated target directories and compare hashes.
# Run from the repository root on the build host. Set SOURCE_DATE_EPOCH for a
# stable timestamp; the release profile already strips symbols and disables
# incremental compilation.
set -eu

TARGET="${TARGET:-x86_64-unknown-linux-musl}"
EPOCH="${SOURCE_DATE_EPOCH:-1735689600}"
ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/lotus-repro.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT HUP INT TERM

export SOURCE_DATE_EPOCH="$EPOCH"
export CARGO_INCREMENTAL=0
export CC_x86_64_unknown_linux_musl="${CC_x86_64_unknown_linux_musl:-musl-gcc}"

build() {
    out="$1"
    cargo build --locked --release --target "$TARGET" --target-dir "$out"
}

cd "$ROOT"
build "$WORK/a"
build "$WORK/b"

status=0
for name in lotus lotusd lotus-verify lotus-release; do
    left="$WORK/a/$TARGET/release/$name"
    right="$WORK/b/$TARGET/release/$name"
    if [ ! -x "$left" ] || [ ! -x "$right" ]; then
        echo "missing binary: $name" >&2
        status=1
        continue
    fi
    left_hash="$(sha256sum "$left" | awk '{print $1}')"
    right_hash="$(sha256sum "$right" | awk '{print $1}')"
    if [ "$left_hash" = "$right_hash" ] && cmp -s "$left" "$right"; then
        printf '%s  %s\n' "$left_hash" "$name"
    else
        printf 'MISMATCH %s: %s != %s\n' "$name" "$left_hash" "$right_hash" >&2
        status=1
    fi
done
exit "$status"
