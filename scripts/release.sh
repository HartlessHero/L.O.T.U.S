#!/bin/sh
# Build, checksum, SBOM and sign a release from an offline SLH-DSA key.
# Usage: LOTUS_RELEASE_KEY=/path/to/release sh scripts/release.sh
# The key is a prefix produced by `lotus-release keygen`; .sk stays offline.
set -eu

TARGET="${TARGET:-x86_64-unknown-linux-musl}"
ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
VERSION="$(sed -n 's/^version = "\(.*\)"/\1/p' "$ROOT/Cargo.toml" | head -1)"
DIST="$ROOT/dist/lotus-$VERSION"
KEY="${LOTUS_RELEASE_KEY:?set LOTUS_RELEASE_KEY to the key prefix}"
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1735689600}"
export CARGO_INCREMENTAL=0
CC_x86_64_unknown_linux_musl="${CC_x86_64_unknown_linux_musl:-musl-gcc}"
export CC_x86_64_unknown_linux_musl

cd "$ROOT"
rm -rf "$DIST"
mkdir -p "$DIST/bin"
cargo build --locked --release --target "$TARGET" --target-dir "$ROOT/target/release-build"

BINARIES="lotus lotusd lotus-mcp lotus-exec lotus-verify lotus-release"
for name in $BINARIES; do
    cp "$ROOT/target/release-build/$TARGET/release/$name" "$DIST/bin/$name"
done

(cd "$DIST" && sha256sum bin/* > SHA256SUMS)

for name in $BINARIES; do
    python3 scripts/sbom.py "$DIST/bin/$name" "$DIST/$name.sbom.json"
    python3 scripts/check-sbom.py "$DIST/$name.sbom.json" "$DIST/bin/$name"
    "$ROOT/target/release-build/$TARGET/release/lotus-release" sign \
        --key "$KEY.sk" --in "$DIST/bin/$name" --out "$DIST/$name.sig"
    "$ROOT/target/release-build/$TARGET/release/lotus-release" verify \
        --pub "$KEY.pk" --in "$DIST/bin/$name" --sig "$DIST/$name.sig"
done

cp "$KEY.pk" "$DIST/release.pub"
printf '%s\n' "$VERSION" > "$DIST/VERSION"
echo "release written to $DIST"
