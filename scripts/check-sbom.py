#!/usr/bin/env python3
"""Verify that a CycloneDX SBOM names the exact binary hash.

Usage: scripts/check-sbom.py <sbom.json> <binary>
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path


def main() -> int:
    if len(sys.argv) != 3:
        print("usage: check-sbom.py <sbom.json> <binary>", file=sys.stderr)
        return 2
    sbom = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    binary = Path(sys.argv[2])
    if not binary.is_file():
        print(f"not a file: {binary}", file=sys.stderr)
        return 2
    digest = hashlib.sha256(binary.read_bytes()).hexdigest()
    recorded = {
        item.get("content")
        for item in sbom.get("metadata", {}).get("component", {}).get("hashes", [])
        if item.get("alg") == "SHA-256"
    }
    if recorded != {digest}:
        print(f"mismatch: sbom={sorted(recorded)} binary={digest}", file=sys.stderr)
        return 1
    print(f"ok: {binary} {digest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
