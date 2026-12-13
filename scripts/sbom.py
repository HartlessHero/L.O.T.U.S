#!/usr/bin/env python3
"""Generate a CycloneDX SBOM from cargo metadata and one built binary.

Usage: scripts/sbom.py <binary> <output.json>
Stdlib only; the dependency set is whatever Cargo.lock resolved, and the
application component carries the SHA-256 of the exact binary being shipped.
"""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path


def metadata() -> dict:
    result = subprocess.run(
        ["cargo", "metadata", "--format-version", "1", "--locked"],
        check=True,
        capture_output=True,
        text=True,
    )
    return json.loads(result.stdout)


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def main() -> int:
    if len(sys.argv) != 3:
        print("usage: sbom.py <binary> <output.json>", file=sys.stderr)
        return 2
    binary = Path(sys.argv[1]).resolve()
    output = Path(sys.argv[2]).resolve()
    if not binary.is_file():
        print(f"not a file: {binary}", file=sys.stderr)
        return 2

    cargo = metadata()
    workspace = {package["name"] for package in cargo["packages"] if package["source"] is None}
    root_package = next(
        (
            package
            for package in cargo["packages"]
            if package["name"] == "lotus-core"
        ),
        None,
    )
    version = root_package["version"] if root_package else "unknown"
    components = []
    for package in cargo["packages"]:
        if package["name"] in workspace:
            continue
        components.append(
            {
                "type": "library",
                "name": package["name"],
                "version": package["version"],
                "purl": f"pkg:cargo/{package['name']}@{package['version']}",
            }
        )
    components.sort(key=lambda item: (item["name"], item["version"]))

    digest = sha256(binary)
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
            "component": {
                "type": "application",
                "name": "lotus-bearer",
                "version": version,
                "hashes": [{"alg": "SHA-256", "content": digest}],
            },
            "tools": [{"vendor": "lotus-bearer", "name": "scripts/sbom.py"}],
        },
        "components": components,
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"{output}  {len(components)} components  binary {digest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
