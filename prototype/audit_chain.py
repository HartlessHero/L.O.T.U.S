"""Reference implementation of the Lotus Bearer audit chain.

This is the format reference the Rust implementation will be tested against:
canonical JSON -> SHA-256 -> prev_hash chain, append-only, one event per line.
It is deliberately small and dependency-free. It is not the vault.
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

ZERO = "0" * 64


def canonical(event: dict) -> bytes:
    """Canonical JSON: sorted keys, no whitespace, UTF-8. Versioned by the record's `v`."""
    return json.dumps(event, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def event_hash(event: dict) -> str:
    body = {k: v for k, v in event.items() if k != "hash"}
    return hashlib.sha256(canonical(body)).hexdigest()


def head(path: Path) -> tuple[int, str]:
    """Return (last_seq, last_hash). An empty log starts at (-1, zeros)."""
    if not path.exists() or path.stat().st_size == 0:
        return -1, ZERO
    last = None
    with path.open("rb") as fh:
        for line in fh:
            if line.strip():
                last = line
    if last is None:
        return -1, ZERO
    rec = json.loads(last)
    return rec["seq"], rec["hash"]


def append(path: Path, event: dict) -> dict:
    """Append one event, fsync, and return the sealed record. Raises on any failure."""
    seq, prev = head(path)
    rec = dict(event)
    rec["v"] = 1
    rec["seq"] = seq + 1
    rec["prev_hash"] = prev
    rec.setdefault("ts", datetime.now(timezone.utc).isoformat(timespec="seconds"))
    rec["hash"] = event_hash(rec)
    line = canonical(rec) + b"\n"
    # Write-ahead: the caller may only act after this returns.
    with path.open("ab") as fh:
        fh.write(line)
        fh.flush()
        os.fsync(fh.fileno())
    return rec


def checkpoint(path: Path) -> dict:
    """Return the current head as a checkpoint. Sign this off-host; that is what bounds truncation."""
    seq, head_hash = head(path)
    return {"seq": seq, "head_hash": head_hash,
            "ts": datetime.now(timezone.utc).isoformat(timespec="seconds")}


def verify(path: Path, checkpoint_rec: dict | None = None) -> dict:
    """Recompute the chain. Returns {ok, events, head_hash, first_bad_seq, error}.

    A hash chain alone cannot detect truncation at the tail: deleting the last records leaves a
    shorter chain that is internally consistent. Pass a checkpoint (signed and stored elsewhere)
    to bind the head and catch it.
    """
    if not path.exists():
        return {"ok": False, "events": 0, "first_bad_seq": None, "error": "missing log"}
    prev = ZERO
    expected_seq = 0
    count = 0
    head_hash = ZERO
    with path.open("rb") as fh:
        for lineno, line in enumerate(fh, start=1):
            if not line.strip():
                return {"ok": False, "events": count, "first_bad_seq": expected_seq,
                        "error": f"blank line at {lineno}"}
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                return {"ok": False, "events": count, "first_bad_seq": expected_seq,
                        "error": f"unparseable line at {lineno}"}
            seq = rec.get("seq")
            if seq != expected_seq:
                return {"ok": False, "events": count, "first_bad_seq": expected_seq,
                        "error": f"expected seq {expected_seq}, found {seq}"}
            if rec.get("prev_hash") != prev:
                return {"ok": False, "events": count, "first_bad_seq": seq,
                        "error": f"prev_hash mismatch at seq {seq}"}
            if rec.get("hash") != event_hash(rec):
                return {"ok": False, "events": count, "first_bad_seq": seq,
                        "error": f"hash mismatch at seq {seq}"}
            prev = rec["hash"]
            head_hash = prev
            expected_seq += 1
            count += 1
    if checkpoint_rec is not None:
        if checkpoint_rec.get("seq") != count - 1:
            return {"ok": False, "events": count, "first_bad_seq": count,
                    "error": f"truncated: checkpoint says seq {checkpoint_rec.get('seq')}, "
                             f"log ends at {count - 1}"}
        if checkpoint_rec.get("head_hash") != head_hash:
            return {"ok": False, "events": count, "first_bad_seq": count,
                    "error": "head hash does not match checkpoint"}
    return {"ok": True, "events": count, "head_hash": head_hash,
            "first_bad_seq": None, "error": None}


def _demo() -> int:
    import shutil
    import tempfile
    tmpdir = Path(tempfile.mkdtemp())

    def make(name: str) -> Path:
        path = tmpdir / name
        base = {"actor_type": "agent", "actor_id": "example-agent", "source": {"surface": "mcp"}}
        for i in range(5):
            append(path, {**base, "action": "grant.redeem", "target": f"item:{i:04d}",
                          "decision": "allow", "reason": "policy:research-read",
                          "request_id": f"req:{i:04d}"})
        return path

    clean = make("clean.jsonl")
    cp = checkpoint(clean)
    print("clean log:   ", verify(clean))
    print("checkpoint:  ", cp)

    edited_path = tmpdir / "edited.jsonl"
    shutil.copy(clean, edited_path)
    lines = edited_path.read_text().splitlines()
    rec = json.loads(lines[2])
    rec["decision"] = "deny"
    lines[2] = canonical(rec).decode()
    edited_path.write_text("\n".join(lines) + "\n")
    print("edited seq2:", verify(edited_path))

    deleted_path = tmpdir / "deleted.jsonl"
    shutil.copy(clean, deleted_path)
    lines = deleted_path.read_text().splitlines()
    del lines[4]
    deleted_path.write_text("\n".join(lines) + "\n")
    print("deleted seq4, no checkpoint:  ", verify(deleted_path))
    print("deleted seq4, with checkpoint:", verify(deleted_path, cp))

    swapped_path = tmpdir / "swapped.jsonl"
    shutil.copy(clean, swapped_path)
    lines = swapped_path.read_text().splitlines()
    lines[1], lines[3] = lines[3], lines[1]
    swapped_path.write_text("\n".join(lines) + "\n")
    print("swapped 1/3:", verify(swapped_path))
    return 0


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "demo":
        raise SystemExit(_demo())
    print(__doc__)
