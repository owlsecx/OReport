

from __future__ import annotations
from .deps import Any, Dict, List, Path, Tuple, hashlib
from .ui import stamp

# ═══════════════════════════════════════════════════════════════
# EVIDENCE HASHING (never embedded)
# ═══════════════════════════════════════════════════════════════

def sha256_file(path: Path, chunk: int = 1 << 16) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            b = fh.read(chunk)
            if not b:
                break
            h.update(b)
    return h.hexdigest()

def hash_evidence(path: str) -> Dict[str, Any]:
    """Record evidence by path + SHA-256 + size; file content is never stored."""
    p = Path(path.strip().strip("'\"")).expanduser()
    rec: Dict[str, Any] = {"path": str(p), "name": p.name, "sha256": "", "size": 0,
                           "hashed_at": stamp(), "status": "missing"}
    try:
        if p.is_file():
            rec["sha256"] = sha256_file(p)
            rec["size"] = p.stat().st_size
            rec["status"] = "ok"
        elif p.is_dir():
            rec["status"] = "directory"
    except OSError as e:
        rec["status"] = f"error: {e.strerror or e}"
    return rec

def verify_evidence(f: Dict[str, Any]) -> List[Tuple[Dict[str, Any], str]]:
    out = []
    for ev in f.get("evidence", []):
        p = Path(ev.get("path", ""))
        if not p.is_file():
            out.append((ev, "MISSING"))
            continue
        try:
            cur = sha256_file(p)
        except OSError:
            out.append((ev, "UNREADABLE")); continue
        out.append((ev, "OK" if cur == ev.get("sha256") else "CHANGED"))
    return out
