

from __future__ import annotations
from .deps import Any, Dict, List, Optional, Path, Tuple, json, os, re, uuid
from .config import CONFIG, _PROJECT_DIR
from .constants import __author__, __version__
from .cvss import _SEV_RANK, cvss_safe, cvss_severity, known_severity, norm_severity
from .cwe import norm_cwe
from .evidence import hash_evidence
from .ui import err, split_list, stamp, today

# ═══════════════════════════════════════════════════════════════
# DATA MODEL — PROJECT & FINDINGS
# ═══════════════════════════════════════════════════════════════

_STATUSES     = ["Open", "In Progress", "Remediated", "Accepted Risk", "False Positive", "Retest"]
_LIKELIHOODS  = ["Rare", "Unlikely", "Possible", "Likely", "Almost Certain"]
_IMPACTS      = ["Negligible", "Minor", "Moderate", "Major", "Severe"]
_METHODOLOGIES = ["OWASP WSTG", "OWASP ASVS", "PTES", "OSSTMM", "NIST SP 800-115",
                  "MITRE ATT&CK", "CREST", "Custom"]
_ENGAGEMENT_TYPES = ["External Network", "Internal Network", "Web Application", "API",
                     "Mobile Application", "Cloud", "Wireless", "Social Engineering",
                     "Red Team", "Physical", "Code Review"]

_FINDING_FIELDS = ["id", "title", "severity", "cvss_vector", "cvss_score", "cwe",
                   "affected_assets", "description", "impact", "remediation",
                   "references", "evidence", "status", "likelihood", "impact_rating",
                   "category", "owner", "created", "updated", "notes"]

def new_project(name: str, client: str = "", **kw: Any) -> Dict[str, Any]:
    now = stamp()
    return {
        "schema":   "oreport/1",
        "tool":     f"OReport {__version__}",
        "id":       uuid.uuid4().hex[:12],
        "name":     name.strip() or "Untitled Engagement",
        "client":   client.strip(),
        "engagement_type": kw.get("engagement_type", "Web Application"),
        "scope_in":  split_list(kw.get("scope_in", [])),
        "scope_out": split_list(kw.get("scope_out", [])),
        "start_date": kw.get("start_date", today()),
        "end_date":   kw.get("end_date", today()),
        "report_date": kw.get("report_date", today()),
        "methodology": split_list(kw.get("methodology", ["OWASP WSTG", "PTES"])),
        "team":        split_list(kw.get("team", [CONFIG.get("author_name") or __author__])),
        "rules_of_engagement": kw.get("rules_of_engagement",
            "Testing restricted to in-scope assets during agreed windows. "
            "No denial-of-service, no social engineering unless authorised, "
            "data exfiltration limited to proof-of-concept samples."),
        "contact":     kw.get("contact", ""),
        "classification": kw.get("classification", "CONFIDENTIAL"),
        "version":     kw.get("version", "1.0"),
        "findings":    [],
        "history":     [{"at": now, "event": "project created"}],
        "created":     now,
        "updated":     now,
    }

def slugify(s: str) -> str:
    s = re.sub(r"[^A-Za-z0-9._-]+", "-", s.strip()).strip("-._")
    return (s or "project")[:60].lower()

def project_dir() -> Path:
    return Path(CONFIG.get("project_dir") or _PROJECT_DIR).expanduser()

def project_path_for(name_or_path: str) -> Path:
    """Resolve a project name, slug or path to a JSON file path."""
    p = Path(name_or_path).expanduser()
    if p.suffix.lower() == ".json" or p.exists() or os.sep in name_or_path:
        return p
    return project_dir() / f"{slugify(name_or_path)}.json"

def save_project(proj: Dict[str, Any], path: Optional[Path] = None) -> Optional[Path]:
    target = path or Path(proj.get("_path") or project_path_for(proj["name"]))
    data = {k: v for k, v in proj.items() if not k.startswith("_")}
    data["updated"] = stamp()
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = target.with_suffix(target.suffix + ".tmp")
        tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, target)
        proj["_path"] = str(target)
        proj["updated"] = data["updated"]
        return target
    except OSError as e:
        err(f"Could not save project: {e}")
        return None

def load_project(name_or_path: str, quiet: bool = False) -> Optional[Dict[str, Any]]:
    p = project_path_for(name_or_path)
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except FileNotFoundError:
        if not quiet:
            err(f"Project not found: {p}")
        return None
    except (OSError, ValueError) as e:
        if not quiet:
            err(f"Cannot read project {p}: {e}")
        return None
    if not isinstance(data, dict):
        if not quiet:
            err("Project file is not a JSON object.")
        return None
    base = new_project(data.get("name", p.stem))
    base.update({k: v for k, v in data.items() if k in base or k == "findings"})
    base["findings"] = [normalize_finding(f) for f in data.get("findings", [])
                        if isinstance(f, dict)]
    base["_path"] = str(p)
    return base

def list_projects() -> List[Tuple[Path, Dict[str, Any]]]:
    out: List[Tuple[Path, Dict[str, Any]]] = []
    d = project_dir()
    if not d.is_dir():
        return out
    for p in sorted(d.glob("*.json")):
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(data, dict) and "findings" in data:
                out.append((p, data))
        except (OSError, ValueError):
            continue
    return out

def log_event(proj: Dict[str, Any], event: str) -> None:
    proj.setdefault("history", []).append({"at": stamp(), "event": event})
    proj["history"] = proj["history"][-200:]

def next_finding_id(proj: Dict[str, Any]) -> str:
    prefix = (re.sub(r"[^A-Z]", "", (proj.get("client") or proj.get("name") or "F").upper())[:3]
              or "F")
    nums = []
    for f in proj.get("findings", []):
        mm = re.search(r"(\d+)$", str(f.get("id", "")))
        if mm:
            nums.append(int(mm.group(1)))
    return f"{prefix}-{(max(nums) + 1) if nums else 1:03d}"

def _derive_likelihood(f: Dict[str, Any]) -> str:
    res = cvss_safe(f.get("cvss_vector", ""))
    if res:
        m = res["metrics"]
        pts = {"N": 2, "A": 1, "L": 0, "P": -1}[m["AV"]]
        pts += 1 if m["AC"] == "L" else 0
        pts += {"N": 1, "L": 0, "H": -1}[m["PR"]]
        pts += 1 if m["UI"] == "N" else 0
        if m.get("E") in ("H", "F"):
            pts += 1
        return _LIKELIHOODS[max(0, min(4, pts))]
    return {"Critical": "Likely", "High": "Likely", "Medium": "Possible",
            "Low": "Unlikely", "Info": "Rare"}[norm_severity(f.get("severity"))]

def _derive_impact(f: Dict[str, Any]) -> str:
    res = cvss_safe(f.get("cvss_vector", ""))
    if res:
        sub = res["impact_subscore"]
        if res["metrics"]["S"] == "C":
            sub += 0.5
        idx = 0 if sub <= 0 else 1 if sub < 2.5 else 2 if sub < 4.0 else 3 if sub < 5.5 else 4
        return _IMPACTS[idx]
    return {"Critical": "Severe", "High": "Major", "Medium": "Moderate",
            "Low": "Minor", "Info": "Negligible"}[norm_severity(f.get("severity"))]

def _normalize(raw: Dict[str, Any], proj: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Coerce any finding-like dict into the canonical schema."""
    f: Dict[str, Any] = {k: raw.get(k) for k in _FINDING_FIELDS}
    f["title"] = str(raw.get("title") or raw.get("name") or "Untitled finding").strip()[:300]
    vec = str(raw.get("cvss_vector") or raw.get("cvss") or raw.get("vector") or "").strip()
    res = cvss_safe(vec) if vec else None
    if res:
        f["cvss_vector"] = res["vector"]
        f["cvss_score"] = res["final_score"]
        sev = res["severity"]
        f["severity"] = "Info" if sev == "None" else sev
    else:
        f["cvss_vector"] = ""
        try:
            sc = float(raw.get("cvss_score")) if raw.get("cvss_score") not in (None, "") else None
        except (TypeError, ValueError):
            sc = None
        f["cvss_score"] = sc
        if raw.get("severity"):
            f["severity"] = norm_severity(raw.get("severity"))
        elif sc is not None:
            s = cvss_severity(sc)
            f["severity"] = "Info" if s == "None" else s
        else:
            f["severity"] = "Info"
    odd = str(raw.get("severity") or "").strip()
    f["_odd_severity"] = odd if odd and not known_severity(odd) and not res else ""
    f["cwe"] = norm_cwe(raw.get("cwe"))
    f["affected_assets"] = split_list(raw.get("affected_assets") or raw.get("assets")
                                      or raw.get("host") or [])
    f["references"] = split_list(raw.get("references") or raw.get("refs") or [])
    for k in ("description", "impact", "remediation", "category", "owner", "notes"):
        f[k] = str(raw.get(k) or "").strip()
    ev = raw.get("evidence") or []
    if not isinstance(ev, list):
        ev = split_list(ev)
    f["evidence"] = []
    for e in ev:
        if isinstance(e, dict) and e.get("path"):
            f["evidence"].append(e)
        elif isinstance(e, str) and e.strip():
            f["evidence"].append(hash_evidence(e))
    if f["_odd_severity"]:
        f["notes"] = (f["notes"] + "\n" if f["notes"] else "") + \
            f'Severity in the source: "{odd}" (not known, listed as {f["severity"]}).'
    st = str(raw.get("status") or "Open").strip().title()
    f["status"] = st if st in _STATUSES else "Open"
    f["likelihood"] = raw.get("likelihood") if raw.get("likelihood") in _LIKELIHOODS \
        else _derive_likelihood(f)
    f["impact_rating"] = raw.get("impact_rating") if raw.get("impact_rating") in _IMPACTS \
        else _derive_impact(f)
    f["id"] = str(raw.get("id") or (next_finding_id(proj) if proj else uuid.uuid4().hex[:8]))
    f["created"] = raw.get("created") or stamp()
    f["updated"] = raw.get("updated") or f["created"]
    return f

def normalize_finding(raw: Dict[str, Any], proj: Optional[Dict[str, Any]] = None,
                      mark: bool = False) -> Dict[str, Any]:
    """Finding in the canonical schema; mark keeps the note on an unknown severity."""
    f = _normalize(raw, proj)
    if not mark:
        f.pop("_odd_severity", None)
    return f

def sort_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return sorted(findings, key=lambda f: (_SEV_RANK.get(f.get("severity", "Info"), 9),
                                           -(f.get("cvss_score") or 0), f.get("id", "")))

def find_finding(proj: Dict[str, Any], key: str) -> Optional[Dict[str, Any]]:
    key = key.strip()
    fs = proj.get("findings", [])
    for f in fs:
        if f.get("id", "").lower() == key.lower():
            return f
    if key.isdigit():
        srt = sort_findings(fs)
        i = int(key) - 1
        if 0 <= i < len(srt):
            return srt[i]
    return None
