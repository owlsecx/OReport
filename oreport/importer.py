

from __future__ import annotations
import sys

from .deps import Any, Dict, List, Path, Tuple, csv, io, json, re, uuid
from .model import find_finding, log_event, normalize_finding
from .ui import split_list, stamp

# ═══════════════════════════════════════════════════════════════
# IMPORT — JSON / CSV / NESSUS-CSV / NMAP-CSV
# ═══════════════════════════════════════════════════════════════

_CSV_ALIASES: Dict[str, List[str]] = {
    "id":              ["id", "finding id", "ref", "reference id"],
    "title":           ["title", "name", "finding", "vulnerability", "issue", "plugin name"],
    "severity":        ["severity", "risk", "rating", "risk rating", "threat"],
    "cvss_vector":     ["cvss_vector", "cvss vector", "vector", "cvss3 vector",
                        "cvss v3.0 vector", "cvss v3.1 vector"],
    "cvss_score":      ["cvss_score", "cvss", "score", "cvss3 base score", "cvss v3.0 base score",
                        "cvss v3.1 base score", "base score"],
    "cwe":             ["cwe", "cwe id", "cwe-id"],
    "affected_assets": ["affected_assets", "assets", "affected", "host", "hosts", "target",
                        "asset", "ip", "url"],
    "description":     ["description", "details", "synopsis", "summary"],
    "impact":          ["impact", "business impact"],
    "remediation":     ["remediation", "solution", "fix", "recommendation", "mitigation"],
    "references":      ["references", "refs", "see also", "links", "cve"],
    "status":          ["status", "state"],
    "category":        ["category", "type", "family", "plugin family"],
    "notes":           ["notes", "comments", "plugin output", "output"],
}

def _map_headers(headers: List[str]) -> Dict[str, str]:
    """Map raw CSV headers → canonical finding fields."""
    low = {h.strip().lower(): h for h in headers if h}
    out: Dict[str, str] = {}
    for field, aliases in _CSV_ALIASES.items():
        for a in aliases:
            if a in low and low[a] not in out.values():
                out[field] = low[a]
                break
    return out

def _detect_csv_flavour(headers: List[str]) -> str:
    low = {h.strip().lower() for h in headers if h}
    if {"plugin id", "risk"} <= low or {"plugin id", "name", "host"} <= low:
        return "nessus"
    if ({"port", "service"} <= low or {"portid", "service"} <= low) and \
            ("host" in low or "ip" in low or "address" in low):
        return "nmap"
    return "generic"

def _read_csv_rows(path: Path) -> Tuple[List[str], List[Dict[str, str]]]:
    text = path.read_text(encoding="utf-8-sig", errors="replace")
    try:
        dialect = csv.Sniffer().sniff(text[:4096], delimiters=",;\t|")
    except csv.Error:
        dialect = csv.excel
    rdr = csv.DictReader(io.StringIO(text), dialect=dialect)
    rows = [r for r in rdr if any((v or "").strip() for v in r.values() if isinstance(v, str))]
    return list(rdr.fieldnames or []), rows

def import_nessus_rows(rows: List[Dict[str, str]]) -> List[Dict[str, Any]]:
    """Group Nessus-style rows by plugin; merge hosts into affected assets."""
    groups: Dict[str, Dict[str, Any]] = {}
    for r in rows:
        lr = {(k or "").strip().lower(): (v or "").strip() for k, v in r.items()}
        risk = lr.get("risk", "") or lr.get("severity", "")
        key = lr.get("plugin id") or lr.get("name") or uuid.uuid4().hex
        host = lr.get("host", "")
        port = lr.get("port", "")
        proto = lr.get("protocol", "")
        asset = f"{host}:{port}/{proto}".rstrip("/:") if port and port != "0" else host
        g = groups.get(key)
        if not g:
            refs = split_list(lr.get("see also", ""))
            if lr.get("cve"):
                refs.insert(0, lr["cve"])
            g = {"title": lr.get("name") or f"Plugin {key}",
                 "severity": risk if risk else "info",
                 "cvss_vector": lr.get("cvss v3.0 vector") or lr.get("cvss v3.1 vector") or "",
                 "cvss_score": lr.get("cvss v3.0 base score") or lr.get("cvss v3.1 base score")
                               or lr.get("cvss v2.0 base score") or "",
                 "description": lr.get("description") or lr.get("synopsis", ""),
                 "remediation": lr.get("solution", ""),
                 "references": refs, "category": lr.get("plugin family", "Nessus"),
                 "affected_assets": [], "notes": f"Imported from Nessus plugin {key}"}
            groups[key] = g
        elif lr.get("cve") and lr["cve"] not in g["references"]:
            g["references"].append(lr["cve"])
        if asset and asset not in g["affected_assets"]:
            g["affected_assets"].append(asset)
    return [g for g in groups.values()]

_RISKY_PORTS: Dict[str, Tuple[str, str]] = {
    "21": ("FTP service exposed", "Medium"), "23": ("Telnet service exposed", "High"),
    "25": ("SMTP service exposed", "Low"), "69": ("TFTP service exposed", "Medium"),
    "110": ("POP3 cleartext service exposed", "Low"), "111": ("RPCbind exposed", "Medium"),
    "135": ("MS-RPC exposed", "Medium"), "139": ("NetBIOS exposed", "Medium"),
    "143": ("IMAP cleartext service exposed", "Low"), "161": ("SNMP exposed", "Medium"),
    "445": ("SMB exposed", "High"), "512": ("rexec exposed", "High"),
    "513": ("rlogin exposed", "High"), "1433": ("MS SQL Server exposed", "High"),
    "1521": ("Oracle DB listener exposed", "High"), "2049": ("NFS exposed", "High"),
    "2375": ("Docker API exposed without TLS", "Critical"), "3306": ("MySQL exposed", "High"),
    "3389": ("RDP exposed", "Medium"), "5432": ("PostgreSQL exposed", "High"),
    "5900": ("VNC exposed", "High"), "6379": ("Redis exposed", "Critical"),
    "9200": ("Elasticsearch exposed", "High"), "11211": ("Memcached exposed", "High"),
    "27017": ("MongoDB exposed", "Critical"),
}

def import_nmap_rows(rows: List[Dict[str, str]]) -> List[Dict[str, Any]]:
    """Turn open-port rows into exposure findings (risky ports) + one inventory note."""
    groups: Dict[str, Dict[str, Any]] = {}
    inventory: List[str] = []
    for r in rows:
        lr = {(k or "").strip().lower(): (v or "").strip() for k, v in r.items()}
        state = lr.get("state", "open").lower()
        if state and "open" not in state:
            continue
        host = lr.get("host") or lr.get("ip") or lr.get("address") or ""
        port = lr.get("port") or lr.get("portid") or ""
        port = re.sub(r"[^0-9]", "", port.split("/")[0])
        svc = lr.get("service") or lr.get("name") or ""
        ver = " ".join(x for x in (lr.get("product", ""), lr.get("version", "")) if x)
        inventory.append(f"{host}:{port} {svc} {ver}".strip())
        if port in _RISKY_PORTS:
            title, sev = _RISKY_PORTS[port]
            g = groups.setdefault(port, {
                "title": f"{title} (tcp/{port})", "severity": sev, "category": "Network Exposure",
                "description": f"Port {port} ({svc or 'unknown'}) was found open and reachable "
                               "from the testing position.",
                "impact": "Exposed management or data services widen the attack surface and "
                          "may allow brute force, exploitation of known CVEs or data access.",
                "remediation": "Restrict the service with host/network firewalls to trusted "
                               "sources, disable it if unused, and enforce strong authentication.",
                "affected_assets": [], "notes": "Imported from Nmap-style CSV"})
            a = f"{host}:{port}"
            if a not in g["affected_assets"]:
                g["affected_assets"].append(a)
    out = list(groups.values())
    if inventory:
        out.append({"title": "Open service inventory", "severity": "Info",
                    "category": "Reconnaissance",
                    "description": f"{len(inventory)} open service(s) were enumerated.",
                    "affected_assets": sorted(set(i.split()[0] for i in inventory if i)),
                    "notes": "\n".join(inventory[:500]),
                    "remediation": "Review the inventory and close services not required "
                                   "for business operations."})
    return out

def import_findings(path_s: str) -> Tuple[List[Dict[str, Any]], str]:
    """Load raw finding dicts from JSON / CSV.  Returns (findings, flavour)."""
    p = Path(path_s.strip().strip("'\"")).expanduser()
    if not p.is_file():
        raise FileNotFoundError(f"no such file: {p}")
    ext = p.suffix.lower()
    if ext == ".json":
        data = json.loads(p.read_text(encoding="utf-8-sig"))
        if isinstance(data, dict):
            for k in ("findings", "vulnerabilities", "issues", "results"):
                if isinstance(data.get(k), list):
                    data = data[k]; break
            else:
                data = [data]
        if not isinstance(data, list):
            raise ValueError("JSON must be a list of findings or {\"findings\": [...]}")
        return [d for d in data if isinstance(d, dict)], "json"
    headers, rows = _read_csv_rows(p)
    if not headers:
        raise ValueError("CSV has no header row")
    flav = _detect_csv_flavour(headers)
    if flav == "nessus":
        return import_nessus_rows(rows), flav
    if flav == "nmap":
        return import_nmap_rows(rows), flav
    hmap = _map_headers(headers)
    if "title" not in hmap:
        raise ValueError("CSV needs a title/name column (headers: " + ", ".join(headers) + ")")
    out = []
    for r in rows:
        out.append({field: (r.get(col) or "").strip() for field, col in hmap.items()})
    return out, flav

def merge_imported(proj: Dict[str, Any], raws: List[Dict[str, Any]],
                   dedupe: bool = True) -> Tuple[int, int]:
    """Add imported findings; dedupe on (title, severity). Returns (added, merged)."""
    added = merged = 0
    index = {(f["title"].lower(), f["severity"]): f for f in proj["findings"]}
    for raw in raws:
        raw = dict(raw)
        if raw.get("id") and find_finding(proj, str(raw["id"])):
            raw.pop("id")
        f = normalize_finding(raw, proj, mark=True)
        odd = f.pop("_odd_severity", "")
        if odd:
            print(f"[!] unknown severity \"{odd}\" listed as {f['severity']}: {f['title']}", file=sys.stderr)
        key = (f["title"].lower(), f["severity"])
        if dedupe and key in index:
            tgt = index[key]
            for a in f["affected_assets"]:
                if a not in tgt["affected_assets"]:
                    tgt["affected_assets"].append(a)
            for r in f["references"]:
                if r not in tgt["references"]:
                    tgt["references"].append(r)
            tgt["updated"] = stamp()
            merged += 1
            continue
        proj["findings"].append(f)
        index[key] = f
        added += 1
    log_event(proj, f"imported {added} new / {merged} merged finding(s)")
    return added, merged
