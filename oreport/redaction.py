

from __future__ import annotations
from .deps import Any, Dict, List, Path, Tuple, ipaddress, re
from .config import CONFIG

# ═══════════════════════════════════════════════════════════════
# REDACTION ENGINE (client-safe export)
# ═══════════════════════════════════════════════════════════════

_RX_IPV4  = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)"
                       r"(?:/\d{1,2})?\b")
_RX_IPV6  = re.compile(r"(?<![:\w])(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}(?![:\w])")
_RX_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_RX_HOST  = re.compile(r"\b(?:[a-zA-Z0-9-]{1,63}\.)+(?:com|net|org|io|local|corp|internal|"
                       r"lan|gov|edu|co|uk|de|sa|kw|ae|cloud|dev|app|home|intra|test|example|"
                       r"info|biz|fr|nl|it|es|ch|at|eu|us|ca|jo|ps|lb|eg|qa|om|bh|tr)\b")
_SECRET_PATTERNS: List[Tuple[str, re.Pattern]] = [
    ("AWS-KEY",    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GH-TOKEN",   re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("SLACK",      re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")),
    ("JWT",        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("PRIVKEY",    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----")),
    ("BEARER",     re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9._~+/=-]{12,}")),
    ("BASIC",      re.compile(r"(?i)\b(basic)\s+[A-Za-z0-9+/=]{12,}")),
    ("KV-SECRET",  re.compile(r"(?i)\b(password|passwd|pwd|secret|api[_-]?key|token|"
                              r"access[_-]?key|client[_-]?secret)\b(\s*[:=]\s*)(['\"]?)[^\s'\",;]{3,}")),
    ("URL-CREDS",  re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)[^\s:/@]+:[^\s@/]+@")),
    ("HASH",       re.compile(r"\b[a-fA-F0-9]{32}(?:[a-fA-F0-9]{8})?(?:[a-fA-F0-9]{24})?\b")),
]

def host_names(assets: Any) -> List[str]:
    """Names of the hosts in a list of assets; single words such as DC01 count too."""
    out = set()
    for a in assets or []:
        n = re.sub(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", "", str(a).strip())
        n = re.split(r"[/?#]", n.split("@")[-1])[0]
        n = re.sub(r":\d+$", "", n).lstrip("*.")
        if len(n) < 3 or not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9_.-]*[A-Za-z0-9])?", n):
            continue
        if not re.search(r"[A-Za-z]", n):       # addresses have a rule of their own
            continue
        out.add(n.lower())
    return sorted(out, key=lambda n: (-len(n), n))

class Redactor:
    """Consistent pseudonymisation — same input → same token throughout a report."""

    def __init__(self, ips: bool = True, emails: bool = True, secrets: bool = True,
                 hosts: bool = True, keep_hashes: Tuple[str, ...] = (),
                 names: Tuple[str, ...] = ()) -> None:
        self.ips, self.emails, self.secrets, self.hosts = ips, emails, secrets, hosts
        self.keep = set(keep_hashes)
        self.names = re.compile(r"(?<![\w.-])(?:" + "|".join(map(re.escape, names)) + r")(?![\w-])", re.I) \
            if names else None
        self.maps: Dict[str, Dict[str, str]] = {"ip": {}, "email": {}, "host": {}}
        self.counts: Dict[str, int] = {}

    def _tok(self, kind: str, val: str) -> str:
        m = self.maps[kind]
        if val not in m:
            m[val] = f"[{kind.upper()}-{len(m) + 1:02d}]"
        self.counts[kind] = self.counts.get(kind, 0) + 1
        return m[val]

    def _ip(self, mo: re.Match) -> str:
        s = mo.group(0)
        try:
            addr = ipaddress.ip_network(s, strict=False) if "/" in s else ipaddress.ip_address(s)
        except ValueError:
            return s
        if getattr(addr, "is_loopback", False) or str(addr) in ("0.0.0.0",):
            return s
        return self._tok("ip", s)

    def text(self, s: str, public: bool = False) -> str:
        if not s:
            return s
        out = str(s)
        if self.secrets:
            for name, rx in _SECRET_PATTERNS:
                def rep(mo: re.Match, name: str = name) -> str:
                    if name == "HASH" and mo.group(0).lower() in self.keep:
                        return mo.group(0)
                    self.counts["secret"] = self.counts.get("secret", 0) + 1
                    if name == "KV-SECRET":
                        return f"{mo.group(1)}{mo.group(2)}{mo.group(3)}[REDACTED]"
                    if name in ("BEARER", "BASIC"):
                        return f"{mo.group(1)} [REDACTED]"
                    if name == "URL-CREDS":
                        return f"{mo.group(1)}[REDACTED]@"
                    return f"[REDACTED-{name}]"
                out = rx.sub(rep, out)
        if self.emails:
            out = _RX_EMAIL.sub(lambda mo: self._tok("email", mo.group(0)), out)
        if self.ips:
            out = _RX_IPV4.sub(self._ip, out)
            out = _RX_IPV6.sub(lambda mo: self._tok("ip", mo.group(0)), out)
        if self.hosts and self.names:
            out = self.names.sub(lambda mo: self._tok("host", mo.group(0).lower()), out)
        if self.hosts and not public:           # links to public sources stay readable
            out = _RX_HOST.sub(lambda mo: mo.group(0) if mo.group(0).startswith("[")
                               else self._tok("host", mo.group(0).lower()), out)
        return out

    def value(self, v: Any) -> Any:
        if isinstance(v, str):
            return self.text(v)
        if isinstance(v, list):
            return [self.value(x) for x in v]
        if isinstance(v, dict):
            v = {**v, "references": [self.text(str(x), public=True) for x in v["references"]]} \
                if isinstance(v.get("references"), list) else v
            return {k: (v[k] if k in ("sha256", "severity", "status", "cvss_vector", "id",
                                      "likelihood", "impact_rating", "created", "updated", "references")
                        else self.value(v[k])) for k in v}
        return v

    def summary(self) -> str:
        bits = [f"{k}: {n}" for k, n in sorted(self.counts.items())]
        return ", ".join(bits) if bits else "nothing matched"

def redact_project(proj: Dict[str, Any], **opts: Any) -> Tuple[Dict[str, Any], Redactor]:
    r = Redactor(ips=opts.get("ips", CONFIG.get("redact_ips", True)),
                 emails=opts.get("emails", CONFIG.get("redact_emails", True)),
                 secrets=opts.get("secrets", CONFIG.get("redact_secrets", True)),
                 hosts=opts.get("hosts", CONFIG.get("redact_hosts", True)),
                 keep_hashes=tuple(e.get("sha256", "").lower() for f in proj.get("findings", [])
                                   for e in f.get("evidence", [])),
                 names=tuple(host_names([a for f in proj.get("findings", []) for a in f.get("affected_assets") or []]
                                        + list(proj.get("scope_in") or []) + list(proj.get("scope_out") or []))))
    safe = {k: (v if k in ("findings", "history") or k.startswith("_") else r.value(v))
            for k, v in proj.items()}
    safe["findings"] = [r.value(f) for f in proj.get("findings", [])]
    for f in safe["findings"]:
        for ev in f.get("evidence", []):
            ev["path"] = "[REDACTED-PATH]/" + Path(str(ev.get("path", ""))).name
    safe["history"] = []
    safe["classification"] = (proj.get("classification") or "") + " — CLIENT-SAFE (REDACTED)"
    safe.pop("_path", None)
    return safe, r
