

from __future__ import annotations
from .deps import Any, Dict, List, date, datetime, timedelta
from .analytics import _CLOSED, active_findings
from .config import CONFIG
from .cvss import norm_severity
from .model import sort_findings
from .ui import today

# ═══════════════════════════════════════════════════════════════
# SLA / REMEDIATION TIMELINE
# ═══════════════════════════════════════════════════════════════

def sla_days(sev: str) -> int:
    return int(CONFIG.get(f"sla_{norm_severity(sev).lower()}", 90))

def remediation_plan(proj: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Due dates computed from the report date + severity SLA."""
    try:
        base = datetime.strptime(proj.get("report_date") or today(), "%Y-%m-%d").date()
    except ValueError:
        base = date.today()
    out = []
    for f in sort_findings(active_findings(proj, True)):
        if f.get("status") in _CLOSED or f.get("status") == "Accepted Risk":
            continue
        d = sla_days(f["severity"])
        due = base + timedelta(days=d)
        left = (due - date.today()).days
        phase = ("Immediate (0-7d)" if d <= 7 else "Short term (≤30d)" if d <= 30
                 else "Medium term (≤90d)" if d <= 90 else "Long term")
        out.append({"id": f["id"], "title": f["title"], "severity": f["severity"],
                    "sla_days": d, "due": due.isoformat(), "days_left": left,
                    "overdue": left < 0, "phase": phase, "owner": f.get("owner", "")})
    return out
