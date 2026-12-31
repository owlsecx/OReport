

from __future__ import annotations
from .deps import Any, Dict, re
from .analytics import _CLOSED, finding_stats
from .cvss import _SEV_ORDER, sev_label
from .cwe import norm_cwe
from .ui import C, color, section

# ═══════════════════════════════════════════════════════════════
# TRENDS — DIFF VS PREVIOUS REPORT
# ═══════════════════════════════════════════════════════════════

def _fkey(f: Dict[str, Any]) -> str:
    t = re.sub(r"[^a-z0-9]+", " ", str(f.get("title", "")).lower()).strip()
    return f"{t}|{norm_cwe(f.get('cwe'))}"

def diff_projects(old: Dict[str, Any], new: Dict[str, Any]) -> Dict[str, Any]:
    o = {_fkey(f): f for f in old.get("findings", [])}
    n = {_fkey(f): f for f in new.get("findings", [])}
    new_items = [n[k] for k in n if k not in o]
    fixed = [o[k] for k in o if k not in n or n[k].get("status") in _CLOSED]
    persist, changed = [], []
    for k in n:
        if k in o and n[k].get("status") not in _CLOSED:
            persist.append(n[k])
            if n[k]["severity"] != o[k]["severity"]:
                changed.append({"title": n[k]["title"], "from": o[k]["severity"],
                                "to": n[k]["severity"]})
    so, sn = finding_stats(old), finding_stats(new)
    delta = {s: sn["counts"][s] - so["counts"][s] for s in _SEV_ORDER}
    return {"old_name": old.get("name"), "new_name": new.get("name"),
            "old_date": old.get("report_date"), "new_date": new.get("report_date"),
            "new": new_items, "fixed": fixed, "persisting": persist, "changed": changed,
            "delta": delta, "risk_old": so["risk_points"], "risk_new": sn["risk_points"],
            "trend": ("improved" if sn["risk_points"] < so["risk_points"] else
                      "worsened" if sn["risk_points"] > so["risk_points"] else "unchanged")}

def render_diff(d: Dict[str, Any]) -> None:
    section(f"Trend: {d['old_name']} ({d['old_date']}) → {d['new_name']} ({d['new_date']})")
    for s in _SEV_ORDER:
        dv = d["delta"][s]
        sign = color(f"+{dv}", C.RED) if dv > 0 else color(str(dv), C.GREEN) if dv < 0 else "0"
        print(f"  │ {sev_label(s)} {sign}")
    tclr = {"improved": C.GREEN, "worsened": C.RED}.get(d["trend"], C.YELLOW)
    print(f"  │ Risk points  : {d['risk_old']} → {d['risk_new']}  "
          f"{color(d['trend'].upper(), tclr + C.BOLD)}")
    for label, key, clr in (("New", "new", C.RED), ("Fixed / closed", "fixed", C.GREEN),
                            ("Persisting", "persisting", C.ORANGE)):
        section(f"{label} ({len(d[key])})")
        for f in d[key][:25]:
            print(f"  │ {color('•', clr)} {sev_label(f['severity'])} {f['title']}")
    if d["changed"]:
        section("Severity changes")
        for c_ in d["changed"]:
            print(f"  │ {c_['title']}: {c_['from']} → {c_['to']}")
