

from __future__ import annotations
from .deps import Any, Dict, List, Optional
from .config import CONFIG
from .cvss import _SEV_COLOR, _SEV_ORDER
from .cwe import cwe_name
from .model import _IMPACTS, _LIKELIHOODS, _STATUSES, sort_findings
from .ui import C, color

# ═══════════════════════════════════════════════════════════════
# ANALYTICS — STATS, POSTURE, EXECUTIVE SUMMARY
# ═══════════════════════════════════════════════════════════════

_SEV_WEIGHT = {"Critical": 10, "High": 6, "Medium": 3, "Low": 1, "Info": 0}
_CLOSED = {"Remediated", "False Positive"}

def active_findings(proj: Dict[str, Any], include_info: Optional[bool] = None) -> List[Dict[str, Any]]:
    inc = CONFIG.get("include_info", True) if include_info is None else include_info
    return [f for f in proj.get("findings", [])
            if f.get("status") != "False Positive" and (inc or f.get("severity") != "Info")]

def finding_stats(proj: Dict[str, Any]) -> Dict[str, Any]:
    fs = active_findings(proj, include_info=True)
    counts = {s: 0 for s in _SEV_ORDER}
    status = {s: 0 for s in _STATUSES}
    cwes: Dict[str, int] = {}
    cats: Dict[str, int] = {}
    assets: Dict[str, int] = {}
    scores = []
    for f in fs:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        status[f.get("status", "Open")] = status.get(f.get("status", "Open"), 0) + 1
        if f.get("cwe"):
            cwes[f["cwe"]] = cwes.get(f["cwe"], 0) + 1
        if f.get("category"):
            cats[f["category"]] = cats.get(f["category"], 0) + 1
        for a in f.get("affected_assets", []):
            assets[a] = assets.get(a, 0) + 1
        if f.get("cvss_score") is not None:
            scores.append(float(f["cvss_score"]))
    open_fs = [f for f in fs if f.get("status") not in _CLOSED]
    risk = sum(_SEV_WEIGHT[f["severity"]] for f in open_fs)
    return {
        "total": len(fs),
        "open": len(open_fs),
        "counts": counts,
        "status": status,
        "top_cwes": sorted(cwes.items(), key=lambda x: -x[1])[:5],
        "categories": sorted(cats.items(), key=lambda x: -x[1]),
        "top_assets": sorted(assets.items(), key=lambda x: -x[1])[:10],
        "asset_count": len(assets),
        "avg_cvss": round(sum(scores) / len(scores), 1) if scores else None,
        "max_cvss": max(scores) if scores else None,
        "risk_points": risk,
        "posture": posture_rating(counts, open_fs),
    }

def posture_rating(counts: Dict[str, int], open_fs: List[Dict[str, Any]]) -> Dict[str, str]:
    oc = {s: sum(1 for f in open_fs if f["severity"] == s) for s in _SEV_ORDER}
    if oc["Critical"]:
        lvl, txt = "Critical", ("The environment is exposed to critical risk; at least one "
                               "issue allows significant compromise with little effort.")
    elif oc["High"] >= 3:
        lvl, txt = "Poor", ("Several high-risk weaknesses were identified that, chained "
                           "together, could lead to substantial compromise.")
    elif oc["High"]:
        lvl, txt = "Fair", ("High-risk issues exist but are limited in number; prompt "
                           "remediation will materially improve the security posture.")
    elif oc["Medium"]:
        lvl, txt = "Good", ("No critical or high-risk issues are open; remaining weaknesses "
                           "are moderate and should be addressed as part of normal hygiene.")
    else:
        lvl, txt = "Strong", ("Only low or informational observations remain; the assessed "
                             "scope demonstrates a mature security baseline.")
    return {"level": lvl, "text": txt}

def _plural(n: int, word: str) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"

def executive_summary(proj: Dict[str, Any]) -> str:
    """Generate a narrative executive summary from the finding statistics."""
    st = finding_stats(proj)
    c = st["counts"]
    client = proj.get("client") or "the client"
    etype = proj.get("engagement_type", "security assessment")
    period = f"{proj.get('start_date', '')} to {proj.get('end_date', '')}"
    meth = ", ".join(proj.get("methodology") or []) or "industry-standard methodologies"
    paras = []
    paras.append(
        f"{CONFIG.get('company') or 'The assessment team'} performed a {etype} assessment "
        f"for {client} between {period}, following {meth}. The objective was to identify "
        f"vulnerabilities in the agreed scope ({_plural(len(proj.get('scope_in') or []), 'in-scope item')}) "
        f"that could be leveraged by a realistic adversary, and to provide prioritised "
        f"remediation guidance.")
    if st["total"] == 0:
        paras.append("No security findings were recorded during the engagement.")
    else:
        sev_bits = [f"{c[s]} {s.lower()}" for s in _SEV_ORDER if c[s]]
        paras.append(
            f"In total, {_plural(st['total'], 'finding')} were identified across "
            f"{_plural(st['asset_count'], 'asset')}: " + ", ".join(sev_bits) + ". "
            + (f"{st['open']} remain open at the time of reporting. " if st['open'] != st['total']
               else "")
            + (f"The highest CVSS 3.1 score observed was {st['max_cvss']} "
               f"(average {st['avg_cvss']})." if st["max_cvss"] is not None else ""))
    paras.append(f"Overall security posture: {st['posture']['level'].upper()}. "
                 + st["posture"]["text"])
    top = [f for f in sort_findings(active_findings(proj, False))
           if f.get("status") not in _CLOSED][:3]
    if top:
        paras.append("The most significant issues are: " + "; ".join(
            f"{f['title']} ({f['severity']}{', CVSS ' + str(f['cvss_score']) if f.get('cvss_score') is not None else ''})"
            for f in top) + ".")
    if st["top_cwes"]:
        themes = ", ".join(f"{cwe_name(k) or k} ({v})" for k, v in st["top_cwes"][:3])
        paras.append(f"Recurring weakness themes include {themes}, suggesting that systemic "
                     f"controls rather than point fixes will yield the greatest risk reduction.")
    recs = []
    if c["Critical"] or c["High"]:
        recs.append(f"remediate critical issues within {CONFIG.get('sla_critical')} days and "
                    f"high issues within {CONFIG.get('sla_high')} days")
    if c["Medium"]:
        recs.append(f"schedule medium issues within {CONFIG.get('sla_medium')} days")
    recs.append("perform a retest to validate the fixes")
    paras.append("We recommend that " + client + " " + ", ".join(recs[:-1])
                 + (" and " if len(recs) > 1 else "") + recs[-1] + ".")
    return "\n\n".join(paras)

def severity_distribution(proj: Dict[str, Any], width: int = 30,
                          use_color: bool = True) -> List[str]:
    st = finding_stats(proj)
    total = max(st["total"], 1)
    mx = max(list(st["counts"].values()) + [1])
    lines = []
    for s in _SEV_ORDER:
        n = st["counts"][s]
        bar = "█" * int(round(width * n / mx))
        pct = 100.0 * n / total
        b = color(bar, _SEV_COLOR[s]) if use_color else bar
        lines.append(f"{s:<9} {b}{' ' * (width - len(bar))} {n:>3}  ({pct:4.1f}%)")
    return lines

def risk_matrix(proj: Dict[str, Any], use_color: bool = True) -> List[str]:
    """Likelihood × Impact ASCII matrix with finding counts per cell."""
    grid = [[0] * 5 for _ in range(5)]
    for f in active_findings(proj, True):
        if f.get("status") in _CLOSED:
            continue
        li = _LIKELIHOODS.index(f.get("likelihood", "Possible")) \
            if f.get("likelihood") in _LIKELIHOODS else 2
        im = _IMPACTS.index(f.get("impact_rating", "Moderate")) \
            if f.get("impact_rating") in _IMPACTS else 2
        grid[li][im] += 1
    def zone(li: int, im: int) -> str:
        v = (li + 1) * (im + 1)
        return "Critical" if v >= 16 else "High" if v >= 10 else "Medium" if v >= 5 \
            else "Low" if v >= 2 else "Info"
    cellw = 9
    lines = ["LIKELIHOOD ↓ / IMPACT →".ljust(16) + "".join(i[:cellw - 1].center(cellw)
                                                          for i in _IMPACTS)]
    lines.append(" " * 16 + ("+" + "-" * (cellw - 1)) * 5 + "+")
    for li in range(4, -1, -1):
        row = _LIKELIHOODS[li][:15].ljust(16)
        for im in range(5):
            n = grid[li][im]
            z = zone(li, im)
            txt = (str(n) if n else "·").center(cellw - 1)
            if use_color:
                txt = color(txt, _SEV_COLOR[z] if n else C.DIM)
            row += "|" + txt
        lines.append(row + "|")
        lines.append(" " * 16 + ("+" + "-" * (cellw - 1)) * 5 + "+")
    lines.append("Zones: score=(L×I) ≥16 Critical · ≥10 High · ≥5 Medium · ≥2 Low")
    return lines

def matrix_grid(proj: Dict[str, Any]) -> List[List[int]]:
    grid = [[0] * 5 for _ in range(5)]
    for f in active_findings(proj, True):
        if f.get("status") in _CLOSED:
            continue
        li = _LIKELIHOODS.index(f["likelihood"]) if f.get("likelihood") in _LIKELIHOODS else 2
        im = _IMPACTS.index(f["impact_rating"]) if f.get("impact_rating") in _IMPACTS else 2
        grid[li][im] += 1
    return grid
