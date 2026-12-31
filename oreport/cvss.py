

from __future__ import annotations
from .deps import Any, Dict, List, Optional, Tuple, math
from .ui import C, ask, color, confirm, err, section

# ═══════════════════════════════════════════════════════════════
# CVSS 3.1 CALCULATOR
# ═══════════════════════════════════════════════════════════════

class CVSSError(ValueError):
    """Raised for malformed or incomplete CVSS vectors."""

# metric → (human name, {value: (label, weight)})
_CVSS_BASE: Dict[str, Tuple[str, Dict[str, Tuple[str, Optional[float]]]]] = {
    "AV": ("Attack Vector",       {"N": ("Network", 0.85), "A": ("Adjacent", 0.62),
                                   "L": ("Local", 0.55),   "P": ("Physical", 0.20)}),
    "AC": ("Attack Complexity",   {"L": ("Low", 0.77), "H": ("High", 0.44)}),
    "PR": ("Privileges Required", {"N": ("None", 0.85), "L": ("Low", 0.62), "H": ("High", 0.27)}),
    "UI": ("User Interaction",    {"N": ("None", 0.85), "R": ("Required", 0.62)}),
    "S":  ("Scope",               {"U": ("Unchanged", None), "C": ("Changed", None)}),
    "C":  ("Confidentiality",     {"H": ("High", 0.56), "L": ("Low", 0.22), "N": ("None", 0.0)}),
    "I":  ("Integrity",           {"H": ("High", 0.56), "L": ("Low", 0.22), "N": ("None", 0.0)}),
    "A":  ("Availability",        {"H": ("High", 0.56), "L": ("Low", 0.22), "N": ("None", 0.0)}),
}

_CVSS_TEMPORAL: Dict[str, Tuple[str, Dict[str, Tuple[str, float]]]] = {
    "E":  ("Exploit Code Maturity", {"X": ("Not Defined", 1.0), "H": ("High", 1.0),
                                     "F": ("Functional", 0.97), "P": ("Proof-of-Concept", 0.94),
                                     "U": ("Unproven", 0.91)}),
    "RL": ("Remediation Level",     {"X": ("Not Defined", 1.0), "U": ("Unavailable", 1.0),
                                     "W": ("Workaround", 0.97), "T": ("Temporary Fix", 0.96),
                                     "O": ("Official Fix", 0.95)}),
    "RC": ("Report Confidence",     {"X": ("Not Defined", 1.0), "C": ("Confirmed", 1.0),
                                     "R": ("Reasonable", 0.96), "U": ("Unknown", 0.92)}),
}

_REQ = {"X": ("Not Defined", 1.0), "H": ("High", 1.5), "M": ("Medium", 1.0), "L": ("Low", 0.5)}

_CVSS_ENV: Dict[str, Tuple[str, Dict[str, Tuple[str, Optional[float]]]]] = {
    "CR":  ("Confidentiality Requirement", dict(_REQ)),
    "IR":  ("Integrity Requirement",       dict(_REQ)),
    "AR":  ("Availability Requirement",    dict(_REQ)),
}
for _m in ("AV", "AC", "PR", "UI", "S", "C", "I", "A"):
    _vals = dict(_CVSS_BASE[_m][1])
    _vals["X"] = ("Not Defined", None)
    _CVSS_ENV["M" + _m] = ("Modified " + _CVSS_BASE[_m][0], _vals)

_CVSS_ORDER = (list(_CVSS_BASE) + list(_CVSS_TEMPORAL) + list(_CVSS_ENV))

def cvss_roundup(x: float) -> float:
    """CVSS v3.1 Roundup (Appendix A) — avoids floating point surprises."""
    i = int(round(x * 100000))
    if i % 10000 == 0:
        return i / 100000.0
    return (math.floor(i / 10000) + 1) / 10.0

def cvss_severity(score: Optional[float]) -> str:
    if score is None:
        return "Info"
    if score == 0:
        return "None"
    if score < 4.0:
        return "Low"
    if score < 7.0:
        return "Medium"
    if score < 9.0:
        return "High"
    return "Critical"

def parse_cvss_vector(vector: str) -> Dict[str, str]:
    """Parse and validate a CVSS:3.x vector → {metric: value}."""
    if not vector or not isinstance(vector, str):
        raise CVSSError("empty vector")
    v = vector.strip().strip("()").replace(" ", "")
    parts = v.split("/")
    if parts and parts[0].upper().startswith("CVSS:"):
        ver = parts[0].split(":", 1)[1]
        if ver not in ("3.0", "3.1"):
            raise CVSSError(f"unsupported CVSS version '{ver}' (expect 3.1)")
        parts = parts[1:]
    metrics: Dict[str, str] = {}
    for p in parts:
        if not p:
            continue
        if ":" not in p:
            raise CVSSError(f"malformed component '{p}'")
        k, val = p.split(":", 1)
        k, val = k.upper(), val.upper()
        if k in metrics:
            raise CVSSError(f"duplicate metric '{k}'")
        table_ = _CVSS_BASE.get(k) or _CVSS_TEMPORAL.get(k) or _CVSS_ENV.get(k)
        if not table_:
            raise CVSSError(f"unknown metric '{k}'")
        if val not in table_[1]:
            raise CVSSError(f"invalid value '{val}' for {k} "
                            f"(allowed: {'/'.join(table_[1])})")
        metrics[k] = val
    missing = [m for m in _CVSS_BASE if m not in metrics]
    if missing:
        raise CVSSError("missing base metric(s): " + ", ".join(missing))
    return metrics

def _pr_weight(pr: str, scope: str) -> float:
    if pr == "L":
        return 0.68 if scope == "C" else 0.62
    if pr == "H":
        return 0.50 if scope == "C" else 0.27
    return 0.85

def cvss_calculate(vector: str) -> Dict[str, Any]:
    """Compute base, temporal and environmental scores for a CVSS 3.1 vector."""
    m = parse_cvss_vector(vector)
    w = lambda k: _CVSS_BASE[k][1][m[k]][1]      # noqa: E731
    scope = m["S"]
    iss = 1 - (1 - w("C")) * (1 - w("I")) * (1 - w("A"))
    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    expl = 8.22 * w("AV") * w("AC") * _pr_weight(m["PR"], scope) * w("UI")
    if impact <= 0:
        base = 0.0
    elif scope == "U":
        base = cvss_roundup(min(impact + expl, 10))
    else:
        base = cvss_roundup(min(1.08 * (impact + expl), 10))

    tw = {k: _CVSS_TEMPORAL[k][1][m.get(k, "X")][1] for k in _CVSS_TEMPORAL}
    has_temporal = any(m.get(k, "X") != "X" for k in _CVSS_TEMPORAL)
    temporal = cvss_roundup(base * tw["E"] * tw["RL"] * tw["RC"])

    # environmental
    has_env = any(m.get(k, "X") != "X" for k in _CVSS_ENV)
    def mod(k: str) -> str:
        mv = m.get("M" + k, "X")
        return m[k] if mv == "X" else mv
    def mw(k: str) -> float:
        return float(_CVSS_BASE[k][1][mod(k)][1] or 0.0)
    req = {k: _REQ[m.get(k, "X")][1] for k in ("CR", "IR", "AR")}
    ms = mod("S")
    miss = min(1 - (1 - req["CR"] * mw("C")) * (1 - req["IR"] * mw("I"))
               * (1 - req["AR"] * mw("A")), 0.915)
    if ms == "U":
        mimpact = 6.42 * miss
    else:
        mimpact = 7.52 * (miss - 0.029) - 3.25 * (miss * 0.9731 - 0.02) ** 13
    mexpl = 8.22 * mw("AV") * mw("AC") * _pr_weight(mod("PR"), ms) * mw("UI")
    tmul = tw["E"] * tw["RL"] * tw["RC"]
    if mimpact <= 0:
        env = 0.0
    elif ms == "U":
        env = cvss_roundup(cvss_roundup(min(mimpact + mexpl, 10)) * tmul)
    else:
        env = cvss_roundup(cvss_roundup(min(1.08 * (mimpact + mexpl), 10)) * tmul)

    final = env if has_env else (temporal if has_temporal else base)
    return {
        "vector":               normalize_cvss_vector(m),
        "metrics":              m,
        "base_score":           base,
        "base_severity":        cvss_severity(base),
        "impact_subscore":      round(max(impact, 0.0), 1),
        "exploitability":       round(expl, 1),
        "temporal_score":       temporal if has_temporal else None,
        "temporal_severity":    cvss_severity(temporal) if has_temporal else None,
        "environmental_score":  env if has_env else None,
        "environmental_severity": cvss_severity(env) if has_env else None,
        "modified_impact":      round(max(mimpact, 0.0), 1) if has_env else None,
        "final_score":          final,
        "severity":             cvss_severity(final),
    }

def normalize_cvss_vector(metrics: Dict[str, str]) -> str:
    out = ["CVSS:3.1"]
    for k in _CVSS_ORDER:
        if k in metrics and not (k not in _CVSS_BASE and metrics[k] == "X"):
            out.append(f"{k}:{metrics[k]}")
    return "/".join(out)

def cvss_safe(vector: str) -> Optional[Dict[str, Any]]:
    try:
        return cvss_calculate(vector)
    except CVSSError:
        return None

def cvss_explain(res: Dict[str, Any]) -> List[Tuple[str, str, str]]:
    rows = []
    for k in _CVSS_ORDER:
        if k not in res["metrics"]:
            continue
        tbl = _CVSS_BASE.get(k) or _CVSS_TEMPORAL.get(k) or _CVSS_ENV.get(k)
        rows.append((k, tbl[0], tbl[1][res["metrics"][k]][0]))
    return rows

def cvss_build_interactive() -> Optional[str]:
    """Walk the analyst through each base metric and return a vector."""
    parts = ["CVSS:3.1"]
    for k, (name, vals) in _CVSS_BASE.items():
        opts = "  ".join(f"{color(v, C.GREEN)}={lbl}" for v, (lbl, _) in vals.items())
        print(f"  │ {color(name, C.WHITE):<30} {opts}")
        first = next(iter(vals))
        v = ask(f"{k}", first).upper()
        if v not in vals:
            err(f"Invalid value for {k}."); return None
        parts.append(f"{k}:{v}")
    if confirm("Add temporal metrics?", False):
        for k, (name, vals) in _CVSS_TEMPORAL.items():
            opts = " ".join(f"{v}={lbl}" for v, (lbl, _) in vals.items())
            print(f"  │ {color(name, C.WHITE)}  {color(opts, C.DIM)}")
            v = ask(k, "X").upper()
            if v in vals and v != "X":
                parts.append(f"{k}:{v}")
    return "/".join(parts)

_SEV_ORDER = ["Critical", "High", "Medium", "Low", "Info"]
_SEV_RANK  = {s: i for i, s in enumerate(_SEV_ORDER)}
_SEV_COLOR = {"Critical": C.MAGENTA + C.BOLD, "High": C.RED + C.BOLD, "Medium": C.ORANGE,
              "Low": C.YELLOW, "Info": C.BLUE}
_SEV_HEX   = {"Critical": "#9b1c5a", "High": "#d9342b", "Medium": "#e8881a",
              "Low": "#c9b11a", "Info": "#3a7bd5"}

def known_severity(s: Any) -> bool:
    """Is this one of the names norm_severity() understands?"""
    return norm_severity(s, "") != ""

def norm_severity(s: Any, unknown: str = "Info") -> str:
    t = str(s or "").strip().lower()
    mapping = {"critical": "Critical", "crit": "Critical", "4": "Critical", "c": "Critical",
               "high": "High", "h": "High", "3": "High", "medium": "Medium", "med": "Medium",
               "moderate": "Medium", "m": "Medium", "2": "Medium", "low": "Low", "l": "Low",
               "1": "Low", "info": "Info", "informational": "Info", "none": "Info",
               "i": "Info", "0": "Info", "note": "Info"}
    return mapping.get(t, unknown)

def sev_label(sev: str) -> str:
    s = norm_severity(sev)
    return color(f"{s.upper():<8}", _SEV_COLOR.get(s, C.WHITE))

def render_cvss(res: Dict[str, Any]) -> None:
    section("CVSS 3.1 Result")
    print(f"  │ Vector       : {color(res['vector'], C.CYAN)}")
    print(f"  │ Base score   : {color(str(res['base_score']), C.BOLD)}  "
          f"{sev_label(res['base_severity'] if res['base_severity'] != 'None' else 'Info')}")
    print(f"  │ Impact       : {res['impact_subscore']}    Exploitability : {res['exploitability']}")
    if res["temporal_score"] is not None:
        print(f"  │ Temporal     : {res['temporal_score']}  ({res['temporal_severity']})")
    if res["environmental_score"] is not None:
        print(f"  │ Environmental: {res['environmental_score']}  ({res['environmental_severity']})")
    print(f"  │ Final rating : {color(res['severity'], _SEV_COLOR.get(res['severity'], C.WHITE))}"
          f"  {score_bar(res['final_score'])}")
    section("Metric Breakdown")
    for k, name, val in cvss_explain(res):
        print(f"  │ {k:<4} {name:<32} {color(val, C.WHITE)}")

def score_bar(score: float, width: int = 20) -> str:
    filled = int(round(width * max(0.0, min(score, 10.0)) / 10.0))
    clr = _SEV_COLOR.get(cvss_severity(score) if score else "Info", C.WHITE)
    return color("█" * filled, clr) + color("░" * (width - filled), C.DIM)
