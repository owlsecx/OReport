

from __future__ import annotations
from .deps import Any, Dict, Optional
from .analytics import finding_stats
from .config import CONFIG, save_config
from .cvss import _SEV_COLOR, _SEV_ORDER
from .model import load_project, save_project
from .ui import C, color, hint, warn

# ═══════════════════════════════════════════════════════════════
# SESSION — ACTIVE PROJECT
# ═══════════════════════════════════════════════════════════════

_STATE: Dict[str, Any] = {"project": None}

def current_project(required: bool = True) -> Optional[Dict[str, Any]]:
    proj = _STATE.get("project")
    if proj is None and CONFIG.get("active_project"):
        proj = load_project(CONFIG["active_project"], quiet=True)
        _STATE["project"] = proj
    if proj is None and required:
        warn("No active project. Create one [1] or open one [2] first.")
    return proj

def set_active(proj: Dict[str, Any]) -> None:
    _STATE["project"] = proj
    if proj.get("_path"):
        CONFIG["active_project"] = proj["_path"]
        save_config(CONFIG)

def persist(proj: Dict[str, Any]) -> None:
    p = save_project(proj)
    if p:
        hint(f"Project saved → {p}")

def project_line() -> str:
    proj = _STATE.get("project") or (load_project(CONFIG["active_project"], quiet=True)
                                     if CONFIG.get("active_project") else None)
    if proj:
        _STATE["project"] = proj
        st = finding_stats(proj)
        cs = " ".join(color(f"{s[0]}:{st['counts'][s]}", _SEV_COLOR[s]) for s in _SEV_ORDER)
        return (color("  Active  : ", C.DIM) + color(proj["name"], C.CYAN + C.BOLD)
                + color(f"  ({proj.get('client') or 'no client'})  ", C.DIM) + cs)
    return color("  Active  : none — create or open a project", C.DIM)
