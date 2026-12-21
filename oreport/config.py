

from __future__ import annotations
from .deps import Any, Dict, Path, json
from .ui import err

# ═══════════════════════════════════════════════════════════════
# CONFIGURATION
# ═══════════════════════════════════════════════════════════════

_APP_DIR      = Path.home() / "OReport"
_CONFIG_FILE  = _APP_DIR / "config.json"
_PROJECT_DIR  = _APP_DIR / "projects"

_DEFAULT_CONFIG: Dict[str, Any] = {
    "save_dir":        str(_APP_DIR),
    "project_dir":     str(_PROJECT_DIR),
    "active_project":  "",
    "author_name":     "",
    "company":         "OwlSec",
    "clipboard":       True,
    "default_format":  "md",
    "redact_ips":      True,
    "redact_emails":   True,
    "redact_secrets":  True,
    "redact_hosts":    False,
    "include_info":    True,
    "sla_critical":    7,
    "sla_high":        30,
    "sla_medium":      90,
    "sla_low":         180,
    "sla_info":        365,
    "html_theme":      "dark",
}

def load_config() -> Dict[str, Any]:
    cfg = dict(_DEFAULT_CONFIG)
    try:
        if _CONFIG_FILE.exists():
            with open(_CONFIG_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                for k, v in data.items():
                    if k in cfg and isinstance(v, type(cfg[k])):
                        cfg[k] = v
    except (OSError, ValueError):
        pass
    return cfg

def save_config(cfg: Dict[str, Any]) -> bool:
    try:
        _APP_DIR.mkdir(parents=True, exist_ok=True)
        with open(_CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)
        return True
    except OSError as e:
        err(f"Could not save config: {e}")
        return False

CONFIG: Dict[str, Any] = load_config()
