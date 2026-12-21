

from __future__ import annotations
from .deps import os, sys, time, traceback
from .constants import __website__
from .interactive import module_about, module_cvss, module_dashboard, module_export, module_findings, module_import, module_new_project, module_open_project, module_project_info, module_redaction, module_settings, module_summary
from .session import project_line
from .ui import C, _NO_COLOR, banner, clear, color, err, pause, terminal_width, warn

# ═══════════════════════════════════════════════════════════════
# MENU
# ═══════════════════════════════════════════════════════════════

_MENU_ITEMS = [
    ("1",  C.GREEN,   "New Project",         "create engagement & metadata"),
    ("2",  C.GREEN,   "Open Project",        "switch active engagement"),
    ("3",  C.GREEN,   "Engagement Info",     "scope, dates, team, RoE, history"),
    ("4",  C.CYAN,    "Findings Manager",    "add / edit / delete / evidence"),
    ("5",  C.CYAN,    "CVSS 3.1 Calculator", "base / temporal / environmental"),
    ("6",  C.CYAN,    "Import Findings",     "JSON / CSV / Nessus / Nmap CSV"),
    ("7",  C.MAGENTA, "Executive Summary",   "narrative, distribution, risk matrix"),
    ("8",  C.MAGENTA, "Scoring Dashboard",   "counts, SLA timeline, trend diff"),
    ("9",  C.MAGENTA, "Render / Export",     "MD / HTML / TXT / JSON / CSV"),
    ("10", C.BLUE,    "Redaction",           "client-safe export & sandbox"),
    ("S",  C.YELLOW,  "Settings",            "SLA, redaction, save dir ..."),
    ("A",  C.YELLOW,  "About",               "version & info"),
    ("X",  C.RED,     "Exit",                ""),
]

_DISPATCH = {
    "1":  module_new_project,
    "2":  module_open_project,
    "3":  module_project_info,
    "4":  module_findings,
    "5":  module_cvss,
    "6":  module_import,
    "7":  module_summary,
    "8":  module_dashboard,
    "9":  module_export,
    "10": module_redaction,
    "S":  module_settings,
    "A":  module_about,
}

def main_menu() -> None:
    while True:
        clear(); banner()
        print(project_line())
        print()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if _NO_COLOR else 23}}{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        try:
            choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            print(); return
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            except Exception as e:      # keep the menu alive whatever happens
                err(f"Unexpected error: {e}")
                if os.environ.get("OREPORT_DEBUG"):
                    traceback.print_exc()
            pause()
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
