

from __future__ import annotations
from .deps import List, Optional, Path, Tuple, subprocess, sys
from .config import CONFIG, _APP_DIR
from .ui import C, ask, color, confirm, err, info, ok, warn

# ═══════════════════════════════════════════════════════════════
# SAVE / CLIPBOARD
# ═══════════════════════════════════════════════════════════════

def offer_save(result: str, default_name: str, ask_first: bool = True) -> Optional[Path]:
    """Ask user where to save the result with full path control."""
    print()
    if ask_first and not confirm("Save to file?", False):
        return None
    print()
    print(color("  ┌─ Save Location", C.YELLOW + C.BOLD))
    _sd   = CONFIG.get("save_dir", str(_APP_DIR))
    _cwd  = str(Path.cwd())
    _home = str(Path.home())
    print(f"  {color('[1]', C.GREEN)} {color('Default directory', C.WHITE)}  "
          + color(f"({_sd})", C.DIM))
    print(f"  {color('[2]', C.GREEN)} {color('Current directory', C.WHITE)}  "
          + color(f"({_cwd})", C.DIM))
    print(f"  {color('[3]', C.GREEN)} {color('Home directory', C.WHITE)}     "
          + color(f"({_home})", C.DIM))
    print(f"  {color('[4]', C.GREEN)} {color('Custom path', C.WHITE)}        "
          + color("(enter full path)", C.DIM))
    print()
    loc_ch = ask("Choose location", "1")
    if loc_ch == "1":
        base_dir = Path(_sd).expanduser()
    elif loc_ch == "2":
        base_dir = Path.cwd()
    elif loc_ch == "3":
        base_dir = Path.home()
    elif loc_ch == "4":
        custom = ask("Full save path (file or directory)").strip("'\"")
        if not custom:
            err("No path entered."); return None
        custom_p = Path(custom).expanduser()
        if custom_p.suffix and not custom_p.is_dir():
            return custom_p if _write_file(custom_p, result) else None
        base_dir = custom_p
    else:
        warn("Invalid choice — using default directory.")
        base_dir = Path(_sd).expanduser()
    fname = ask("Filename", default_name)
    target = base_dir / fname
    if target.exists() and not confirm(f"File exists: {target}. Overwrite?", False):
        info("Save cancelled.")
        return None
    return target if _write_file(target, result) else None

def _write_file(target: Path, result: str) -> bool:
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(str(result), encoding="utf-8")
        ok(f"Saved → {color(str(target.resolve()), C.CYAN)}")
        info(f"Size: {target.stat().st_size:,} bytes")
        return True
    except PermissionError:
        err(f"Permission denied: {target}")
    except OSError as e:
        err(f"OS error saving file: {e}")
    return False

def copy_clipboard(text: str) -> Tuple[bool, str]:
    cmds: List[List[str]] = []
    if sys.platform == "darwin":
        cmds = [["pbcopy"]]
    elif sys.platform == "win32":
        cmds = [["clip"]]
    else:
        cmds = [["xclip", "-selection", "clipboard"], ["xsel", "--clipboard", "--input"],
                ["wl-copy"]]
    last = "no clipboard utility found (install xclip, xsel or wl-clipboard)"
    for cmd in cmds:
        try:
            data = text.encode("utf-16-le") if cmd == ["clip"] else text.encode()
            subprocess.run(cmd, input=data, check=True, capture_output=True, timeout=5)
            return True, cmd[0]
        except FileNotFoundError:
            continue
        except subprocess.TimeoutExpired:
            last = f"{cmd[0]} timed out"
        except subprocess.CalledProcessError as e:
            last = f"{cmd[0]} failed ({e.returncode})"
        except OSError as e:
            last = str(e)
    return False, last

def offer_clipboard(result: str, label: str = "text") -> None:
    if not CONFIG.get("clipboard", True):
        return
    if not confirm(f"Copy {label} to clipboard?", False):
        return
    good, how = copy_clipboard(result)
    if good:
        ok(f"Copied to clipboard ({how}).")
    else:
        err(f"Clipboard unavailable: {how}")
