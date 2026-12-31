

from __future__ import annotations
from .deps import Any, Dict, List, Optional, Path, argparse, csv, datetime, json, os, sys
from .analytics import executive_summary, finding_stats, risk_matrix, severity_distribution
from .config import CONFIG, _APP_DIR, save_config
from .constants import __author__, __edition__, __version__, __website__
from .cvss import CVSSError, cvss_calculate, known_severity, render_cvss
from .evidence import hash_evidence
from .importer import import_findings, merge_imported
from .model import find_finding, list_projects, load_project, log_event, new_project, normalize_finding, project_dir, project_path_for, save_project, sort_findings
from .render import _FORMATS, _cvss_cell, default_filename, render
from .save import copy_clipboard
from .sla import remediation_plan
from .trends import diff_projects, render_diff
from .ui import today

# ═══════════════════════════════════════════════════════════════
# CLI
# ═══════════════════════════════════════════════════════════════

_EPILOG = f"""examples:
  OReport --new-project "ACME Q4 Web" --client "ACME Corp" --scope-in app.acme.com,api.acme.com
  OReport -p "ACME Q4 Web" --add-finding "SQL injection in /search" \\
          --vector CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N --cwe 89 \\
          --assets https://app.acme.com/search --evidence ./sqlmap.log
  OReport -p "ACME Q4 Web" --import nessus_export.csv
  OReport -p "ACME Q4 Web" --render md,html,json -o ./out/
  OReport -p "ACME Q4 Web" --render html --redact -o client-safe.html
  OReport --cvss "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"
  OReport -p "ACME Q4 Web" --diff "ACME Q3 Web"

{__website__} — {__author__}"""

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="OReport",
        description="OReport — Pentest Report & Findings Generator (CVSS 3.1, MD/HTML/TXT/JSON/CSV)",
        formatter_class=argparse.RawDescriptionHelpFormatter, epilog=_EPILOG)
    p.add_argument("--version", action="version",
                   version=f"OReport {__version__} — {__edition__} ({__website__})")
    g = p.add_argument_group("project")
    g.add_argument("-p", "--project", metavar="NAME|PATH", help="project to operate on (default: active)")
    g.add_argument("--new-project", metavar="NAME", help="create a new project and make it active")
    g.add_argument("--client", help="client name (with --new-project)")
    g.add_argument("--type", dest="etype", help="engagement type")
    g.add_argument("--scope-in", help="comma-separated in-scope assets")
    g.add_argument("--scope-out", help="comma-separated out-of-scope assets")
    g.add_argument("--start", help="start date YYYY-MM-DD")
    g.add_argument("--end", help="end date YYYY-MM-DD")
    g.add_argument("--methodology", help="comma-separated methodologies")
    g.add_argument("--team", help="comma-separated team members")
    g.add_argument("--list-projects", action="store_true", help="list saved projects")
    f = p.add_argument_group("findings")
    f.add_argument("--add-finding", metavar="TITLE", help="add a finding with the options below")
    f.add_argument("--severity", help="Critical|High|Medium|Low|Info (if no vector)")
    f.add_argument("--vector", help="CVSS 3.1 vector for the finding")
    f.add_argument("--cwe", help="CWE id, e.g. 79")
    f.add_argument("--assets", help="comma-separated affected assets")
    f.add_argument("--description", default="")
    f.add_argument("--impact", default="")
    f.add_argument("--remediation", default="")
    f.add_argument("--references", help="comma-separated references")
    f.add_argument("--evidence", action="append", default=[], metavar="FILE",
                   help="evidence file to hash (repeatable)")
    f.add_argument("--status", default="Open")
    f.add_argument("--delete-finding", metavar="ID", help="delete a finding by ID")
    f.add_argument("--list", action="store_true", help="list findings of the project")
    f.add_argument("--import", dest="import_file", metavar="FILE",
                   help="import findings from JSON/CSV/Nessus CSV/Nmap CSV")
    f.add_argument("--no-dedupe", action="store_true", help="do not merge duplicate titles on import")
    r = p.add_argument_group("reporting")
    r.add_argument("--render", metavar="FMT", help="md|html|json|txt|csv (comma list or 'all')")
    r.add_argument("-o", "--output", metavar="PATH", help="output file or directory ('-' = stdout)")
    r.add_argument("--redact", action="store_true", help="client-safe redacted variant")
    r.add_argument("--summary", action="store_true", help="print executive summary")
    r.add_argument("--copy", action="store_true", help="copy executive summary to clipboard")
    r.add_argument("--dashboard", action="store_true", help="print counts, posture and SLA plan")
    r.add_argument("--diff", metavar="OLD", help="trend diff vs a previous project")
    c = p.add_argument_group("cvss")
    c.add_argument("--cvss", metavar="VECTOR", help="compute CVSS 3.1 scores for a vector")
    c.add_argument("--json", action="store_true", help="JSON output for --cvss / --dashboard")
    return p

def _cli_project(args: argparse.Namespace) -> Optional[Dict[str, Any]]:
    ref = args.project or CONFIG.get("active_project")
    if not ref:
        print("[ERROR] no project selected — use -p NAME or --new-project NAME", file=sys.stderr)
        return None
    proj = load_project(ref, quiet=True)
    if not proj:
        print(f"[ERROR] cannot load project '{ref}' ({project_path_for(ref)})", file=sys.stderr)
    return proj

def _date_or_err(s: Optional[str], label: str) -> str:
    if not s:
        return today()
    try:
        return datetime.strptime(s, "%Y-%m-%d").date().isoformat()
    except ValueError:
        raise ValueError(f"{label} must be YYYY-MM-DD (got '{s}')")

def _cli_write(data: str, out: Optional[str], default_name: str, multi: bool) -> int:
    if out == "-":
        sys.stdout.write(data); return 0
    if out:
        op = Path(out).expanduser()
        target = op / default_name if (multi or op.is_dir() or out.endswith(("/", os.sep))
                                       or not op.suffix) else op
    else:
        target = Path(CONFIG.get("save_dir", str(_APP_DIR))).expanduser() / default_name
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(data, encoding="utf-8")
    except OSError as e:
        print(f"[ERROR] cannot write {target}: {e}", file=sys.stderr); return 1
    print(f"[+] wrote {target} ({target.stat().st_size:,} bytes)")
    return 0

def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    did = False
    rc = 0

    if args.cvss:
        did = True
        try:
            res = cvss_calculate(args.cvss)
        except CVSSError as e:
            print(f"[ERROR] invalid CVSS vector: {e}", file=sys.stderr); return 1
        if args.json:
            print(json.dumps(res, indent=2))
        else:
            render_cvss(res)
        if not any((args.new_project, args.add_finding, args.import_file, args.render,
                    args.summary, args.dashboard, args.list, args.diff)):
            return 0

    if args.list_projects:
        did = True
        items = list_projects()
        if not items:
            print(f"(no projects in {project_dir()})")
        for p, d in items:
            print(f"{d.get('name', p.stem):<34} {d.get('client', ''):<22} "
                  f"{len(d.get('findings', [])):>4} findings  {p}")

    proj: Optional[Dict[str, Any]] = None
    if args.new_project:
        did = True
        try:
            proj = new_project(args.new_project, args.client or "",
                               engagement_type=args.etype or "Web Application",
                               scope_in=args.scope_in or [], scope_out=args.scope_out or [],
                               start_date=_date_or_err(args.start, "--start"),
                               end_date=_date_or_err(args.end, "--end"),
                               methodology=args.methodology or ["OWASP WSTG", "PTES"],
                               team=args.team or [CONFIG.get("author_name") or __author__])
        except ValueError as e:
            print(f"[ERROR] {e}", file=sys.stderr); return 1
        target = project_path_for(args.project) if args.project else project_path_for(args.new_project)
        if target.exists():
            print(f"[ERROR] project already exists: {target} (delete it or pick another name)",
                  file=sys.stderr)
            return 1
        if not save_project(proj, target):
            return 1
        CONFIG["active_project"] = str(target); save_config(CONFIG)
        print(f"[+] project created: {proj['name']} → {target}")

    needs_proj = any((args.add_finding, args.import_file, args.render, args.summary, args.copy,
                      args.dashboard, args.list, args.diff, args.delete_finding))
    if needs_proj and proj is None:
        proj = _cli_project(args)
        if proj is None:
            return 1

    if proj is not None and args.add_finding:
        did = True
        if args.vector:
            try:
                cvss_calculate(args.vector)
            except CVSSError as e:
                print(f"[ERROR] invalid --vector: {e}", file=sys.stderr); return 1
        if args.severity and not known_severity(args.severity):
            print(f"[ERROR] unknown severity: {args.severity} (Critical, High, Medium, Low, Info)",
                  file=sys.stderr); return 1
        evid = []
        for e in args.evidence:
            rec = hash_evidence(e)
            if rec["status"] != "ok":
                print(f"[!] evidence {rec['status']}: {rec['path']}", file=sys.stderr)
            evid.append(rec)
        f = normalize_finding({"title": args.add_finding, "severity": args.severity or "",
                               "cvss_vector": args.vector or "", "cwe": args.cwe or "",
                               "affected_assets": args.assets or [], "description": args.description,
                               "impact": args.impact, "remediation": args.remediation,
                               "references": args.references or [], "evidence": evid,
                               "status": args.status}, proj)
        proj["findings"].append(f)
        log_event(proj, f"finding {f['id']} added (CLI)")
        if not save_project(proj):
            return 1
        print(f"[+] finding {f['id']} added: {f['title']} — {f['severity']}"
              + (f" (CVSS {f['cvss_score']})" if f.get("cvss_score") is not None else ""))

    if proj is not None and args.delete_finding:
        did = True
        f = find_finding(proj, args.delete_finding)
        if not f:
            print(f"[ERROR] finding '{args.delete_finding}' not found", file=sys.stderr); return 1
        proj["findings"].remove(f)
        log_event(proj, f"finding {f['id']} deleted (CLI)")
        save_project(proj)
        print(f"[+] deleted {f['id']}")

    if proj is not None and args.import_file:
        did = True
        try:
            raws, flav = import_findings(args.import_file)
        except (OSError, ValueError, csv.Error, UnicodeDecodeError) as e:
            print(f"[ERROR] import failed: {e}", file=sys.stderr); return 1
        added, merged = merge_imported(proj, raws, dedupe=not args.no_dedupe)
        if not save_project(proj):
            return 1
        print(f"[+] imported {flav.upper()}: {added} added, {merged} merged")

    if proj is not None and args.list:
        did = True
        for f in sort_findings(proj["findings"]):
            print(f"{f['id']:<9} {f['severity']:<9} {_cvss_cell(f) or '-':>4}  "
                  f"{f.get('status', ''):<14} {f['title']}")

    if proj is not None and (args.summary or args.copy):
        did = True
        s = executive_summary(proj)
        if args.summary:
            print(s)
        if args.copy:
            good, how = copy_clipboard(s)
            print(f"[+] summary copied ({how})" if good else f"[!] clipboard: {how}",
                  file=sys.stderr)

    if proj is not None and args.dashboard:
        did = True
        st = finding_stats(proj)
        plan = remediation_plan(proj)
        if args.json:
            print(json.dumps({"statistics": st, "remediation_plan": plan}, indent=2, default=str))
        else:
            print(f"{proj['name']} — posture {st['posture']['level']}")
            for ln in severity_distribution(proj, use_color=False):
                print("  " + ln)
            for ln in risk_matrix(proj, use_color=False):
                print("  " + ln)
            for p_ in plan:
                print(f"  {p_['due']}  {p_['severity']:<8} {p_['id']:<9} {p_['title']}")

    if proj is not None and args.diff:
        did = True
        old = load_project(args.diff, quiet=True)
        if not old:
            print(f"[ERROR] cannot load previous project '{args.diff}'", file=sys.stderr); return 1
        d = diff_projects(old, proj)
        if args.json:
            print(json.dumps(d, indent=2, default=str))
        else:
            render_diff(d)

    if proj is not None and args.render:
        did = True
        fmts = list(_FORMATS) if args.render.strip().lower() == "all" else \
            [x.strip().lower() for x in args.render.split(",") if x.strip()]
        bad = [x for x in fmts if x not in _FORMATS and x != "markdown"]
        if bad:
            print(f"[ERROR] unknown format(s): {', '.join(bad)} (use md, html, json, txt, csv)",
                  file=sys.stderr)
            return 1
        for fm in fmts:
            fm = "md" if fm == "markdown" else fm
            try:
                data, r = render(proj, fm, args.redact)
            except Exception as e:
                print(f"[ERROR] render {fm} failed: {e}", file=sys.stderr); rc = 1; continue
            rc |= _cli_write(data, args.output, default_filename(proj, fm, args.redact),
                             len(fmts) > 1)
            if r and args.output != "-":
                print(f"    redactions: {r.summary()}")

    if not did:
        parser.print_help()
    return rc
