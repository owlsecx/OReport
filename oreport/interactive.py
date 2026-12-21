

from __future__ import annotations
from .deps import Any, Dict, List, Optional, Path, csv, datetime, json
from .analytics import executive_summary, finding_stats, risk_matrix, severity_distribution
from .config import CONFIG, _APP_DIR, _CONFIG_FILE, _DEFAULT_CONFIG, save_config
from .constants import __author__, __edition__, __version__, __website__
from .cvss import CVSSError, _SEV_COLOR, _SEV_ORDER, cvss_build_interactive, cvss_calculate, norm_severity, render_cvss, sev_label
from .cwe import CWE_DB, cwe_name, norm_cwe
from .evidence import hash_evidence, verify_evidence
from .importer import import_findings, merge_imported
from .model import _ENGAGEMENT_TYPES, _IMPACTS, _LIKELIHOODS, _METHODOLOGIES, _STATUSES, _derive_impact, _derive_likelihood, find_finding, list_projects, load_project, log_event, new_project, next_finding_id, normalize_finding, project_dir, project_path_for, save_project, slugify, sort_findings
from .redaction import Redactor
from .render import _FORMATS, _cvss_cell, default_filename, render
from .save import _write_file, offer_clipboard, offer_save
from .session import _STATE, current_project, persist, set_active
from .sla import remediation_plan, sla_days
from .trends import diff_projects, render_diff
from .ui import C, ask, ask_list, ask_multiline, color, confirm, err, hint, info, menu_choice, ok, pause, print_header, section, split_list, stamp, table, today, warn, wrap_print

# ═══════════════════════════════════════════════════════════════
# MODULE — PROJECTS / ENGAGEMENT METADATA
# ═══════════════════════════════════════════════════════════════

def _pick(label: str, options: List[str], default: str) -> str:
    print(color(f"  │ {label}: ", C.DIM) + color(" · ".join(
        f"{i}={o}" for i, o in enumerate(options, 1)), C.DIM))
    raw = ask(label + " (number or text)", default)
    if raw.isdigit() and 1 <= int(raw) <= len(options):
        return options[int(raw) - 1]
    return raw

def _valid_date(s: str, default: str) -> str:
    try:
        return datetime.strptime(s.strip(), "%Y-%m-%d").date().isoformat()
    except ValueError:
        if s.strip():
            warn(f"Invalid date '{s}' — using {default}.")
        return default

def edit_metadata(proj: Dict[str, Any]) -> None:
    section("Engagement Metadata")
    proj["name"] = ask("Project name", proj.get("name", "")) or proj.get("name", "Untitled")
    proj["client"] = ask("Client", proj.get("client", ""))
    proj["engagement_type"] = _pick("Engagement type", _ENGAGEMENT_TYPES,
                                    proj.get("engagement_type", "Web Application"))
    proj["scope_in"] = ask_list("In-scope assets", proj.get("scope_in"))
    proj["scope_out"] = ask_list("Out-of-scope assets", proj.get("scope_out"))
    proj["start_date"] = _valid_date(ask("Start date (YYYY-MM-DD)", proj.get("start_date", today())),
                                     proj.get("start_date", today()))
    proj["end_date"] = _valid_date(ask("End date (YYYY-MM-DD)", proj.get("end_date", today())),
                                   proj.get("end_date", today()))
    if proj["end_date"] < proj["start_date"]:
        warn("End date precedes start date — swapping.")
        proj["start_date"], proj["end_date"] = proj["end_date"], proj["start_date"]
    proj["report_date"] = _valid_date(ask("Report date", proj.get("report_date", today())),
                                      proj.get("report_date", today()))
    info("Methodologies: " + ", ".join(_METHODOLOGIES))
    proj["methodology"] = ask_list("Methodology", proj.get("methodology"))
    proj["team"] = ask_list("Team members", proj.get("team"))
    proj["contact"] = ask("Client point of contact", proj.get("contact", ""))
    proj["classification"] = ask("Classification", proj.get("classification", "CONFIDENTIAL"))
    proj["version"] = ask("Report version", proj.get("version", "1.0"))
    proj["rules_of_engagement"] = ask_multiline("Rules of engagement",
                                                proj.get("rules_of_engagement", ""))
    log_event(proj, "metadata updated")

def module_new_project() -> None:
    print_header("New Engagement / Project")
    name = ask("Project name")
    if not name:
        err("A project name is required."); return
    path = project_path_for(name)
    if path.exists() and not confirm(f"{path.name} exists. Overwrite?", False):
        info("Cancelled."); return
    proj = new_project(name, ask("Client"))
    proj["_path"] = str(path)
    if confirm("Fill in full engagement metadata now?", True):
        edit_metadata(proj)
        proj["_path"] = str(path)
    if save_project(proj):
        set_active(proj)
        ok(f"Project '{proj['name']}' created and activated.")
        hint(f"File: {proj['_path']}")

def module_open_project() -> None:
    print_header("Open Project")
    items = list_projects()
    if not items:
        warn(f"No projects in {project_dir()}.")
        p = ask("Path to a project JSON (blank to cancel)")
        if p:
            proj = load_project(p)
            if proj:
                set_active(proj); ok(f"Opened '{proj['name']}'.")
        return
    rows = []
    for i, (p, d) in enumerate(items, 1):
        fs = d.get("findings", [])
        rows.append([str(i), d.get("name", p.stem), d.get("client", ""), str(len(fs)),
                     str(d.get("updated", ""))[:16], p.name])
    table(["#", "Project", "Client", "Findings", "Updated", "File"], rows)
    print()
    ch = ask("Open # (or path)")
    if not ch:
        return
    target = str(items[int(ch) - 1][0]) if ch.isdigit() and 1 <= int(ch) <= len(items) else ch
    proj = load_project(target)
    if proj:
        set_active(proj)
        ok(f"Opened '{proj['name']}' ({len(proj['findings'])} findings).")

def module_project_info() -> None:
    proj = current_project()
    if not proj:
        return
    print_header(f"Engagement — {proj['name']}")
    show_metadata(proj)
    print()
    sub = menu_choice({"E": "Edit metadata", "H": "Show history", "D": "Delete project file",
                       "B": "Back"}, "Action")
    if sub == "E":
        edit_metadata(proj); persist(proj)
    elif sub == "H":
        section("History")
        for h in proj.get("history", [])[-30:]:
            print(f"  │ {color(h.get('at', ''), C.DIM)}  {h.get('event', '')}")
    elif sub == "D":
        p = Path(proj.get("_path", ""))
        if p.is_file() and confirm(f"Permanently delete {p}?", False):
            try:
                p.unlink()
                _STATE["project"] = None
                CONFIG["active_project"] = ""
                save_config(CONFIG)
                ok("Project deleted.")
            except OSError as e:
                err(f"Delete failed: {e}")

def show_metadata(proj: Dict[str, Any]) -> None:
    section("Overview")
    for k, label in (("client", "Client"), ("engagement_type", "Type"),
                     ("start_date", "Start"), ("end_date", "End"),
                     ("report_date", "Report date"), ("version", "Version"),
                     ("classification", "Classification"), ("contact", "Contact")):
        print(f"  │ {label:<15}: {color(proj.get(k) or '—', C.WHITE)}")
    print(f"  │ {'Methodology':<15}: {', '.join(proj.get('methodology') or []) or '—'}")
    print(f"  │ {'Team':<15}: {', '.join(proj.get('team') or []) or '—'}")
    section("Scope")
    for s in proj.get("scope_in") or []:
        print(f"  │ {color('[+]', C.GREEN)} {s}")
    for s in proj.get("scope_out") or []:
        print(f"  │ {color('[-]', C.RED)} {s}")
    section("Rules of Engagement")
    wrap_print(proj.get("rules_of_engagement") or "—")

# ═══════════════════════════════════════════════════════════════
# MODULE — FINDINGS MANAGER
# ═══════════════════════════════════════════════════════════════

def list_findings_table(proj: Dict[str, Any]) -> List[Dict[str, Any]]:
    fs = sort_findings(proj.get("findings", []))
    if not fs:
        info("No findings yet.")
        return fs
    rows = []
    for i, f in enumerate(fs, 1):
        rows.append([str(i), f["id"], sev_label(f["severity"]), _cvss_cell(f) or "—",
                     f.get("cwe") or "—", f["title"], f.get("status", "Open"),
                     str(len(f.get("affected_assets", [])))])
    table(["#", "ID", "Severity", "CVSS", "CWE", "Title", "Status", "Assets"], rows, 44)
    return fs

def show_finding(f: Dict[str, Any]) -> None:
    section(f"{f['id']} — {f['title']}")
    print(f"  │ Severity   : {sev_label(f['severity'])}  CVSS {_cvss_cell(f) or '—'}")
    if f.get("cvss_vector"):
        print(f"  │ Vector     : {color(f['cvss_vector'], C.CYAN)}")
    if f.get("cwe"):
        print(f"  │ CWE        : {f['cwe']} {color(cwe_name(f['cwe']), C.DIM)}")
    print(f"  │ Likelihood : {f.get('likelihood')}   Impact: {f.get('impact_rating')}")
    print(f"  │ Status     : {f.get('status')}   Owner: {f.get('owner') or '—'}")
    if f.get("affected_assets"):
        print(f"  │ Assets     : {', '.join(f['affected_assets'])}")
    for label, key in (("Description", "description"), ("Impact", "impact"),
                       ("Remediation", "remediation"), ("Notes", "notes")):
        if f.get(key):
            print(f"  │ {color(label, C.YELLOW)}:")
            wrap_print(f[key], 6, C.WHITE)
    for r in f.get("references", []):
        print(f"  │ ref: {color(r, C.BLUE)}")
    for ev, state in verify_evidence(f):
        clr = C.GREEN if state == "OK" else C.RED
        print(f"  │ evidence: {ev.get('name')}  {color(state, clr)}  "
              f"{color((ev.get('sha256') or '')[:16] + '…', C.DIM)}")

def _ask_severity_block(f: Dict[str, Any]) -> None:
    vec = ask("CVSS 3.1 vector ('b' = builder, blank = manual severity)", f.get("cvss_vector", ""))
    if vec.lower() == "b":
        vec = cvss_build_interactive() or ""
    if vec:
        try:
            res = cvss_calculate(vec)
            f["cvss_vector"] = res["vector"]
            f["cvss_score"] = res["final_score"]
            f["severity"] = "Info" if res["severity"] == "None" else res["severity"]
            ok(f"CVSS {res['final_score']} → {f['severity']}")
            return
        except CVSSError as e:
            err(f"Invalid vector: {e}")
    f["cvss_vector"] = ""
    f["cvss_score"] = None
    f["severity"] = norm_severity(_pick("Severity", _SEV_ORDER, f.get("severity") or "Medium"))

def finding_wizard(proj: Dict[str, Any], f: Optional[Dict[str, Any]] = None) -> Optional[Dict[str, Any]]:
    edit = f is not None
    f = dict(f) if f else {"id": next_finding_id(proj), "status": "Open"}
    section("Edit finding" if edit else "New finding")
    title = ask("Title", f.get("title", ""))
    if not title:
        err("Title is required."); return None
    f["title"] = title
    _ask_severity_block(f)
    cwe = ask("CWE (e.g. 79 or CWE-89, '?' to list)", f.get("cwe", ""))
    if cwe == "?":
        for k, v in sorted(CWE_DB.items(), key=lambda x: int(x[0][4:])):
            print(f"  │ {k:<9} {color(v, C.DIM)}")
        cwe = ask("CWE", f.get("cwe", ""))
    f["cwe"] = norm_cwe(cwe)
    if f["cwe"] and cwe_name(f["cwe"]):
        hint(f"{f['cwe']}: {cwe_name(f['cwe'])}")
    f["affected_assets"] = ask_list("Affected assets", f.get("affected_assets"))
    f["category"] = ask("Category", f.get("category", ""))
    f["description"] = ask_multiline("Description", f.get("description", ""))
    f["impact"] = ask_multiline("Impact", f.get("impact", ""))
    f["remediation"] = ask_multiline("Remediation", f.get("remediation", ""))
    f["references"] = ask_list("References (URLs, CVEs)", f.get("references"))
    f["status"] = _pick("Status", _STATUSES, f.get("status", "Open"))
    f["owner"] = ask("Remediation owner", f.get("owner", ""))
    li = ask(f"Likelihood override ({'/'.join(_LIKELIHOODS)}, blank = auto)", "")
    im = ask(f"Impact override ({'/'.join(_IMPACTS)}, blank = auto)", "")
    f["likelihood"] = li.title() if li.title() in _LIKELIHOODS else None
    f["impact_rating"] = im.title() if im.title() in _IMPACTS else None
    evs = list(f.get("evidence", []))
    while True:
        p = ask("Evidence file path (blank to finish)")
        if not p:
            break
        rec = hash_evidence(p)
        if rec["status"] == "ok":
            evs.append(rec); ok(f"sha256 {rec['sha256'][:24]}…  ({rec['size']:,} bytes)")
        else:
            warn(f"Evidence {rec['status']}: {rec['path']}")
            if confirm("Record it anyway?", False):
                evs.append(rec)
    f["evidence"] = evs
    f["updated"] = stamp()
    return normalize_finding(f, proj)

def module_findings() -> None:
    proj = current_project()
    if not proj:
        return
    while True:
        print_header(f"Findings Manager — {proj['name']}")
        list_findings_table(proj)
        print()
        ch = menu_choice({"A": "Add finding", "V": "View finding", "E": "Edit finding",
                          "D": "Delete finding", "C": "Clone finding",
                          "S": "Set status (bulk)", "H": "Re-verify evidence hashes",
                          "B": "Back"}, "Action")
        if ch in (None, "B"):
            return
        if ch == "A":
            f = finding_wizard(proj)
            if f:
                proj["findings"].append(f)
                log_event(proj, f"finding {f['id']} added")
                persist(proj); ok(f"Added {f['id']}.")
        elif ch in ("V", "E", "D", "C"):
            f = find_finding(proj, ask("Finding # or ID"))
            if not f:
                err("Finding not found."); continue
            if ch == "V":
                show_finding(f); pause()
            elif ch == "E":
                nf = finding_wizard(proj, f)
                if nf:
                    nf["id"], nf["created"] = f["id"], f.get("created")
                    proj["findings"][proj["findings"].index(f)] = nf
                    log_event(proj, f"finding {f['id']} edited"); persist(proj)
            elif ch == "D":
                if confirm(f"Delete {f['id']} '{f['title']}'?", False):
                    proj["findings"].remove(f)
                    log_event(proj, f"finding {f['id']} deleted"); persist(proj)
                    ok("Deleted.")
            elif ch == "C":
                nf = json.loads(json.dumps(f))
                nf["id"] = next_finding_id(proj)
                nf["title"] += " (copy)"
                nf["created"] = nf["updated"] = stamp()
                proj["findings"].append(nf)
                log_event(proj, f"finding {f['id']} cloned to {nf['id']}"); persist(proj)
                ok(f"Cloned as {nf['id']}.")
        elif ch == "S":
            keys = split_list(ask("Finding #/IDs (comma-separated, 'all')"))
            st = _pick("New status", _STATUSES, "Remediated")
            if st not in _STATUSES:
                err("Unknown status."); continue
            targets = proj["findings"] if keys == ["all"] else \
                [x for x in (find_finding(proj, k) for k in keys) if x]
            for t in targets:
                t["status"], t["updated"] = st, stamp()
            log_event(proj, f"{len(targets)} finding(s) set to {st}"); persist(proj)
            ok(f"Updated {len(targets)} finding(s).")
        elif ch == "H":
            bad = 0
            for f in proj["findings"]:
                for ev, state in verify_evidence(f):
                    clr = C.GREEN if state == "OK" else C.RED
                    bad += state != "OK"
                    print(f"  │ {f['id']:<9} {ev.get('name', ''):<32} {color(state, clr)}")
            (warn if bad else ok)(f"{bad} evidence item(s) not verified." if bad
                                  else "All evidence hashes verified.")
            pause()

# ═══════════════════════════════════════════════════════════════
# MODULE — CVSS CALCULATOR
# ═══════════════════════════════════════════════════════════════

_CVSS_EXAMPLES = [
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "Unauthenticated RCE"),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", "Reflected XSS"),
    ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", "IDOR data exposure"),
    ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N", "Weak TLS configuration"),
]

def module_cvss() -> None:
    print_header("CVSS 3.1 Calculator")
    info("Paste a vector, type 'b' for the guided builder, or 'e' for examples.")
    v = ask("Vector")
    if v.lower() == "e":
        for vec, label in _CVSS_EXAMPLES:
            r = cvss_calculate(vec)
            print(f"  │ {r['base_score']:>4}  {sev_label(r['severity'])} {label:<24} "
                  f"{color(vec, C.DIM)}")
        v = ask("Vector")
    if v.lower() == "b":
        v = cvss_build_interactive() or ""
    if not v:
        return
    try:
        res = cvss_calculate(v)
    except CVSSError as e:
        err(f"Invalid vector: {e}")
        hint("Format: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        return
    render_cvss(res)
    proj = current_project(required=False)
    if proj and proj.get("findings") and confirm("Apply this vector to a finding?", False):
        f = find_finding(proj, ask("Finding # or ID"))
        if f:
            f["cvss_vector"], f["cvss_score"] = res["vector"], res["final_score"]
            f["severity"] = "Info" if res["severity"] == "None" else res["severity"]
            f["likelihood"], f["impact_rating"] = _derive_likelihood(f), _derive_impact(f)
            f["updated"] = stamp()
            log_event(proj, f"CVSS applied to {f['id']}"); persist(proj)
        else:
            err("Finding not found.")
    offer_clipboard(f"{res['vector']} ({res['final_score']} {res['severity']})", "vector")

# ═══════════════════════════════════════════════════════════════
# MODULE — IMPORT
# ═══════════════════════════════════════════════════════════════

def module_import() -> None:
    proj = current_project()
    if not proj:
        return
    print_header("Import Findings")
    info("Accepted: OReport/generic JSON, generic CSV, Nessus-style CSV, Nmap-style CSV.")
    path = ask("File path")
    if not path:
        return
    try:
        raws, flav = import_findings(path)
    except FileNotFoundError as e:
        err(str(e)); return
    except (ValueError, OSError, csv.Error, UnicodeDecodeError) as e:
        err(f"Import failed: {e}"); return
    ok(f"Parsed {len(raws)} record(s) as {flav.upper()}.")
    if not raws:
        return
    preview = [normalize_finding(r) for r in raws[:10]]
    table(["Severity", "Title", "Assets"],
          [[sev_label(f["severity"]), f["title"], str(len(f["affected_assets"]))] for f in preview])
    if len(raws) > 10:
        info(f"… and {len(raws) - 10} more")
    if not confirm("Import into the active project?", True):
        return
    added, merged = merge_imported(proj, raws, dedupe=confirm("Merge duplicates by title?", True))
    persist(proj)
    ok(f"{added} added, {merged} merged.")

# ═══════════════════════════════════════════════════════════════
# MODULE — EXECUTIVE SUMMARY & TEMPLATES
# ═══════════════════════════════════════════════════════════════

def module_summary() -> None:
    proj = current_project()
    if not proj:
        return
    print_header("Executive Summary & Risk Overview")
    summ = executive_summary(proj)
    section("Executive Summary")
    for p in summ.split("\n\n"):
        wrap_print(p, 4, C.WHITE)
        print()
    section("Severity Distribution")
    for ln in severity_distribution(proj):
        print("  │ " + ln)
    section("Risk Matrix (open findings)")
    for ln in risk_matrix(proj):
        print("  │ " + ln)
    offer_clipboard(summ, "executive summary")
    if confirm("Save summary as text?", False):
        offer_save(summ + "\n", f"oreport-summary-{slugify(proj['name'])}.txt", ask_first=False)

# ═══════════════════════════════════════════════════════════════
# MODULE — SCORING DASHBOARD
# ═══════════════════════════════════════════════════════════════

def module_dashboard() -> None:
    proj = current_project()
    if not proj:
        return
    print_header(f"Scoring Dashboard — {proj['name']}")
    st = finding_stats(proj)
    section("Counts")
    print("  │ " + "   ".join(f"{sev_label(s)}{st['counts'][s]:>3}" for s in _SEV_ORDER))
    print(f"  │ Total {st['total']}   Open {st['open']}   Assets {st['asset_count']}   "
          f"Avg CVSS {st['avg_cvss'] or '—'}   Max {st['max_cvss'] or '—'}   "
          f"Risk points {st['risk_points']}")
    lvl = st["posture"]["level"]
    print(f"  │ Posture: {color(lvl, _SEV_COLOR.get({'Poor': 'High', 'Fair': 'Medium', 'Good': 'Low', 'Strong': 'Info'}.get(lvl, lvl), C.WHITE))}")
    section("Status")
    print("  │ " + "  ".join(f"{k}: {v}" for k, v in st["status"].items() if v) or "  │ —")
    if st["top_cwes"]:
        section("Top CWEs")
        for k, v in st["top_cwes"]:
            print(f"  │ {k:<9} {v:>3}  {color(cwe_name(k), C.DIM)}")
    if st["top_assets"]:
        section("Most affected assets")
        for a, n in st["top_assets"][:6]:
            print(f"  │ {n:>3}  {a}")
    section("SLA / Remediation Timeline")
    plan = remediation_plan(proj)
    if plan:
        rows = []
        for p in plan:
            left = color(f"{p['days_left']}d OVERDUE", C.RED) if p["overdue"] \
                else color(f"{p['days_left']}d", C.GREEN if p['days_left'] > 14 else C.ORANGE)
            rows.append([p["id"], sev_label(p["severity"]), p["title"], p["due"], left, p["phase"]])
        table(["ID", "Severity", "Title", "Due", "Left", "Phase"], rows, 38)
    else:
        ok("Nothing open — all findings closed or accepted.")
    print()
    if confirm("Compare against a previous report (trend diff)?", False):
        items = list_projects()
        for i, (p, d) in enumerate(items, 1):
            print(f"  │ [{i}] {d.get('name')}  {color(p.name, C.DIM)}")
        ch = ask("Previous project # or path")
        tgt = str(items[int(ch) - 1][0]) if ch.isdigit() and 1 <= int(ch) <= len(items) else ch
        old = load_project(tgt) if tgt else None
        if old:
            render_diff(diff_projects(old, proj))

# ═══════════════════════════════════════════════════════════════
# MODULE — RENDER / EXPORT
# ═══════════════════════════════════════════════════════════════

def module_export(redacted: bool = False) -> None:
    proj = current_project()
    if not proj:
        return
    print_header("Client-Safe Redacted Export" if redacted else "Render / Export Report")
    if redacted:
        info("IPs: {}  E-mails: {}  Secrets: {}  Hostnames: {}".format(
            *("on" if CONFIG.get(k) else "off" for k in
              ("redact_ips", "redact_emails", "redact_secrets", "redact_hosts"))))
    opts = {"1": "Markdown (.md)", "2": "HTML — self-contained (.html)", "3": "Plain text (.txt)",
            "4": "JSON (.json)", "5": "CSV findings register (.csv)", "6": "ALL formats"}
    ch = menu_choice(opts, "Format")
    if not ch:
        return
    fmts = {"1": ["md"], "2": ["html"], "3": ["txt"], "4": ["json"], "5": ["csv"],
            "6": list(_FORMATS)}[ch]
    if len(fmts) > 1:
        d = Path(ask("Output directory", CONFIG.get("save_dir", str(_APP_DIR)))).expanduser()
        for fm in fmts:
            try:
                data, r = render(proj, fm, redacted)
            except Exception as e:      # renderer bug must never crash the menu
                err(f"{fm}: render failed: {e}"); continue
            _write_file(d / default_filename(proj, fm, redacted), data)
        if redacted and r:
            info(f"Redactions: {r.summary()}")
        return
    try:
        data, r = render(proj, fmts[0], redacted)
    except Exception as e:
        err(f"Render failed: {e}"); return
    if redacted and r:
        info(f"Redactions: {r.summary()}")
    if fmts[0] in ("md", "txt") and confirm("Preview first 40 lines?", False):
        for ln in data.splitlines()[:40]:
            print(color("  │ ", C.DIM) + ln)
    offer_save(data, default_filename(proj, fmts[0], redacted), ask_first=False)

def module_redact_text() -> None:
    print_header("Redaction Sandbox")
    info("Test the redaction engine on arbitrary text.")
    txt = ask_multiline("Text to redact")
    if not txt:
        return
    r = Redactor(ips=CONFIG.get("redact_ips", True), emails=CONFIG.get("redact_emails", True),
                 secrets=CONFIG.get("redact_secrets", True), hosts=CONFIG.get("redact_hosts", False))
    out = r.text(txt)
    section("Redacted")
    for ln in out.splitlines():
        print("  │ " + ln)
    info(f"Matches: {r.summary()}")
    offer_clipboard(out, "redacted text")

def module_redaction() -> None:
    ch = menu_choice({"1": "Export client-safe report", "2": "Redaction sandbox (test text)",
                      "B": "Back"}, "Redaction")
    if ch == "1":
        module_export(redacted=True)
    elif ch == "2":
        module_redact_text()

# ═══════════════════════════════════════════════════════════════
# MODULE — SETTINGS / ABOUT
# ═══════════════════════════════════════════════════════════════

def module_settings() -> None:
    print_header("Settings")
    keys = list(_DEFAULT_CONFIG)
    for i, k in enumerate(keys, 1):
        print(f"  {color(f'[{i:>2}]', C.GREEN)} {k:<16} = {color(str(CONFIG.get(k)), C.CYAN)}")
    print()
    ch = ask("Setting # to change (R = reset, blank = back)")
    if not ch:
        return
    if ch.upper() == "R":
        if confirm("Reset all settings to defaults?", False):
            CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG); save_config(CONFIG)
            ok("Defaults restored.")
        return
    if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
        err("Invalid choice."); return
    k = keys[int(ch) - 1]
    cur = CONFIG.get(k)
    raw = ask(f"New value for {k}", str(cur))
    try:
        if isinstance(_DEFAULT_CONFIG[k], bool):
            val: Any = raw.strip().lower() in ("1", "true", "yes", "y", "on")
        elif isinstance(_DEFAULT_CONFIG[k], int):
            val = int(raw)
            if val < 0:
                raise ValueError("must be ≥ 0")
        else:
            val = raw
        if k == "default_format" and val not in _FORMATS:
            raise ValueError(f"choose one of {', '.join(_FORMATS)}")
        if k == "html_theme" and val not in ("dark", "light"):
            raise ValueError("dark or light")
    except ValueError as e:
        err(f"Invalid value: {e}"); return
    CONFIG[k] = val
    if save_config(CONFIG):
        ok(f"{k} = {val}")

def module_about() -> None:
    print_header("About OReport")
    print()
    info(f"Version  : {__version__} — {__edition__}")
    info(f"Author   : {__author__}")
    info(f"Website  : {__website__}")
    info(f"Config   : {_CONFIG_FILE}")
    info(f"Projects : {project_dir()}")
    section("What OReport does")
    wrap_print("OReport turns structured penetration-test findings into professional, "
               "client-ready deliverables: CVSS 3.1 scoring, executive summaries, risk "
               "matrices, remediation timelines and exports to Markdown, self-contained "
               "HTML, TXT, JSON and CSV. Evidence files are hashed (SHA-256) for chain of "
               "custody, never embedded. A redaction engine produces client-safe variants.")
    section("Severity SLA (days)")
    for s in _SEV_ORDER:
        print(f"  │ {sev_label(s)} {sla_days(s):>4}")
    hint("Report only on systems you are authorised to test.")
