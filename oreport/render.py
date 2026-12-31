

from __future__ import annotations
from .deps import Any, Dict, List, Optional, Tuple, csv, datetime, html, io, json, re, textwrap
from .analytics import active_findings, executive_summary, finding_stats, matrix_grid, risk_matrix, severity_distribution
from .config import CONFIG
from .constants import __edition__, __version__, __website__
from .cvss import _SEV_HEX, _SEV_ORDER
from .cwe import cwe_name
from .model import _IMPACTS, _LIKELIHOODS, slugify, sort_findings
from .redaction import Redactor, redact_project
from .sla import remediation_plan, sla_days
from .ui import stamp

# ═══════════════════════════════════════════════════════════════
# RENDERERS — MARKDOWN / HTML / TXT / JSON / CSV
# ═══════════════════════════════════════════════════════════════

_FORMATS = {"md": ".md", "html": ".html", "txt": ".txt", "json": ".json", "csv": ".csv"}

def _md_esc(s: Any) -> str:
    return str(s or "").replace("|", "\\|").replace("\n", " ")

def _report_findings(proj: Dict[str, Any]) -> List[Dict[str, Any]]:
    return sort_findings(active_findings(proj))

def _cvss_cell(f: Dict[str, Any]) -> str:
    return "" if f.get("cvss_score") is None else f"{f['cvss_score']:.1f}"

def render_markdown(proj: Dict[str, Any]) -> str:
    st = finding_stats(proj)
    fs = _report_findings(proj)
    L: List[str] = []
    L.append(f"# {proj.get('name')} — Security Assessment Report")
    L.append("")
    L.append(f"**Client:** {proj.get('client') or '—'}  ")
    L.append(f"**Engagement:** {proj.get('engagement_type')}  ")
    L.append(f"**Testing window:** {proj.get('start_date')} → {proj.get('end_date')}  ")
    L.append(f"**Report date:** {proj.get('report_date')}  ")
    L.append(f"**Version:** {proj.get('version')}  ")
    L.append(f"**Classification:** {proj.get('classification')}")
    L.append("")
    L.append("## Table of Contents")
    toc = ["Executive Summary", "Engagement Overview", "Severity Distribution",
           "Risk Matrix", "Findings Register", "Detailed Findings", "Remediation Timeline",
           "Appendix — Methodology & Ratings"]
    for i, t in enumerate(toc, 1):
        anchor = re.sub(r"[^a-z0-9 -]", "", t.lower()).replace(" ", "-")
        L.append(f"{i}. [{t}](#{anchor})")
    L.append("")
    L.append("## Executive Summary")
    L.append("")
    L.append(executive_summary(proj))
    L.append("")
    L.append("## Engagement Overview")
    L.append("")
    L.append("| Item | Detail |")
    L.append("|---|---|")
    L.append(f"| Methodology | {_md_esc(', '.join(proj.get('methodology') or []))} |")
    L.append(f"| Team | {_md_esc(', '.join(proj.get('team') or []))} |")
    L.append(f"| Client contact | {_md_esc(proj.get('contact') or '—')} |")
    L.append(f"| Overall posture | **{st['posture']['level']}** |")
    L.append("")
    L.append("### In Scope")
    L.extend([f"- `{s}`" for s in proj.get("scope_in") or []] or ["- _not specified_"])
    L.append("")
    L.append("### Out of Scope")
    L.extend([f"- `{s}`" for s in proj.get("scope_out") or []] or ["- _none_"])
    L.append("")
    L.append("### Rules of Engagement")
    L.append("")
    L.append(proj.get("rules_of_engagement") or "_not specified_")
    L.append("")
    L.append("## Severity Distribution")
    L.append("")
    L.append("```")
    L.extend(severity_distribution(proj, use_color=False))
    L.append("```")
    L.append("")
    L.append("## Risk Matrix")
    L.append("")
    L.append("```")
    L.extend(risk_matrix(proj, use_color=False))
    L.append("```")
    L.append("")
    L.append("## Findings Register")
    L.append("")
    L.append("| # | ID | Title | Severity | CVSS | CWE | Status |")
    L.append("|---|---|---|---|---|---|---|")
    for i, f in enumerate(fs, 1):
        L.append(f"| {i} | {f['id']} | {_md_esc(f['title'])} | {f['severity']} | "
                 f"{_cvss_cell(f)} | {f.get('cwe') or ''} | {f.get('status')} |")
    if not fs:
        L.append("| – | – | No findings | – | – | – | – |")
    L.append("")
    L.append("## Detailed Findings")
    for i, f in enumerate(fs, 1):
        L.append("")
        L.append(f"### {i}. {f['title']}  ({f['id']})")
        L.append("")
        L.append("| Attribute | Value |")
        L.append("|---|---|")
        L.append(f"| Severity | **{f['severity']}** |")
        if f.get("cvss_vector"):
            L.append(f"| CVSS 3.1 | {_cvss_cell(f)} — `{f['cvss_vector']}` |")
        elif f.get("cvss_score") is not None:
            L.append(f"| CVSS | {_cvss_cell(f)} |")
        if f.get("cwe"):
            L.append(f"| CWE | {f['cwe']} {('— ' + cwe_name(f['cwe'])) if cwe_name(f['cwe']) else ''} |")
        L.append(f"| Likelihood / Impact | {f.get('likelihood')} / {f.get('impact_rating')} |")
        L.append(f"| Status | {f.get('status')} |")
        if f.get("category"):
            L.append(f"| Category | {_md_esc(f['category'])} |")
        L.append("")
        if f.get("affected_assets"):
            L.append("**Affected assets**")
            L.append("")
            L.extend(f"- `{a}`" for a in f["affected_assets"])
            L.append("")
        for label, key in (("Description", "description"), ("Impact", "impact"),
                           ("Remediation", "remediation")):
            if f.get(key):
                L.append(f"**{label}**")
                L.append("")
                L.append(f[key])
                L.append("")
        if f.get("references"):
            L.append("**References**")
            L.append("")
            L.extend(f"- {r}" for r in f["references"])
            L.append("")
        if f.get("evidence"):
            L.append("**Evidence (integrity hashes)**")
            L.append("")
            L.append("| File | Size | SHA-256 |")
            L.append("|---|---|---|")
            for e in f["evidence"]:
                L.append(f"| {_md_esc(e.get('name') or e.get('path'))} | {e.get('size', 0):,} | "
                         f"`{e.get('sha256') or e.get('status')}` |")
            L.append("")
    L.append("## Remediation Timeline")
    L.append("")
    plan = remediation_plan(proj)
    if plan:
        L.append("| ID | Title | Severity | SLA | Due | Phase |")
        L.append("|---|---|---|---|---|---|")
        for p in plan:
            L.append(f"| {p['id']} | {_md_esc(p['title'])} | {p['severity']} | "
                     f"{p['sla_days']}d | {p['due']} | {p['phase']} |")
    else:
        L.append("_No open findings require remediation._")
    L.append("")
    L.append("## Appendix — Methodology & Ratings")
    L.append("")
    L.append("Severity follows the CVSS v3.1 qualitative scale: Critical 9.0–10.0, "
             "High 7.0–8.9, Medium 4.0–6.9, Low 0.1–3.9, Informational 0.0 / not scored.")
    L.append("")
    L.append("| Severity | Remediation SLA |")
    L.append("|---|---|")
    for s in _SEV_ORDER:
        L.append(f"| {s} | {sla_days(s)} days |")
    L.append("")
    L.append(f"---\n_Generated by OReport {__version__} — {__website__} — {stamp()}_")
    return "\n".join(L) + "\n"

_HTML_CSS = """
:root{--bg:#0f1420;--panel:#171e2e;--ink:#e6e9ef;--mut:#9aa4b8;--acc:#36c5d6;--line:#283149}
body.light{--bg:#f5f7fb;--panel:#ffffff;--ink:#1d2433;--mut:#5b667a;--acc:#0b7d8c;--line:#dfe3ec}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.55 -apple-system,Segoe UI,
Roboto,Helvetica,Arial,sans-serif}
.wrap{max-width:1040px;margin:0 auto;padding:32px 24px 64px}
header.cover{border-bottom:3px solid var(--acc);padding-bottom:18px;margin-bottom:28px}
header.cover h1{margin:0 0 6px;font-size:30px}
.class{display:inline-block;padding:2px 10px;border:1px solid var(--acc);color:var(--acc);
border-radius:4px;font-size:12px;letter-spacing:.08em}
h2{border-left:4px solid var(--acc);padding-left:10px;margin-top:40px}
h3{margin-top:28px}
.meta{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:10px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:12px 14px}
.card b{display:block;color:var(--mut);font-size:12px;text-transform:uppercase;letter-spacing:.06em}
.kpis{display:grid;grid-template-columns:repeat(5,1fr);gap:10px;margin:16px 0}
.kpi{border-radius:8px;padding:14px;text-align:center;color:#fff}
.kpi .n{font-size:28px;font-weight:700}
.kpi .l{font-size:12px;text-transform:uppercase;letter-spacing:.08em}
table{width:100%;border-collapse:collapse;margin:10px 0;background:var(--panel)}
th,td{border:1px solid var(--line);padding:7px 9px;text-align:left;vertical-align:top}
th{background:rgba(54,197,214,.12)}
code,pre{font-family:SFMono-Regular,Consolas,Menlo,monospace;font-size:13px}
pre{background:var(--panel);border:1px solid var(--line);border-radius:6px;padding:12px;
overflow:auto}
.sev{display:inline-block;padding:1px 9px;border-radius:10px;color:#fff;font-size:12px;
font-weight:600}
.bar{height:16px;border-radius:3px;display:inline-block;vertical-align:middle}
.finding{background:var(--panel);border:1px solid var(--line);border-radius:10px;
padding:4px 18px 14px;margin:18px 0;border-left-width:6px}
.matrix td{text-align:center;width:16%;font-weight:700;color:#fff}
.matrix th{font-size:12px}
.posture{font-size:18px;font-weight:700}
.muted{color:var(--mut)}
footer{margin-top:48px;color:var(--mut);font-size:12px;border-top:1px solid var(--line);
padding-top:12px}
@media print{body{background:#fff;color:#000}.finding,.card,table{break-inside:avoid}}
"""

def _h(s: Any) -> str:
    return html.escape(str(s if s is not None else ""), quote=True)

def _h_para(s: str) -> str:
    return "".join(f"<p>{_h(p).replace(chr(10), '<br>')}</p>"
                   for p in re.split(r"\n\s*\n", s or "") if p.strip())

def _sev_badge(sev: str) -> str:
    return f'<span class="sev" style="background:{_SEV_HEX.get(sev, "#666")}">{_h(sev)}</span>'

def render_html(proj: Dict[str, Any]) -> str:
    """Single self-contained HTML document (inline CSS, no external assets)."""
    st = finding_stats(proj)
    fs = _report_findings(proj)
    theme = "light" if CONFIG.get("html_theme") == "light" else "dark"
    o: List[str] = []
    o.append("<!DOCTYPE html>")
    o.append('<html lang="en"><head><meta charset="utf-8">')
    o.append('<meta name="viewport" content="width=device-width, initial-scale=1">')
    o.append(f'<meta name="generator" content="OReport {__version__}">')
    o.append(f"<title>{_h(proj.get('name'))} — Security Assessment Report</title>")
    o.append(f"<style>{_HTML_CSS}</style></head>")
    o.append(f'<body class="{theme}"><div class="wrap">')
    o.append('<header class="cover">')
    o.append(f'<span class="class">{_h(proj.get("classification"))}</span>')
    o.append(f"<h1>{_h(proj.get('name'))}</h1>")
    o.append(f'<div class="muted">Security Assessment Report for <b>{_h(proj.get("client") or "—")}'
             f'</b> · {_h(proj.get("engagement_type"))} · v{_h(proj.get("version"))} · '
             f'{_h(proj.get("report_date"))}</div></header>')
    # KPIs
    o.append('<div class="kpis">')
    for s in _SEV_ORDER:
        o.append(f'<div class="kpi" style="background:{_SEV_HEX[s]}"><div class="n">'
                 f'{st["counts"][s]}</div><div class="l">{s}</div></div>')
    o.append("</div>")
    o.append("<h2 id='summary'>Executive Summary</h2>")
    pclr = {"Critical": _SEV_HEX["Critical"], "Poor": _SEV_HEX["High"], "Fair": _SEV_HEX["Medium"],
            "Good": "#2e9e5b", "Strong": "#1f8a4c"}.get(st["posture"]["level"], "#666")
    o.append(f'<p class="posture">Overall posture: <span style="color:{pclr}">'
             f'{_h(st["posture"]["level"])}</span></p>')
    o.append(_h_para(executive_summary(proj)))
    o.append("<h2 id='overview'>Engagement Overview</h2><div class='meta'>")
    for label, val in (("Client", proj.get("client")),
                       ("Testing window", f"{proj.get('start_date')} → {proj.get('end_date')}"),
                       ("Methodology", ", ".join(proj.get("methodology") or [])),
                       ("Team", ", ".join(proj.get("team") or [])),
                       ("Contact", proj.get("contact") or "—"),
                       ("Findings", f"{st['total']} total · {st['open']} open")):
        o.append(f"<div class='card'><b>{_h(label)}</b>{_h(val)}</div>")
    o.append("</div>")
    o.append("<h3>Scope</h3><table><tr><th>In scope</th><th>Out of scope</th></tr><tr><td>")
    o.append("<br>".join(f"<code>{_h(s)}</code>" for s in proj.get("scope_in") or []) or "—")
    o.append("</td><td>")
    o.append("<br>".join(f"<code>{_h(s)}</code>" for s in proj.get("scope_out") or []) or "—")
    o.append("</td></tr></table>")
    o.append(f"<h3>Rules of Engagement</h3>{_h_para(proj.get('rules_of_engagement') or '—')}")
    # distribution
    o.append("<h2 id='distribution'>Severity Distribution</h2><table>")
    mx = max(list(st["counts"].values()) + [1])
    for s in _SEV_ORDER:
        n = st["counts"][s]
        w = int(100 * n / mx)
        o.append(f"<tr><td style='width:120px'>{_sev_badge(s)}</td><td>"
                 f"<span class='bar' style='width:{max(w, 1) if n else 0}%;background:{_SEV_HEX[s]}'>"
                 f"</span> {n}</td></tr>")
    o.append("</table>")
    # matrix
    o.append("<h2 id='matrix'>Risk Matrix</h2><table class='matrix'><tr><th>Likelihood \\ Impact</th>")
    o.extend(f"<th>{_h(i)}</th>" for i in _IMPACTS)
    o.append("</tr>")
    grid = matrix_grid(proj)
    for li in range(4, -1, -1):
        o.append(f"<tr><th>{_h(_LIKELIHOODS[li])}</th>")
        for im in range(5):
            v = (li + 1) * (im + 1)
            z = "Critical" if v >= 16 else "High" if v >= 10 else "Medium" if v >= 5 \
                else "Low" if v >= 2 else "Info"
            n = grid[li][im]
            o.append(f"<td style='background:{_SEV_HEX[z]};opacity:{1 if n else .35}'>"
                     f"{n if n else ''}</td>")
        o.append("</tr>")
    o.append("</table>")
    # register
    o.append("<h2 id='register'>Findings Register</h2><table><tr><th>#</th><th>ID</th>"
             "<th>Title</th><th>Severity</th><th>CVSS</th><th>CWE</th><th>Status</th></tr>")
    for i, f in enumerate(fs, 1):
        o.append(f"<tr><td>{i}</td><td><a href='#f-{_h(f['id'])}'>{_h(f['id'])}</a></td>"
                 f"<td>{_h(f['title'])}</td><td>{_sev_badge(f['severity'])}</td>"
                 f"<td>{_h(_cvss_cell(f))}</td><td>{_h(f.get('cwe'))}</td>"
                 f"<td>{_h(f.get('status'))}</td></tr>")
    if not fs:
        o.append("<tr><td colspan='7' class='muted'>No findings recorded.</td></tr>")
    o.append("</table>")
    # details
    o.append("<h2 id='details'>Detailed Findings</h2>")
    for i, f in enumerate(fs, 1):
        o.append(f"<div class='finding' id='f-{_h(f['id'])}' "
                 f"style='border-left-color:{_SEV_HEX.get(f['severity'], '#666')}'>")
        o.append(f"<h3>{i}. {_h(f['title'])} {_sev_badge(f['severity'])}</h3>")
        o.append("<table>")
        o.append(f"<tr><th style='width:190px'>ID</th><td>{_h(f['id'])}</td></tr>")
        if f.get("cvss_vector"):
            o.append(f"<tr><th>CVSS 3.1</th><td><b>{_h(_cvss_cell(f))}</b> "
                     f"<code>{_h(f['cvss_vector'])}</code></td></tr>")
        elif f.get("cvss_score") is not None:
            o.append(f"<tr><th>CVSS</th><td>{_h(_cvss_cell(f))}</td></tr>")
        if f.get("cwe"):
            o.append(f"<tr><th>CWE</th><td>{_h(f['cwe'])} {_h(cwe_name(f['cwe']))}</td></tr>")
        o.append(f"<tr><th>Likelihood / Impact</th><td>{_h(f.get('likelihood'))} / "
                 f"{_h(f.get('impact_rating'))}</td></tr>")
        o.append(f"<tr><th>Status</th><td>{_h(f.get('status'))}</td></tr>")
        if f.get("affected_assets"):
            o.append("<tr><th>Affected assets</th><td>" + "<br>".join(
                f"<code>{_h(a)}</code>" for a in f["affected_assets"]) + "</td></tr>")
        o.append("</table>")
        for label, key in (("Description", "description"), ("Impact", "impact"),
                           ("Remediation", "remediation")):
            if f.get(key):
                o.append(f"<h4>{label}</h4>{_h_para(f[key])}")
        if f.get("references"):
            o.append("<h4>References</h4><ul>")
            for r in f["references"]:
                if re.match(r"^https?://", r):
                    o.append(f"<li><a href='{_h(r)}' rel='noopener noreferrer'>{_h(r)}</a></li>")
                else:
                    o.append(f"<li>{_h(r)}</li>")
            o.append("</ul>")
        if f.get("evidence"):
            o.append("<h4>Evidence (SHA-256, not embedded)</h4><table><tr><th>File</th>"
                     "<th>Size</th><th>SHA-256</th></tr>")
            for e in f["evidence"]:
                o.append(f"<tr><td>{_h(e.get('name') or e.get('path'))}</td>"
                         f"<td>{int(e.get('size') or 0):,}</td>"
                         f"<td><code>{_h(e.get('sha256') or e.get('status'))}</code></td></tr>")
            o.append("</table>")
        o.append("</div>")
    # timeline
    o.append("<h2 id='timeline'>Remediation Timeline</h2>")
    plan = remediation_plan(proj)
    if plan:
        o.append("<table><tr><th>ID</th><th>Title</th><th>Severity</th><th>SLA</th>"
                 "<th>Due</th><th>Phase</th></tr>")
        for p in plan:
            o.append(f"<tr><td>{_h(p['id'])}</td><td>{_h(p['title'])}</td>"
                     f"<td>{_sev_badge(p['severity'])}</td><td>{p['sla_days']}d</td>"
                     f"<td>{_h(p['due'])}</td><td>{_h(p['phase'])}</td></tr>")
        o.append("</table>")
    else:
        o.append("<p class='muted'>No open findings require remediation.</p>")
    o.append("<h2 id='appendix'>Appendix — Rating Scale</h2><table><tr><th>Severity</th>"
             "<th>CVSS 3.1 range</th><th>Remediation SLA</th></tr>")
    ranges = {"Critical": "9.0 – 10.0", "High": "7.0 – 8.9", "Medium": "4.0 – 6.9",
              "Low": "0.1 – 3.9", "Info": "0.0 / not scored"}
    for s in _SEV_ORDER:
        o.append(f"<tr><td>{_sev_badge(s)}</td><td>{ranges[s]}</td><td>{sla_days(s)} days</td></tr>")
    o.append("</table>")
    o.append(f"<footer>Generated by OReport {_h(__version__)} — {_h(__edition__)} · "
             f"{_h(__website__)} · {_h(stamp())}</footer>")
    o.append("</div></body></html>")
    return "\n".join(o) + "\n"

def render_txt(proj: Dict[str, Any], width: int = 78) -> str:
    st = finding_stats(proj)
    fs = _report_findings(proj)
    W = lambda t, ind=2: "\n".join(textwrap.fill(p, width, initial_indent=" " * ind,  # noqa: E731
                                                 subsequent_indent=" " * ind)
                                   for p in str(t).split("\n") if p.strip())
    L = ["=" * width, f"  {proj.get('name')} — SECURITY ASSESSMENT REPORT".upper(), "=" * width]
    for k, v in (("Client", proj.get("client")), ("Engagement", proj.get("engagement_type")),
                 ("Window", f"{proj.get('start_date')} -> {proj.get('end_date')}"),
                 ("Report date", proj.get("report_date")), ("Version", proj.get("version")),
                 ("Classification", proj.get("classification")),
                 ("Methodology", ", ".join(proj.get("methodology") or [])),
                 ("Team", ", ".join(proj.get("team") or []))):
        L.append(f"  {k:<15}: {v or '-'}")
    L += ["", "-" * width, "  EXECUTIVE SUMMARY", "-" * width]
    L += [W(p) + "\n" for p in executive_summary(proj).split("\n\n")]
    L += ["-" * width, "  SCOPE", "-" * width]
    L += [f"  [+] {s}" for s in proj.get("scope_in") or []]
    L += [f"  [-] {s}" for s in proj.get("scope_out") or []]
    L += ["", "  Rules of engagement:", W(proj.get("rules_of_engagement") or "-", 4)]
    L += ["", "-" * width, "  SEVERITY DISTRIBUTION", "-" * width]
    L += ["  " + x for x in severity_distribution(proj, 30, use_color=False)]
    L += ["", "-" * width, "  RISK MATRIX", "-" * width]
    L += ["  " + x for x in risk_matrix(proj, use_color=False)]
    L += ["", "-" * width, f"  FINDINGS ({len(fs)})", "-" * width]
    for i, f in enumerate(fs, 1):
        L.append("")
        L.append(f"  [{i}] {f['id']}  {f['title']}")
        L.append(f"      Severity: {f['severity']}   CVSS: {_cvss_cell(f) or '-'}   "
                 f"CWE: {f.get('cwe') or '-'}   Status: {f.get('status')}")
        if f.get("cvss_vector"):
            L.append(f"      Vector  : {f['cvss_vector']}")
        if f.get("affected_assets"):
            L.append(f"      Assets  : {', '.join(f['affected_assets'])}")
        for label, key in (("Description", "description"), ("Impact", "impact"),
                           ("Remediation", "remediation")):
            if f.get(key):
                L.append(f"      {label}:")
                L.append(W(f[key], 8))
        if f.get("references"):
            L.append("      References:")
            L += [f"        - {r}" for r in f["references"]]
        for e in f.get("evidence", []):
            L.append(f"      Evidence: {e.get('name')}  sha256={e.get('sha256') or e.get('status')}")
    L += ["", "-" * width, "  REMEDIATION TIMELINE", "-" * width]
    for p in remediation_plan(proj):
        L.append(f"  {p['due']}  {p['severity']:<8} {p['id']:<9} {p['title'][:44]}")
    L += ["", "=" * width, f"  OReport {__version__} — {__website__} — {stamp()}", "=" * width]
    _ = st
    return "\n".join(L) + "\n"

def render_json(proj: Dict[str, Any]) -> str:
    data = {k: v for k, v in proj.items() if not k.startswith("_")}
    data["findings"] = sort_findings(active_findings(proj))
    data["statistics"] = finding_stats(proj)
    data["executive_summary"] = executive_summary(proj)
    data["remediation_plan"] = remediation_plan(proj)
    data["generated"] = {"tool": "OReport", "version": __version__, "at": stamp(),
                         "website": __website__}
    return json.dumps(data, indent=2, ensure_ascii=False, default=str) + "\n"

def render_csv(proj: Dict[str, Any]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    cols = ["id", "title", "severity", "cvss_score", "cvss_vector", "cwe", "status",
            "likelihood", "impact_rating", "affected_assets", "category", "owner",
            "sla_days", "due", "description", "impact", "remediation", "references",
            "evidence_sha256"]
    w.writerow(cols)
    due = {p["id"]: p for p in remediation_plan(proj)}
    for f in sort_findings(active_findings(proj)):
        p = due.get(f["id"], {})
        row = []
        for c_ in cols:
            if c_ == "sla_days":
                row.append(p.get("sla_days", ""))
            elif c_ == "due":
                row.append(p.get("due", ""))
            elif c_ == "evidence_sha256":
                row.append("; ".join(f"{e.get('name')}={e.get('sha256')}" for e in f.get("evidence", [])))
            elif isinstance(f.get(c_), list):
                row.append("; ".join(f[c_]))
            else:
                v = f.get(c_)
                row.append("" if v is None else v)
        # neutralise spreadsheet formula injection
        row = [("'" + v) if isinstance(v, str) and v[:1] in ("=", "+", "-", "@") else v
               for v in row]
        w.writerow(row)
    return buf.getvalue()

_RENDERERS = {"md": render_markdown, "html": render_html, "txt": render_txt,
              "json": render_json, "csv": render_csv}

def render(proj: Dict[str, Any], fmt: str, redacted: bool = False) -> Tuple[str, Optional[Redactor]]:
    fmt = fmt.lower().lstrip(".")
    if fmt == "markdown":
        fmt = "md"
    if fmt not in _RENDERERS:
        raise ValueError(f"unknown format '{fmt}' (choose: {', '.join(_RENDERERS)})")
    r = None
    src = proj
    if redacted:
        src, r = redact_project(proj)
    return _RENDERERS[fmt](src), r

def default_filename(proj: Dict[str, Any], fmt: str, redacted: bool = False) -> str:
    ts = datetime.now().strftime("%Y%m%d-%H%M")
    tag = "-client-safe" if redacted else ""
    return f"oreport-{slugify(proj.get('name', 'report'))}{tag}-{ts}{_FORMATS.get(fmt, '.txt')}"
