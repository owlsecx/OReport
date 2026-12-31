#!/usr/bin/env python3
# ============================================================
#          OReport — Pentest Report & Findings Generator
#     Findings | CVSS 3.1 | Engagement | Executive Summary
#     Import | Markdown | HTML | TXT | JSON | CSV | Redact
#
#   Author  : khaled.s.haddad
#   Website : owlsec.org
#   Version : 1.0  — Professional Edition
#   License : GPL-3.0
#   Python  : 3.8+
#
#   Changelog v1.0
#   ─────────────────────────────────────────────────────────
#   [NEW]  Findings manager — add / edit / delete / clone,
#          CWE tagging, affected assets, references, status,
#          evidence files hashed (SHA-256) — never embedded
#   [NEW]  Full CVSS 3.1 calculator — vector parser with
#          strict validation, base / temporal / environmental
#          scores, sub-scores and qualitative severity rating
#   [NEW]  Engagement metadata — client, scope (in / out),
#          dates, methodology, team, rules of engagement
#   [NEW]  Executive summary generator from finding stats,
#          severity distribution bars, likelihood × impact
#          ASCII risk matrix, overall posture rating
#   [NEW]  Import findings from JSON / CSV, plus graceful
#          Nessus-style and Nmap-style CSV parsers
#   [NEW]  Render Markdown, self-contained HTML (inline CSS,
#          no external assets), plain TXT, JSON and a CSV
#          findings register — with location chooser
#   [NEW]  Scoring dashboard — severity counts, SLA and
#          remediation timeline, diff vs previous report
#   [NEW]  Redaction engine — mask IPs, e-mails, secrets,
#          tokens, hashes and hostnames for client-safe export
#   [NEW]  Full CLI (--new-project, --add-finding, --import,
#          --render md|html|json|txt|csv, --cvss VECTOR, ...)
# ============================================================

from .entry_point import main
