<h1 align="center">🦉 OReport</h1>

<p align="center"><b>Pentest Report & Findings Generator</b></p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OCore-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center"><a href="https://owlsec.org"><b>owlsec.org</b></a></p>

---

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems you own or have explicit written permission to test. Unauthorised use is illegal.

## 📌 Overview

OReport is a penetration-test report and findings generator. It manages findings with CWE tagging and evidence hashing, calculates CVSS 3.1 scores, and renders engagement reports as Markdown, HTML, TXT, JSON or CSV. It can import findings from JSON/CSV and Nessus/Nmap exports and redact client-sensitive data.

---

## ✨ Features

- Findings manager with CWE tagging, affected assets and SHA-256 evidence hashing
- Full CVSS 3.1 calculator with base, temporal and environmental scoring
- Engagement metadata and an auto-generated executive summary with an ASCII risk matrix
- Import from JSON/CSV plus Nessus- and Nmap-style CSV parsers
- Render Markdown, self-contained HTML, TXT, JSON and CSV outputs
- Redaction engine and a scoring dashboard with trend diffing against previous reports

---

## ⚙️ Requirements

- **Linux**
- **Python 3.8+**, standard library only

## 📥 Install

```bash
git clone https://github.com/owlsecx/OReport.git
cd OReport
pip install .          # installs the `OReport` command
# or run it without installing:
python3 -m oreport
```

## 🚀 Usage

```bash
OReport                                  # interactive menu
OReport --new-project "Acme Q4" --client Acme
OReport --add-finding "SQL Injection" --vector "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" --cwe 89
OReport --render all -o ./out
OReport --help

# without installing:
python3 -m oreport --help
```

## 🗂️ Project layout

A Python package (`oreport/`): `analytics`, `cli`, `config`, `constants`, `cvss`, `cwe`, `deps`, `entry_point`, `evidence`, `importer`, `interactive`, `menu`, `model`, `redaction`, `render`, `save`, `session`, `sla`, `trends`, `ui`.

## 📦 Part of OwlSec Toolkit

275+ original security and privacy tools — [owlsec.org](https://owlsec.org).

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU GPL-3.0](LICENSE).
