

from __future__ import annotations
from .deps import Any, Dict, re

# ═══════════════════════════════════════════════════════════════
# CWE REFERENCE (offline subset)
# ═══════════════════════════════════════════════════════════════

CWE_DB: Dict[str, str] = {
    "CWE-20":   "Improper Input Validation",
    "CWE-22":   "Path Traversal",
    "CWE-77":   "Command Injection",
    "CWE-78":   "OS Command Injection",
    "CWE-79":   "Cross-site Scripting (XSS)",
    "CWE-89":   "SQL Injection",
    "CWE-94":   "Code Injection",
    "CWE-119":  "Buffer Errors",
    "CWE-200":  "Exposure of Sensitive Information",
    "CWE-209":  "Information Exposure Through Error Messages",
    "CWE-250":  "Execution with Unnecessary Privileges",
    "CWE-256":  "Plaintext Storage of a Password",
    "CWE-259":  "Use of Hard-coded Password",
    "CWE-269":  "Improper Privilege Management",
    "CWE-284":  "Improper Access Control",
    "CWE-285":  "Improper Authorization",
    "CWE-287":  "Improper Authentication",
    "CWE-295":  "Improper Certificate Validation",
    "CWE-306":  "Missing Authentication for Critical Function",
    "CWE-307":  "Improper Restriction of Excessive Authentication Attempts",
    "CWE-311":  "Missing Encryption of Sensitive Data",
    "CWE-319":  "Cleartext Transmission of Sensitive Information",
    "CWE-326":  "Inadequate Encryption Strength",
    "CWE-327":  "Use of a Broken or Risky Cryptographic Algorithm",
    "CWE-330":  "Use of Insufficiently Random Values",
    "CWE-352":  "Cross-Site Request Forgery (CSRF)",
    "CWE-384":  "Session Fixation",
    "CWE-400":  "Uncontrolled Resource Consumption",
    "CWE-434":  "Unrestricted Upload of Dangerous File Type",
    "CWE-502":  "Deserialization of Untrusted Data",
    "CWE-521":  "Weak Password Requirements",
    "CWE-522":  "Insufficiently Protected Credentials",
    "CWE-532":  "Sensitive Information in Log File",
    "CWE-601":  "Open Redirect",
    "CWE-611":  "XML External Entity (XXE)",
    "CWE-613":  "Insufficient Session Expiration",
    "CWE-639":  "Authorization Bypass Through User-Controlled Key (IDOR)",
    "CWE-693":  "Protection Mechanism Failure",
    "CWE-732":  "Incorrect Permission Assignment",
    "CWE-798":  "Use of Hard-coded Credentials",
    "CWE-862":  "Missing Authorization",
    "CWE-863":  "Incorrect Authorization",
    "CWE-918":  "Server-Side Request Forgery (SSRF)",
    "CWE-1021": "Improper Restriction of Rendered UI Layers (Clickjacking)",
    "CWE-1104": "Use of Unmaintained Third-Party Components",
}

def norm_cwe(raw: Any) -> str:
    s = str(raw or "").strip().upper()
    if not s:
        return ""
    mm = re.search(r"(\d{1,5})", s)
    return f"CWE-{mm.group(1)}" if mm else ""

def cwe_name(cwe: str) -> str:
    return CWE_DB.get(norm_cwe(cwe), "")
