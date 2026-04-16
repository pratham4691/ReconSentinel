"""SOVEREIGN v2 — Findings Tracker"""
import json, os
from datetime import datetime

FILE = "findings.json"

def load(out):
    p = os.path.join(out, FILE)
    if os.path.exists(p):
        with open(p) as f: return json.load(f)
    return []

def save_findings(out, findings):
    with open(os.path.join(out, FILE), "w") as f:
        json.dump(findings, f, indent=2)

def add_interactive(out):
    os.makedirs(out, exist_ok=True)
    print("\n\033[96m══ LOG FINDING ══\033[0m")
    f = {
        "id": datetime.now().strftime("%Y%m%d%H%M%S"),
        "timestamp": datetime.now().isoformat(),
        "title": input("\033[96m[>] Title: \033[0m").strip(),
        "severity": input("\033[96m[>] Severity (Critical/High/Medium/Low): \033[0m").strip() or "Medium",
        "category": input("\033[96m[>] Category (IDOR/XSS/SQLi/SSRF/...): \033[0m").strip(),
        "url": input("\033[96m[>] Affected URL: \033[0m").strip(),
        "parameter": input("\033[96m[>] Parameter: \033[0m").strip(),
        "description": input("\033[96m[>] Description: \033[0m").strip(),
        "impact": input("\033[96m[>] Business impact: \033[0m").strip(),
        "steps": input("\033[96m[>] Steps to reproduce: \033[0m").strip(),
        "poc": input("\033[96m[>] PoC payload/command: \033[0m").strip(),
        "remediation": input("\033[96m[>] Suggested fix: \033[0m").strip(),
    }
    findings = load(out)
    findings.append(f)
    save_findings(out, findings)
    print(f"\n\033[92m[✓] Logged: {f['title']} [{f['severity']}] — Total: {len(findings)}\033[0m")
