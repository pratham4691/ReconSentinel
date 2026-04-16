"""SOVEREIGN v2 — Graph-Based Vulnerability Chain Analysis
Builds a vulnerability relationship graph and finds highest-impact chains.
"""
import os, json

def S(t): print(f"\n\033[96m{'═'*58}\n  {t}\n{'═'*58}\033[0m")
def s(t): print(f"\n\033[94m  ▸ {t}\033[0m")
def C(c,d=""):
    if d: print(f"\033[90m    # {d}\033[0m")
    print(f"\033[93m    $ {c}\033[0m")
def I(t): print(f"\033[90m    {t}\033[0m")

# Vulnerability chain knowledge graph
# Each vuln lists what it can enable
CHAIN_GRAPH = {
    "open_redirect": {
        "enables": ["oauth_token_theft", "phishing", "ssrf_filter_bypass"],
        "severity": "Medium",
        "description": "Redirect to attacker domain"
    },
    "subdomain_takeover": {
        "enables": ["session_theft_via_cookie_scope", "phishing", "xss_on_parent_domain"],
        "severity": "High",
        "description": "Control subdomain of target"
    },
    "ssrf": {
        "enables": ["cloud_credential_theft", "internal_service_access", "rce_via_internal"],
        "severity": "Critical",
        "description": "Server fetches attacker-controlled URL"
    },
    "xss_stored": {
        "enables": ["session_hijacking", "account_takeover", "csrf_bypass", "keylogging"],
        "severity": "High",
        "description": "Persistent script execution"
    },
    "idor": {
        "enables": ["data_exfiltration", "account_modification", "privilege_escalation"],
        "severity": "High",
        "description": "Access other users objects"
    },
    "sqli": {
        "enables": ["data_exfiltration", "auth_bypass", "rce_via_into_outfile"],
        "severity": "Critical",
        "description": "Database query manipulation"
    },
    "cloud_credential_theft": {
        "enables": ["full_cloud_compromise", "s3_data_access", "rce_on_ec2"],
        "severity": "Critical",
        "description": "IAM credentials stolen"
    },
    "auth_bypass": {
        "enables": ["account_takeover", "data_exfiltration", "admin_access"],
        "severity": "Critical",
        "description": "Authentication circumvented"
    },
    "info_disclosure": {
        "enables": ["ssrf", "sqli", "auth_bypass"],
        "severity": "Medium",
        "description": "Sensitive information leaked"
    },
    "cors_misconfiguration": {
        "enables": ["session_hijacking", "data_exfiltration"],
        "severity": "High",
        "description": "Cross-origin request allowed with credentials"
    },
}

KNOWN_CHAINS = [
    {
        "name": "Open Redirect → OAuth Token Theft → ATO",
        "steps": ["open_redirect", "oauth_token_theft", "account_takeover"],
        "severity": "Critical",
        "description": "Open redirect in OAuth redirect_uri allows stealing authorization codes → full account takeover",
        "bounty_range": "$3,000 - $15,000"
    },
    {
        "name": "SSRF → Cloud Metadata → RCE",
        "steps": ["ssrf", "cloud_credential_theft", "full_cloud_compromise"],
        "severity": "Critical",
        "description": "SSRF hits metadata endpoint → steals IAM credentials → full AWS/GCP/Azure account access",
        "bounty_range": "$10,000 - $100,000+"
    },
    {
        "name": "Info Disclosure → SQLi → Data Breach",
        "steps": ["info_disclosure", "sqli", "data_exfiltration"],
        "severity": "Critical",
        "description": "Stack trace reveals DB type/version → targeted SQLi → full database dump",
        "bounty_range": "$5,000 - $50,000"
    },
    {
        "name": "Subdomain Takeover → XSS → Session Theft",
        "steps": ["subdomain_takeover", "xss_stored", "session_hijacking"],
        "severity": "Critical",
        "description": "Claim subdomain → cookies scoped to parent domain readable → hijack all user sessions",
        "bounty_range": "$5,000 - $20,000"
    },
    {
        "name": "CORS + XSS → Data Exfiltration",
        "steps": ["xss_stored", "cors_misconfiguration", "data_exfiltration"],
        "severity": "High",
        "description": "XSS makes cross-origin API calls → CORS allows credentials → all user data accessible",
        "bounty_range": "$2,000 - $10,000"
    },
    {
        "name": "IDOR → Account Modification → Privilege Escalation",
        "steps": ["idor", "account_modification", "privilege_escalation"],
        "severity": "Critical",
        "description": "IDOR on user update endpoint → modify role/permissions field → gain admin access",
        "bounty_range": "$3,000 - $20,000"
    },
]

def run(target, url, out):
    S("VULNERABILITY CHAIN ANALYSIS — Graph-Based Impact Mapping")
    I("Single findings are medium severity. Chained findings are critical.")
    I("This module maps how your findings chain into maximum impact.")

    s("Known High-Value Attack Chains")
    for chain in KNOWN_CHAINS:
        print(f"\n\033[95m  [{chain['severity']}] {chain['name']}\033[0m")
        print(f"\033[90m  Steps: {' → '.join(chain['steps'])}\033[0m")
        print(f"\033[90m  Impact: {chain['description']}\033[0m")
        print(f"\033[92m  Estimated bounty: {chain['bounty_range']}\033[0m")

    s("Check Your Findings for Chain Opportunities")
    findings_file = os.path.join(out, "findings.json")
    if os.path.exists(findings_file):
        with open(findings_file) as f:
            findings = json.load(f)
        if findings:
            print(f"\n\033[96m  You have {len(findings)} logged findings. Chain analysis:\033[0m")
            categories = [f.get('category','').lower() for f in findings]
            for chain in KNOWN_CHAINS:
                matches = 0
                for step in chain['steps']:
                    if any(step.replace('_',' ') in cat or cat in step for cat in categories):
                        matches += 1
                if matches >= 1:
                    print(f"\n  \033[93m[CHAIN OPPORTUNITY] {chain['name']}\033[0m")
                    print(f"  \033[90mYou have {matches}/{len(chain['steps'])} steps. Find the rest!\033[0m")
    else:
        I("No findings logged yet. Log findings with --add-finding to see chain analysis.")

    s("Chain Building Methodology")
    methodology = [
        "1. Every medium finding: ask 'what does this enable?' — it may be chain step 1",
        "2. Open redirect → immediately think OAuth → look for OAuth on target",
        "3. SSRF → immediately test cloud metadata endpoints",
        "4. XSS → check cookie scope, CORS headers — can you exfiltrate data?",
        "5. IDOR → try all HTTP methods, try updating sensitive fields",
        "6. Info disclosure → extract version numbers → search for CVEs for that version",
        "7. Any finding on admin account → check if cookie scope allows subdomain access",
    ]
    for m in methodology:
        I(m)

    # Save chain graph to file
    chain_data = {"chains": KNOWN_CHAINS, "graph": CHAIN_GRAPH}
    with open(os.path.join(out, "chain_graph.json"), "w") as f:
        json.dump(chain_data, f, indent=2)
    print(f"\n\033[92m[✓] Chain graph saved: {out}/chain_graph.json\033[0m")
