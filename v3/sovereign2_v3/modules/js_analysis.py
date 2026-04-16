"""SOVEREIGN v2 — JavaScript Analysis Module
IMPROVEMENTS v3:
- Auto token extraction from JS files (runs immediately)
- Bearer token auto-grep
- DOM XSS auto-scan
"""
import os, re, subprocess

def S(t): print(f"\n\033[96m{'═'*58}\n  {t}\n{'═'*58}\033[0m")
def s(t): print(f"\n\033[94m  ▸ {t}\033[0m")
def C(c,d=""):
    if d: print(f"\033[90m    # {d}\033[0m")
    print(f"\033[93m    $ {c}\033[0m")
def I(t): print(f"\033[90m    {t}\033[0m")
def OK(t): print(f"\033[92m    ✓ {t}\033[0m")
def WARN(t): print(f"\033[91m    ⚠ {t}\033[0m")

SECRET_PATTERNS = [
    ("Bearer Token",   r'[Bb]earer\s+([a-zA-Z0-9\-_\.]{20,})'),
    ("API Key",        r'[aA][pP][iI][_\-]?[kK][eE][yY]\s*[=:]\s*["\']([a-zA-Z0-9_\-]{16,})["\']'),
    ("AWS Key",        r'(AKIA[0-9A-Z]{16})'),
    ("JWT Token",      r'(eyJ[a-zA-Z0-9_\-]{10,}\.[a-zA-Z0-9_\-]{10,}\.[a-zA-Z0-9_\-]{10,})'),
    ("Secret Key",     r'[sS]ecret[_\-]?[kK]ey\s*[=:]\s*["\']([a-zA-Z0-9_\-\.]{16,})["\']'),
    ("Google API",     r'(AIza[0-9A-Za-z\-_]{35})'),
    ("Stripe Live",    r'(sk_live_[0-9a-zA-Z]{24})'),
    ("Private Key",    r'(-----BEGIN [A-Z]+ PRIVATE KEY-----)'),
    ("Access Token",   r'[aA]ccess[_\-]?[tT]oken\s*[=:]\s*["\']([a-zA-Z0-9_\-\.]{16,})["\']'),
]

def fetch_js(url):
    try:
        r = subprocess.run(['curl','-sk','--max-time','8',url], capture_output=True, text=True)
        return r.stdout
    except:
        return ""

def run(target, url, out):
    S("JAVASCRIPT INTELLIGENCE — Full Attack Surface from Source")

    s("Step 1: Collect ALL JavaScript files")
    for cmd, desc in [
        (f"katana -u {url} -jc -jsl -d 5 -aff -ef css,png,jpg,gif,svg,woff,woff2 -o {out}/katana_all.txt", "Deep crawl with JS execution"),
        (f"cat {out}/katana_all.txt | grep '\\.js' | sort -u > {out}/jsfiles.txt", "Extract JS file URLs"),
        (f"cat {out}/all_historical.txt 2>/dev/null | grep '\\.js$' | sort -u >> {out}/jsfiles.txt && sort -u {out}/jsfiles.txt -o {out}/jsfiles.txt", "Add historical JS files"),
        (f"wc -l {out}/jsfiles.txt", "Total JS files"),
    ]:
        C(cmd, desc)

    s("Step 2: Extract Hidden API Endpoints")
    I("JS files contain the REAL API map — more complete than any documentation")
    for cmd, desc in [
        (f"python3 linkfinder.py -i {url} -d -o {out}/linkfinder_endpoints.txt 2>/dev/null", "LinkFinder deep extraction"),
        (f"cat {out}/jsfiles.txt | while read jurl; do curl -sk \"$jurl\" | grep -oE \"(https?://[^\\\"'\\`]+|/[a-zA-Z0-9_/-]+/[a-zA-Z0-9_/-]+)\" | grep -v '\\.js\\|\\.css\\|\\.png'; done | sort -u > {out}/js_endpoints.txt", "Raw endpoint extraction"),
        (f"cat {out}/js_endpoints.txt | grep -iE '/api/|/v[0-9]/|/rest/|/graphql|/rpc' > {out}/js_api_endpoints.txt", "API endpoints"),
        (f"cat {out}/js_endpoints.txt | grep -iE '/admin|/manage|/internal|/private|/debug|/dev' > {out}/js_sensitive_endpoints.txt", "Sensitive endpoints"),
    ]:
        C(cmd, desc)

    # ── AUTO-RUN: Secret & Token Extraction ───────────────────────────────────
    s("Step 3: AUTO Secret & Token Extraction (running now...)")
    jsfiles_path = os.path.join(out, "jsfiles.txt")
    tokens_found = []
    bearer_tokens = []

    if os.path.exists(jsfiles_path):
        with open(jsfiles_path) as f:
            js_urls = [u.strip() for u in f if u.strip()]

        total = min(len(js_urls), 100)
        print(f"\033[90m    Scanning {total} JS files...\033[0m")

        for i, jurl in enumerate(js_urls[:100]):
            content = fetch_js(jurl)
            if not content:
                continue

            for name, pattern in SECRET_PATTERNS:
                for match in re.findall(pattern, content):
                    if len(match) < 16:
                        continue
                    entry = f"[{name}] {jurl}\n    VALUE: {match[:120]}"
                    if entry not in tokens_found:
                        tokens_found.append(entry)
                        WARN(f"{name}: {match[:50]}...")
                        if name == "Bearer Token":
                            bearer_tokens.append(match)

            if (i+1) % 20 == 0:
                print(f"\033[90m    {i+1}/{total} scanned | {len(tokens_found)} secrets found\033[0m")

        # Save secrets
        with open(os.path.join(out, "js_secrets_clean.txt"), 'w') as f:
            if tokens_found:
                f.write(f"# SOVEREIGN v2 JS Secrets | Target: {target}\n\n")
                f.write('\n\n'.join(tokens_found))
                OK(f"{len(tokens_found)} secrets → js_secrets_clean.txt")
            else:
                f.write("No secrets found.\n")
                OK("No secrets found in JS files")

        # Save bearer tokens separately
        with open(os.path.join(out, "bearer_tokens.txt"), 'w') as f:
            if bearer_tokens:
                f.write('\n'.join(set(bearer_tokens)))
                OK(f"{len(bearer_tokens)} bearer tokens → bearer_tokens.txt")
            else:
                f.write("No bearer tokens found.\n")
                OK("No hardcoded bearer tokens found")

    else:
        I("jsfiles.txt not found — run recon first")

    # ── AUTO-RUN: DOM XSS ─────────────────────────────────────────────────────
    s("Step 4: AUTO DOM XSS Source/Sink Analysis (running now...)")
    SINKS   = [r'innerHTML\s*=', r'outerHTML\s*=', r'document\.write\s*\(', r'eval\s*\(', r'location\.href\s*=', r'\.src\s*=', r'\$\(.*\)\.html\s*\(']
    SOURCES = [r'location\.search', r'location\.hash', r'location\.href', r'document\.referrer', r'document\.cookie', r'window\.name', r'postMessage', r'URLSearchParams']

    xss_findings = []
    if os.path.exists(jsfiles_path):
        with open(jsfiles_path) as f:
            js_urls = [u.strip() for u in f if u.strip()]
        for jurl in js_urls[:50]:
            content = fetch_js(jurl)
            if not content:
                continue
            for sink in SINKS:
                if re.search(sink, content):
                    for source in SOURCES:
                        if re.search(source, content):
                            finding = f"POTENTIAL DOM XSS: {jurl}\n  Sink: {sink} | Source: {source}"
                            if finding not in xss_findings:
                                xss_findings.append(finding)
                                WARN(f"DOM XSS candidate in: {jurl[-70:]}")
                            break

        with open(os.path.join(out, "dom_xss_candidates.txt"), 'w') as f:
            if xss_findings:
                f.write('\n\n'.join(xss_findings))
                OK(f"{len(xss_findings)} DOM XSS candidates → dom_xss_candidates.txt")
            else:
                f.write("No DOM XSS patterns found.\n")
                OK("No obvious DOM XSS patterns found")

    s("Step 5: Cloud & Internal Host Extraction (commands)")
    C(f"cat {out}/jsfiles.txt | while read jurl; do curl -sk \"$jurl\" | grep -iEo '(s3\\.amazonaws\\.com|storage\\.googleapis\\.com|firebase\\.io)[^\"'' ]*'; done | sort -u > {out}/cloud_endpoints.txt", "Cloud refs")
    C(f"cat {out}/jsfiles.txt | while read jurl; do curl -sk \"$jurl\" | grep -iEo '(localhost|127\\.0\\.0\\.1|10\\.[0-9]+\\.[0-9]+\\.[0-9]+)[^\"'' ]*'; done | sort -u > {out}/internal_hosts.txt", "Internal hosts")

    print(f"\n\033[92m[✓] JS Analysis complete\033[0m")
    print(f"\033[96m[*] js_secrets_clean.txt | bearer_tokens.txt | dom_xss_candidates.txt\033[0m")
