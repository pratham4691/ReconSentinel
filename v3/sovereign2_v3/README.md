# SOVEREIGN v2 — Advanced Bug Bounty Research Platform
By Pratham | Authorized research only
Built on Adversarial Semantic Duality Theory

## What's New in v3

### Bug Fixes
- **httpx fixed** — output is now properly captured to `live_hosts.txt` (root cause of empty files issue)

### New Features
1. **Auto Token Extraction** — JS module now actually downloads and scans JS files for secrets immediately
2. **Bearer Token Auto-Grep** — Saves all hardcoded Bearer tokens to `bearer_tokens.txt`
3. **Response Diffing** — API module auto-compares v1 vs v2 endpoints and flags differences
4. **WebSocket Auth Support** — WS tester now accepts Bearer token/session cookie for authenticated testing
5. **Auto API Discovery** — API module checks common endpoints and reports what's live

## Quick Start

```bash
pip3 install requests websockets
chmod +x main.py

# Interactive mode
python3 main.py

# Full research session
python3 main.py -t target.com --mode full -o ./results

# Specific modules
python3 main.py -t target.com --mode recon
python3 main.py -t target.com --mode js      # Now auto-extracts tokens
python3 main.py -t target.com --mode auth
python3 main.py -t target.com --mode inject
python3 main.py -t target.com --mode ssrf
python3 main.py -t target.com --mode logic
python3 main.py -t target.com --mode api     # Now auto-diffs API versions
python3 main.py -t target.com --mode graph

# Log finding
python3 main.py --add-finding

# Generate report
python3 main.py --report
```

## Colab Setup (Recommended)

```python
import os, subprocess
subprocess.run("pip install -q requests websockets", shell=True)
subprocess.run("wget -q https://go.dev/dl/go1.22.3.linux-amd64.tar.gz -O /tmp/go.tar.gz && tar -C /usr/local -xzf /tmp/go.tar.gz", shell=True)
os.environ["PATH"] = "/usr/local/go/bin:/root/go/bin:" + os.environ["PATH"]
env = os.environ.copy()
for t in [
    "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest",
    "github.com/projectdiscovery/httpx/cmd/httpx@latest",
    "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest",
    "github.com/tomnomnom/waybackurls@latest",
    "github.com/lc/gau/v2/cmd/gau@latest",
    "github.com/ffuf/ffuf/v2@latest",
]:
    subprocess.run(f"go install {t}", shell=True, env=env)
subprocess.run("apt-get install -q -y jq", shell=True)
os.makedirs("/content/output", exist_ok=True)
print("✅ Ready")
```

## Required Tools

```bash
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install github.com/projectdiscovery/katana/cmd/katana@latest
go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest
go install github.com/ffuf/ffuf/v2@latest
go install github.com/hahwul/dalfox/v2@latest
go install github.com/tomnomnom/waybackurls@latest
go install github.com/lc/gau/v2/cmd/gau@latest
pip3 install requests websockets sqlmap
git clone https://github.com/danielmiessler/SecLists /usr/share/seclists
git clone https://github.com/GerbenJavado/LinkFinder
nuclei -update-templates
```

## Output Files (v3 additions)

```
output/
├── live_hosts.txt          # Fixed — now always populated
├── js_secrets_clean.txt    # Auto-extracted secrets from JS
├── bearer_tokens.txt       # NEW — hardcoded bearer tokens
├── dom_xss_candidates.txt  # Auto DOM XSS scan results
├── api_discovered.txt      # NEW — auto-found API endpoints
├── api_version_diff.txt    # NEW — v1 vs v2 response diffs
├── graphql_schema.txt      # NEW — full schema if introspection enabled
└── ... (all previous outputs)
```

## Module Summary

| Module | What It Does |
|--------|-------------|
| recon | 5-angle asset discovery (httpx fixed) |
| js | Full JS analysis + AUTO token extraction |
| auth | JWT, OAuth, MFA, password reset attacks |
| inject | SQLi, XSS, SSTI, XXE, CMDi |
| ssrf | All cloud providers, protocol schemes |
| logic | IDOR, race conditions, price manipulation |
| api | GraphQL + REST + AUTO response diffing |
| graph | Chain analysis |
| fingerprint | Stack detection → CVE hunting |

⚠️ FOR AUTHORIZED BUG BOUNTY AND PENETRATION TESTING ONLY
