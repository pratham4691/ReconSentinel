"""SOVEREIGN v2 — Recon Module
Advanced multi-angle approach: passive + active + historical + graph-based
"""
import os
from datetime import datetime

def S(t): print(f"\n\033[96m{'═'*58}\n  {t}\n{'═'*58}\033[0m")
def s(t): print(f"\n\033[94m  ▸ {t}\033[0m")
def C(c,d=""): 
    if d: print(f"\033[90m    # {d}\033[0m")
    print(f"\033[93m    $ {c}\033[0m")
def I(t): print(f"\033[90m    {t}\033[0m")
def save(out,name,content):
    with open(os.path.join(out,name),"a") as f: f.write(content+"\n")

def run(target, url, out):
    S("SOVEREIGN RECON — Multi-Angle Intelligence Gathering")
    ts = datetime.now().strftime("%Y-%m-%d %H:%M")
    log = f"# SOVEREIGN v2 Recon: {target}\n# {ts}\n\n"

    # ── ANGLE 1: Graph-Based Asset Discovery ─────────────────────────────────
    s("ANGLE 1: Graph-Based Asset Discovery")
    I("Most hunters do linear recon. Graph-based maps relationships between assets.")
    I("Find subsidiaries → their domains → shared infrastructure → shared vulns")
    cmds = [
        (f"# Step 1: Build company asset graph via certificate transparency",
         f"curl -s 'https://crt.sh/?q={target}&output=json' | jq -r '.[].name_value' | sed 's/\\*\\.//g' | sort -u > {out}/crtsh_all.txt"),
        (f"# Step 2: Find all orgs sharing same IP ranges (ASN pivot)",
         f"curl -s 'https://api.hackertarget.com/aslookup/?q={target}' > {out}/asn.txt && cat {out}/asn.txt"),
        (f"# Step 3: From ASN, get all IP ranges",
         f"cat {out}/asn.txt | grep -oE 'AS[0-9]+' | while read asn; do curl -s \"https://api.hackertarget.com/asroutes/?q=$asn\"; done > {out}/ip_ranges.txt"),
        (f"# Step 4: Reverse DNS on entire IP range → find hidden assets",
         f"cat {out}/ip_ranges.txt | while read range; do curl -s \"https://api.hackertarget.com/reversedns/?q=$range\"; done | grep {target} > {out}/reverse_dns.txt"),
        (f"# Step 5: Find related companies via LinkedIn/Crunchbase (manual assist)",
         f"curl -s 'https://otx.alienvault.com/api/v1/indicators/domain/{target}/passive_dns' | jq -r '.passive_dns[].hostname' | sort -u >> {out}/crtsh_all.txt"),
    ]
    for comment, cmd in cmds:
        C(comment.lstrip("# "))
        C(cmd)
        log += f"{comment}\n{cmd}\n\n"

    # ── ANGLE 2: Historical Attack Surface (What Others Miss) ─────────────────
    s("ANGLE 2: Historical Attack Surface Mining")
    I("Hunt what existed before — decommissioned endpoints often lack current security")
    hist_cmds = [
        (f"echo {target} | waybackurls | tee {out}/wayback.txt | wc -l", "Full URL history"),
        (f"echo {target} | gau --threads 5 --subs | tee {out}/gau.txt | wc -l", "All archived URLs"),
        (f"cat {out}/wayback.txt {out}/gau.txt | sort -u > {out}/all_historical.txt", "Merge all historical"),
        (f"cat {out}/all_historical.txt | grep -E '\\.(php|asp|aspx|jsp|do|action)' > {out}/dynamic_pages.txt", "Historical dynamic pages"),
        (f"cat {out}/all_historical.txt | grep -iE '(admin|manage|config|setup|install|backup|test|dev|staging|api|v1|v2|internal)' > {out}/interesting_historical.txt", "High-value historical paths"),
        (f"cat {out}/all_historical.txt | grep -E '\\?' | grep -iE '(file|path|url|src|href|include|load|fetch|get|read|dir|folder)=' > {out}/param_candidates.txt", "File/path param candidates"),
        (f"cat {out}/all_historical.txt | grep -iE '(redirect|return|next|url|goto|dest|redir|forward)=' > {out}/redirect_candidates.txt", "Redirect param candidates"),
        (f"cat {out}/all_historical.txt | grep -iE '(id|uid|user|account|order|invoice|ticket|ref|key)=[0-9]' > {out}/idor_candidates.txt", "IDOR numeric ID candidates"),
        (f"# Find JS files from history — often contain old API keys","cat {out}/all_historical.txt | grep '\\.js$' | sort -u > {out}/hist_jsfiles.txt"),
        (f"cat {out}/hist_jsfiles.txt | while read u; do curl -sk \"$u\" 2>/dev/null | grep -iE '(api_key|apikey|secret|token|password|aws_|private)' | head -3; done > {out}/hist_js_secrets.txt", "Extract secrets from historical JS"),
    ]
    for cmd, desc in hist_cmds:
        C(cmd, desc)
        log += f"# {desc}\n{cmd}\n\n"

    # ── ANGLE 3: Subdomain Intelligence ──────────────────────────────────────
    s("ANGLE 3: Subdomain Intelligence — Beyond Basic Enumeration")
    I("Combine 8 sources + DNS permutation + certificate monitoring")
    sub_cmds = [
        (f"subfinder -d {target} -all -recursive -o {out}/subfinder.txt", "Multi-source passive"),
        (f"amass enum -passive -d {target} -o {out}/amass.txt", "AMASS passive"),
        (f"curl -s 'https://api.hackertarget.com/hostsearch/?q={target}' | cut -d',' -f1 > {out}/hackertarget.txt", "HackerTarget"),
        (f"curl -s 'https://api.riddler.io/v1/fqdn?fqdn={target}' | jq -r '.[].fqdn' 2>/dev/null > {out}/riddler.txt", "Riddler.io"),
        (f"curl -s 'https://jldc.me/anubis/subdomains/{target}' | jq -r '.[]' 2>/dev/null > {out}/anubis.txt", "Anubis"),
        (f"curl -s 'https://crt.sh/?q=%.{target}&output=json' | jq -r '.[].name_value' | tr ',' '\\n' | sed 's/\\*\\.//g' | sort -u > {out}/crtsh.txt", "crt.sh"),
        (f"cat {out}/subfinder.txt {out}/amass.txt {out}/hackertarget.txt {out}/crtsh.txt 2>/dev/null | sort -u > {out}/all_subs.txt", "Merge all sources"),
        (f"wc -l {out}/all_subs.txt", "Total unique subdomains"),
        (f"python3 -c \"import itertools; bases=[l.strip().split('.')[0] for l in open('{out}/all_subs.txt')]; words=['dev','api','test','staging','admin','old','new','v1','v2','internal','prod','app']; perms=[b+'-'+w+'.{target}' for b,w in itertools.product(bases[:20],words)]; [print(p) for p in perms]\" >> {out}/all_subs.txt",
         "DNS permutation — generates new subdomain candidates"),
        (f"""python3 -c "
import subprocess, os
env = dict(__import__('os').environ)
r = subprocess.run('httpx -l {out}/all_subs.txt -sc -title -td -ip -cname -threads 100', shell=True, capture_output=True, text=True, env=env)
output = r.stdout.strip()
if output:
    open('{out}/live_hosts.txt', 'w').write(output)
    print(f'[+] httpx: {{len(output.splitlines())}} live hosts found')
else:
    print('[-] httpx: no output — check if httpx is installed')
""", "Probe all live (fixed capture)"),
        (f"cat {out}/live_hosts.txt | grep -v 'cloudfront\\|akamai\\|fastly\\|cloudflare' > {out}/direct_hosts.txt", "Filter CDN — direct hosts more interesting"),
    ]
    for cmd, desc in sub_cmds:
        C(cmd, desc)
        log += f"# {desc}\n{cmd}\n\n"

    # ── ANGLE 4: Technology-Specific Attack Surface ───────────────────────────
    s("ANGLE 4: Technology-Specific Surface Mapping")
    I("Identify tech stack first, then hunt tech-specific vulns specifically")
    tech_cmds = [
        (f"nuclei -l {out}/live_hosts.txt -t technologies/ -o {out}/technologies.txt -silent", "Detect all technologies"),
        (f"cat {out}/technologies.txt | grep -iE 'wordpress|drupal|joomla' | awk '{{print $1}}' > {out}/cms_targets.txt",
         "Extract CMS targets for version-specific CVE scan"),
        (f"nuclei -l {out}/cms_targets.txt -t cves/ -severity high,critical -o {out}/cms_cves.txt", "CMS-specific CVE scan"),
        (f"cat {out}/technologies.txt | grep -i 'spring\\|struts\\|laravel\\|rails\\|django\\|express\\|fastapi' > {out}/framework_targets.txt", "Framework targets"),
        (f"nuclei -l {out}/live_hosts.txt -t exposed-panels/ -o {out}/admin_panels.txt", "All exposed admin panels"),
        (f"cat {out}/live_hosts.txt | grep ':8080\\|:8443\\|:8888\\|:9090\\|:3000\\|:4000\\|:5000' > {out}/nonstandard_ports.txt", "Non-standard port services"),
        (f"nuclei -l {out}/live_hosts.txt -t misconfiguration/ -t exposures/ -t files/ -severity medium,high,critical -o {out}/misconfigs.txt", "Misconfigurations"),
    ]
    for cmd, desc in tech_cmds:
        C(cmd, desc)
        log += f"# {desc}\n{cmd}\n\n"

    # ── ANGLE 5: Content Discovery — Smart Wordlist Strategy ─────────────────
    s("ANGLE 5: Smart Content Discovery")
    I("Use tech-specific wordlists, not generic ones. Custom wordlists from the target.")
    content_cmds = [
        (f"cewl -d 3 -m 4 {url} -w {out}/cewl_wordlist.txt 2>/dev/null",
         "Generate custom wordlist FROM the target itself"),
        (f"cat {out}/cewl_wordlist.txt /usr/share/seclists/Discovery/Web-Content/raft-medium-words.txt | sort -u > {out}/combined_wordlist.txt",
         "Combine with seclists wordlist"),
        (f"ffuf -u {url}/FUZZ -w {out}/combined_wordlist.txt -mc 200,201,204,301,302,401,403,405 -c -t 50 -o {out}/ffuf_dirs.json -of json",
         "Smart directory discovery"),
        (f"ffuf -u {url}/FUZZ -w /usr/share/seclists/Discovery/Web-Content/api/api-endpoints-res.txt -mc 200,201,204,401,403 -c -o {out}/ffuf_api.json -of json",
         "API endpoint discovery"),
        (f"cat {out}/ffuf_dirs.json 2>/dev/null | jq -r '.results[].url' | while read fu; do for ext in .bak .old .backup .zip .sql .conf .config .log; do curl -s -o /dev/null -w \"$fu$ext %{{http_code}}\\n\" $fu$ext; done; done | grep -v ' 404'",
         "Backup file hunting on discovered paths"),
        (f"cat {out}/live_hosts.txt | awk '{{print $1}}' | while read h; do code=$(curl -sk -o /dev/null -w '%{{http_code}}' $h/.git/HEAD); [ \"$code\" = '200' ] && echo \"GIT EXPOSED: $h\"; done > {out}/git_exposed.txt",
         "Git exposure check on all live hosts"),
        (f"cat {out}/live_hosts.txt | awk '{{print $1}}' | while read h; do code=$(curl -sk -o /dev/null -w '%{{http_code}}' $h/.env); [ \"$code\" = '200' ] && echo \"ENV EXPOSED: $h\"; done > {out}/env_exposed.txt",
         ".env exposure check"),
    ]
    for cmd, desc in content_cmds:
        C(cmd, desc)
        log += f"# {desc}\n{cmd}\n\n"

    save(out, "recon_commands.sh", log)
    print(f"\n\033[92m[✓] Recon complete. Run: bash {out}/recon_commands.sh\033[0m")
