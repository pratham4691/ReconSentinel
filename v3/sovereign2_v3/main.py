#!/usr/bin/env python3
"""
SOVEREIGN v2 — Advanced Bug Bounty Research Platform
By Pratham | Authorized research only
Built on Adversarial Semantic Duality theory

Usage:
  python3 main.py -t target.com --mode full
  python3 main.py -t target.com --mode recon
  python3 main.py -t target.com --mode logic
  python3 main.py --add-finding
  python3 main.py --report
"""

import argparse, os, sys
from modules import (
    recon, fingerprint, auth_deep, injection_deep,
    ssrf_deep, logic_deep, api_deep, js_analysis,
    graph_analysis, findings_tracker, report
)

BANNER = """
\033[96m
███████╗ ██████╗ ██╗   ██╗███████╗██████╗ ███████╗██╗ ██████╗ ███╗  ██╗    ██╗   ██╗██████╗
██╔════╝██╔═══██╗██║   ██║██╔════╝██╔══██╗██╔════╝██║██╔════╝ ████╗ ██║    ██║   ██║╚════██╗
███████╗██║   ██║██║   ██║█████╗  ██████╔╝█████╗  ██║██║  ███╗██╔██╗██║    ██║   ██║ █████╔╝
╚════██║██║   ██║╚██╗ ██╔╝██╔══╝  ██╔══██╗██╔══╝  ██║██║   ██║██║╚████║    ╚██╗ ██╔╝██╔═══╝
███████║╚██████╔╝ ╚████╔╝ ███████╗██║  ██║███████╗██║╚██████╔╝██║ ╚███║     ╚████╔╝ ███████╗
╚══════╝ ╚═════╝   ╚═══╝  ╚══════╝╚═╝  ╚═╝╚══════╝╚═╝ ╚═════╝ ╚═╝  ╚══╝      ╚═══╝  ╚══════╝
\033[0m
\033[90m  Advanced Bug Bounty Research Platform | Adversarial Semantic Duality
  For authorized security research only — ensure you have permission
\033[0m"""

def main():
    print(BANNER)
    p = argparse.ArgumentParser(description="SOVEREIGN v2")
    p.add_argument("-t","--target", help="Target domain")
    p.add_argument("-u","--url", help="Target URL")
    p.add_argument("-o","--output", default="./output")
    p.add_argument("--mode", choices=[
        "recon","fingerprint","auth","inject","ssrf",
        "logic","api","js","graph","full","interactive"
    ], default="interactive")
    p.add_argument("--add-finding", action="store_true")
    p.add_argument("--report", action="store_true")
    args = p.parse_args()

    os.makedirs(args.output, exist_ok=True)

    if args.add_finding:
        findings_tracker.add_interactive(args.output); return
    if args.report:
        report.generate(args.output, args.target or "Target"); return
    if args.mode == "interactive" and not args.target:
        interactive(args); return

    raw = args.target or args.url or ""
    # Strip protocol, www, trailing slashes — get clean domain
    target = raw.replace("https://","").replace("http://","").replace("www.","").split("/")[0].strip()
    url = f"https://{target}"

    print(f"\033[96m[*] Target: {target}\033[0m")
    print(f"\033[93m[!] Authorized research only\033[0m\n")

    run_modes(args.mode, target, url, args.output)
    print(f"\n\033[92m[✓] Done. Results: {args.output}/\033[0m")
    print(f"\033[96m[*] Log finding: python3 main.py --add-finding\033[0m")
    print(f"\033[96m[*] Report: python3 main.py --report\033[0m")

def run_modes(mode, target, url, out):
    M = {
        "recon": [recon],
        "fingerprint": [fingerprint],
        "auth": [auth_deep],
        "inject": [injection_deep],
        "ssrf": [ssrf_deep],
        "logic": [logic_deep],
        "api": [api_deep],
        "js": [js_analysis],
        "graph": [graph_analysis],
        "full": [recon, fingerprint, js_analysis, auth_deep,
                 injection_deep, ssrf_deep, logic_deep, api_deep, graph_analysis],
    }
    for mod in M.get(mode, []):
        mod.run(target, url, out)

def interactive(args):
    while True:
        print("\n\033[96m══ SOVEREIGN v2 ══\033[0m")
        opts = ["1. New research session","2. Log finding","3. Generate report","4. Exit"]
        [print(f"  {o}") for o in opts]
        c = input("\n\033[96m> \033[0m").strip()
        if c == "1":
            t = input("\033[96mTarget: \033[0m").strip()
            m = input("\033[96mMode [full]: \033[0m").strip() or "full"
            if t:
                os.makedirs(args.output, exist_ok=True)
                run_modes(m, t, f"https://{t}", args.output)
        elif c == "2": findings_tracker.add_interactive(args.output)
        elif c == "3":
            t = input("\033[96mProgram name: \033[0m").strip() or "Target"
            report.generate(args.output, t)
        elif c == "4": break

if __name__ == "__main__":
    main()
