#!/usr/bin/env python3
"""NetPen - multi-tool authorized network assessment."""
import argparse
import ipaddress
import json
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

from core.runner import run_nmap, run_tool
from core.nmap_parser import parse_nmap_xml
from core.reporting import display_inventory, display_findings, save_reports
from scanners.service_scanner import run_service_nse, basic_service_findings
from scanners.web_scanner import run_web_checks
from scanners.smb_scanner import run_smb_checks
from scanners.network_scanner import run_network_checks
from scanners.search_scanner import run_searchsploit

VERSION = "3.2"

def main():
    parser = argparse.ArgumentParser(
        description="Multi-tool network assessment for systems you own or are authorized to test."
    )
    parser.add_argument("target", help="Single target IPv4 or IPv6 address")
    parser.add_argument("--timeout", type=int, default=300, help="Timeout per scan stage in seconds (default: 300)")
    parser.add_argument("--skip-web", action="store_true", help="Skip WhatWeb and Nikto")
    parser.add_argument("--skip-smb", action="store_true", help="Skip SMB enumeration tools")
    parser.add_argument("--skip-searchsploit", action="store_true", help="Skip local SearchSploit lookups")
    parser.add_argument("--html", action="store_true", help="Also generate an optional HTML report")
    parser.add_argument("--nse-vuln", action="store_true",
                        help="Enable Nmap vuln category scripts (may be intrusive; use only with explicit authorization)")
    args = parser.parse_args()

    try:
        target = str(ipaddress.ip_address(args.target))
    except ValueError:
        parser.error("target must be a valid IP address")

    if not shutil.which("nmap"):
        print("[!] Nmap is required: sudo apt install nmap")
        return 2

    print("=" * 76)
    print(f"NETPEN v{VERSION} | MULTI-TOOL ASSESSMENT")
    print("=" * 76)
    print(f"Target: {target}")
    print("[!] Run only against systems you own or are explicitly authorized to assess.")
    print("Profile: Comprehensive, non-destructive checks by default")
    findings, tool_runs = [], []

    try:
        print("\n[1/7] Full TCP port discovery")
        xml, run = run_nmap(
            ["-n", "-Pn", "-p-", "-T3", "--open", "--stats-every", "5s", "-oX", "-"],
            target, args.timeout, "TCP discovery"
        )
        tool_runs.append(run)
        first = parse_nmap_xml(xml)
        ports = sorted({x["port"] for x in first if x["protocol"] == "tcp"})
        print(f"[+] Discovered {len(ports)} open TCP ports")

        print("\n[2/7] Service and version detection")
        if ports:
            xml, run = run_nmap(
                ["-n", "-Pn", "-sV", "--version-light", "-p", ",".join(map(str, ports)),
                 "--stats-every", "5s", "-oX", "-"],
                target, args.timeout, "Service detection"
            )
            tool_runs.append(run)
            services = parse_nmap_xml(xml)
        else:
            services = []

        print("\n[3/7] OS fingerprinting and default NSE enumeration")
        if ports:
            xml, run = run_nmap(
                ["-n", "-Pn", "-O", "-sC", "-p", ",".join(map(str, ports)),
                 "--stats-every", "5s", "-oX", "-"],
                target, args.timeout, "OS and default scripts"
            )
            tool_runs.append(run)
            extra = parse_nmap_xml(xml)
            by_key = {(x["protocol"], x["port"]): x for x in services}
            for item in extra:
                current = by_key.get((item["protocol"], item["port"]))
                if current:
                    current["scripts"].extend(item["scripts"])
                    current["os_scan"] = item.get("os_scan", [])
        display_inventory(services)

        print("\n[4/7] Service-specific NSE checks")
        findings.extend(basic_service_findings(services))
        nse_findings, nse_runs = run_service_nse(target, services, args.timeout, args.nse_vuln)
        findings.extend(nse_findings)
        tool_runs.extend(nse_runs)

        print("\n[5/7] Specialized service tools")
        if not args.skip_web:
            f, runs = run_web_checks(target, services, args.timeout)
            findings.extend(f); tool_runs.extend(runs)
        else:
            print("[*] Web checks skipped by user.")
        if not args.skip_smb:
            f, runs = run_smb_checks(target, services, args.timeout)
            findings.extend(f); tool_runs.extend(runs)
        else:
            print("[*] SMB checks skipped by user.")
        f, runs = run_network_checks(target, services, args.timeout)
        findings.extend(f); tool_runs.extend(runs)

        print("\n[6/7] Local vulnerability research")
        if not args.skip_searchsploit:
            f, runs = run_searchsploit(services, args.timeout)
            findings.extend(f); tool_runs.extend(runs)
        else:
            print("[*] SearchSploit skipped by user.")

        print("\n[7/7] Report generation")
        display_findings(findings)
        out = save_reports(target, services, findings, tool_runs, VERSION, include_html=args.html)
        print(f"\n[+] Reports saved in: {out}")
        print("    - report.txt (readable assessment report)")
        print("    - findings.json (structured findings and scan metadata)")
        print("    - scan_evidence.txt (tool execution evidence)")
        if args.html:
            print("    - report.html (optional HTML report)")
        print("[+] Assessment complete.")
        return 0
    except (RuntimeError, OSError, ValueError) as exc:
        print(f"\n[!] Assessment stopped: {exc}")
        return 1

if __name__ == "__main__":
    sys.exit(main())
