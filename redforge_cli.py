#!/usr/bin/env python3
"""
RedForge CLI — Command-line companion for RedForge scans.

Usage:
    python -m redforge_cli scan --target https://example.com --modules sqli,xss
    python -m redforge_cli scan --target https://example.com --profile quick
    python -m redforge_cli findings --severity critical
    python -m redforge_cli report --scan-id 1 --format json
    python -m redforge_cli modules
    python -m redforge_cli status
"""

import argparse
import json
import sys
import time
import urllib.request
import urllib.error

DEFAULT_API = "http://localhost:8000"


def api_request(method, endpoint, data=None, api_url=DEFAULT_API):
    """Make an API request to the RedForge backend."""
    url = f"{api_url}{endpoint}"
    headers = {"Content-Type": "application/json"}

    body = json.dumps(data).encode() if data else None
    req = urllib.request.Request(url, data=body, headers=headers, method=method)

    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.loads(resp.read().decode())
    except urllib.error.HTTPError as e:
        error_body = e.read().decode()
        try:
            detail = json.loads(error_body).get("detail", error_body)
        except Exception:
            detail = error_body
        print(f"❌ API Error ({e.code}): {detail}", file=sys.stderr)
        sys.exit(1)
    except urllib.error.URLError as e:
        print(f"❌ Cannot connect to RedForge at {api_url}: {e.reason}", file=sys.stderr)
        print("   Make sure the backend is running: uvicorn backend.main:app --reload", file=sys.stderr)
        sys.exit(1)


def cmd_status(args):
    """Check RedForge server status."""
    result = api_request("GET", "/health", api_url=args.api)
    print(f"🔴 RedForge — {result.get('status', 'unknown').upper()}")
    print(f"   Modules loaded: {result.get('modules_loaded', '?')}")
    print(f"   Active scans:   {result.get('active_scans', 0)}")


def cmd_modules(args):
    """List all available modules."""
    modules = api_request("GET", "/api/modules", api_url=args.api)
    vuln = [m for m in modules if m["category"] != "Reconnaissance"]
    recon = [m for m in modules if m["category"] == "Reconnaissance"]

    print(f"\n🔴 RedForge — {len(modules)} Modules\n")

    print(f"─── Vulnerability Detection ({len(vuln)}) ───")
    for m in sorted(vuln, key=lambda x: x["name"]):
        sev = m["default_severity"].upper()[:4]
        print(f"  {sev:>4}  {m['name']:<30} {m['description'][:60]}")

    print(f"\n─── Reconnaissance ({len(recon)}) ───")
    for m in sorted(recon, key=lambda x: x["name"]):
        print(f"  INFO  {m['name']:<30} {m['description'][:60]}")


def cmd_profiles(args):
    """List scan profiles."""
    result = api_request("GET", "/api/scan-profiles", api_url=args.api)
    profiles = result.get("profiles", {})

    print(f"\n🔴 RedForge — {len(profiles)} Scan Profiles\n")
    for key, profile in profiles.items():
        mods = profile.get("modules", [])
        count = "ALL" if mods == "all" else str(len(mods))
        print(f"  {key:<16} {profile['name']:<20} {count:>3} modules  {profile.get('estimated_time', '')}")
        print(f"                   {profile['description']}")
        print()


def cmd_scan(args):
    """Start a scan."""
    # Resolve modules
    if args.profile:
        result = api_request("GET", "/api/scan-profiles", api_url=args.api)
        profiles = result.get("profiles", {})
        if args.profile not in profiles:
            print(f"❌ Unknown profile: {args.profile}. Available: {', '.join(profiles.keys())}", file=sys.stderr)
            sys.exit(1)
        profile = profiles[args.profile]
        if profile["modules"] == "all":
            all_mods = api_request("GET", "/api/modules", api_url=args.api)
            modules = [m["name"] for m in all_mods]
        else:
            modules = profile["modules"]
        print(f"📋 Using profile: {profile['name']} ({len(modules)} modules)")
    elif args.modules:
        modules = [m.strip() for m in args.modules.split(",")]
    else:
        print("❌ Specify --modules or --profile", file=sys.stderr)
        sys.exit(1)

    # Find or create target
    targets = api_request("GET", "/api/targets", api_url=args.api)
    from urllib.parse import urlparse
    domain = urlparse(args.target).netloc or args.target.replace("https://", "").replace("http://", "").rstrip("/")

    target = next((t for t in targets if t["domain"] == domain), None)
    if not target:
        print(f"📌 Creating target: {domain}")
        target = api_request("POST", "/api/targets", {
            "domain": domain,
            "authorization_reference": f"CLI scan - {args.target}",
            "notes": "Created via RedForge CLI",
        }, api_url=args.api)

    # Start scan
    print(f"🚀 Starting scan against {args.target} with {len(modules)} modules...")
    scan = api_request("POST", "/api/scans", {
        "target_id": target["id"],
        "target_url": args.target,
        "modules": modules,
        "authorization_confirmed": True,
        "config": {},
    }, api_url=args.api)

    scan_id = scan["id"]
    print(f"   Scan ID: #{scan_id}")

    if args.wait:
        print("   Waiting for completion...", end="", flush=True)
        while True:
            time.sleep(3)
            detail = api_request("GET", f"/api/scans/{scan_id}", api_url=args.api)
            status = detail.get("status", "unknown")
            findings = detail.get("findings_count", 0)
            print(f"\r   Status: {status.upper()} | Findings: {findings}      ", end="", flush=True)
            if status in ("completed", "failed", "cancelled"):
                print()
                break

        # Show summary
        scan_findings = api_request("GET", f"/api/scans/{scan_id}/findings", api_url=args.api)
        _print_findings_summary(scan_findings)
    else:
        print(f"   Monitor at: http://localhost:5173/scan/{scan_id}")


def cmd_findings(args):
    """List findings."""
    params = []
    if args.severity:
        params.append(f"severity={args.severity}")
    if args.module:
        params.append(f"module={args.module}")
    if args.status:
        params.append(f"status={args.status}")

    query = f"?{'&'.join(params)}" if params else ""
    findings = api_request("GET", f"/api/findings{query}", api_url=args.api)
    _print_findings_summary(findings)


def _print_findings_summary(findings):
    """Print a formatted findings table."""
    if not findings:
        print("\n✅ No findings.")
        return

    sev_counts = {}
    for f in findings:
        s = f.get("severity", "info")
        sev_counts[s] = sev_counts.get(s, 0) + 1

    sev_symbols = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵", "info": "⚪"}

    print(f"\n─── {len(findings)} Findings ───")
    for sev in ["critical", "high", "medium", "low", "info"]:
        if sev in sev_counts:
            print(f"  {sev_symbols.get(sev, '⚪')} {sev.upper()}: {sev_counts[sev]}")

    print(f"\n{'SEV':<8} {'MODULE':<28} {'TITLE'}")
    print("─" * 80)
    for f in findings:
        sev = f.get("severity", "info").upper()[:4]
        mod = f.get("module", "?")[:27]
        title = f.get("title", "?")[:42]
        print(f"  {sev:<6} {mod:<28} {title}")


def cmd_report(args):
    """Generate a report."""
    fmt = args.format or "pdf"
    result = api_request("POST", f"/api/reports/{args.scan_id}", {"format": fmt}, api_url=args.api)
    print(f"📄 Report generated: {result.get('file_path', 'unknown')}")
    print(f"   Format: {fmt.upper()} | ID: {result.get('id')}")
    if fmt in ("pdf", "docx"):
        print(f"   Download: {args.api}/api/reports/{result['id']}/download")


def main():
    parser = argparse.ArgumentParser(
        prog="redforge",
        description="🔴 RedForge CLI — Command-line security scanner",
    )
    parser.add_argument("--api", default=DEFAULT_API, help="RedForge API URL")

    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    # status
    subparsers.add_parser("status", help="Check server status")

    # modules
    subparsers.add_parser("modules", help="List available modules")

    # profiles
    subparsers.add_parser("profiles", help="List scan profiles")

    # scan
    scan_p = subparsers.add_parser("scan", help="Start a scan")
    scan_p.add_argument("--target", "-t", required=True, help="Target URL")
    scan_p.add_argument("--modules", "-m", help="Comma-separated module names")
    scan_p.add_argument("--profile", "-p", help="Scan profile name (quick, standard, full, etc.)")
    scan_p.add_argument("--wait", "-w", action="store_true", help="Wait for completion")

    # findings
    find_p = subparsers.add_parser("findings", help="List findings")
    find_p.add_argument("--severity", "-s", help="Filter by severity")
    find_p.add_argument("--module", help="Filter by module")
    find_p.add_argument("--status", help="Filter by status")

    # report
    report_p = subparsers.add_parser("report", help="Generate a report")
    report_p.add_argument("--scan-id", required=True, type=int, help="Scan ID")
    report_p.add_argument("--format", "-f", default="pdf", help="Report format")

    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        sys.exit(0)

    commands = {
        "status": cmd_status,
        "modules": cmd_modules,
        "profiles": cmd_profiles,
        "scan": cmd_scan,
        "findings": cmd_findings,
        "report": cmd_report,
    }
    commands[args.command](args)


if __name__ == "__main__":
    main()
