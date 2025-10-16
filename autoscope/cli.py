from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
import asyncio
from .io import read_scope_file, ensure_output_dir, validate_scope_items
from .logger import info, DebugLogger
from .report import write_json_report, write_markdown_report, write_csv_report
from datetime import datetime
from .discover import discover
from .resolve import resolve_hostnames
from .liveness import check_liveness
from .scan import scan_targets
from .logger import AuditLogger
from .fingerprint import fingerprint_services
from .shodan import enrich_shodan
from .plugins.loader import load_plugins
from .ownership import classify_ownership
from .exclude import parse_excludes, is_excluded
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from .binaries import check_binaries


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="autoscope",
        description="AutoScope - scope discovery, validation, liveness, scanning, and reporting",
    )
    parser.add_argument(
        "-i",
        "--input",
        type=Path,
        required=True,
        help="Path to scope file (one item per line)",
    )
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        default=None,
        help="Output directory (default ./autoscope_results/<timestamp>/)",
    )
    parser.add_argument(
        "-m",
        "--mode",
        choices=["fast", "default", "deep"],
        default="default",
        help="Scan mode",
    )
    parser.add_argument(
        "--concurrency",
        type=int,
        default=20,
        help="Max concurrent operations",
    )
    parser.add_argument(
        "--exclude",
        type=str,
        default="",
        help="CSV of domains/CIDRs to exclude",
    )
    parser.add_argument(
        "--report-format",
        type=str,
        default="json,md",
        help="CSV of formats: json,md,csv",
    )
    parser.add_argument("--no-whois", action="store_true", help="Skip WHOIS/ASN checks")
    parser.add_argument("--shodan-key", type=str, default=None, help="Shodan API key")
    parser.add_argument(
        "--assume-consent",
        action="store_true",
        help="Bypass consent prompt (lab/owned targets only)",
    )
    parser.add_argument("--rate-limit", type=float, default=None, help="Requests/sec limiter")
    parser.add_argument("--timeout", type=float, default=8.0, help="Network timeout seconds")
    parser.add_argument("--debug", action="store_true", help="Verbose debug logging")
    parser.add_argument("--version", action="version", version=f"autoscope {__version__}")
    return parser


def _consent_prompt(assume_consent: bool) -> bool:
    if assume_consent:
        return True
    banner = (
        "[bold red]WARNING[/]: AutoScope will perform network enumeration and scanning.\n"
        "Only use against systems you own or have explicit permission to test.\n"
        "Type 'YES' to continue or re-run with --assume-consent."
    )
    Console().print(Panel(banner, title="Consent Required", expand=False))
    try:
        resp = input("Continue? ")
    except EOFError:
        return False
    return resp.strip().upper() == "YES"


async def run(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if not _consent_prompt(args.assume_consent):
        info("Aborted: consent not provided.")
        return 2

    scope_items = read_scope_file(args.input)
    invalid = validate_scope_items(scope_items)
    if invalid:
        for s in invalid:
            print(f"Invalid scope line: {s}")
        return 3
    out_dir = ensure_output_dir(args.output)
    audit = AuditLogger(out_dir / "audit.log")
    debug = DebugLogger(out_dir / "debug.log") if args.debug else None
    console = Console()

    # Binary checks
    warnings = check_binaries(args.mode)
    for w in warnings:
        print(f"[warn] {w}")

    # Run minimal pipeline: discover -> resolve
    with console.status("[bold cyan]Discovering...", spinner="dots"):
        if debug:
            debug.log(f"Starting discovery for {len(scope_items)} inputs")
        discovered = await discover(scope_items, rate_limit=args.rate_limit, audit=audit)
        if debug:
            debug.log(f"Discovered {len(discovered)} hostnames")
    with console.status("[bold cyan]Resolving DNS...", spinner="dots"):
        resolved = await resolve_hostnames(discovered)
        if debug:
            debug.log(f"Resolved {sum(1 for _ in resolved)} hostnames to IPs")
    excludes = parse_excludes(args.exclude)

    # Liveness checks
    candidates = [h for h in resolved.keys() if not is_excluded(h, excludes)]
    with console.status("[bold cyan]Checking liveness...", spinner="dots"):
        live_map = await check_liveness(candidates, concurrency=args.concurrency, timeout=args.timeout)
    live_hosts = [h for h, ok in live_map.items() if ok]
    if debug:
        debug.log(f"Live hosts: {len(live_hosts)}")

    services: Dict[str, List[int]] = {}
    if args.mode != "fast" and live_hosts:
        with console.status("[bold cyan]Scanning with nmap...", spinner="dots"):
            try:
            services = await scan_targets(live_hosts, mode=args.mode, audit=audit)
                if debug:
                    debug.log(f"Services discovered across hosts: {sum(len(v) for v in services.values())}")
            except Exception as e:
                if debug:
                    debug.log(f"Scan error: {e}")
                services = {}

    # Fingerprinting
    technologies: Dict[str, List[str]] = {}
    if services:
        with console.status("[bold cyan]Fingerprinting services...", spinner="dots"):
            try:
                technologies = await fingerprint_services(services, audit=audit)
                if debug:
                    debug.log("Fingerprinting completed")
            except Exception as e:
                if debug:
                    debug.log(f"Fingerprinting error: {e}")

    # Shodan enrichment (optional)
    shodan_results = {}
    if args.shodan_key:
        with console.status("[bold cyan]Shodan enrichment...", spinner="dots"):
            try:
                shodan_results = await enrich_shodan(resolved, args.shodan_key, rate_limit=args.rate_limit)
                if debug:
                    debug.log("Shodan enrichment completed")
            except Exception as e:
                if debug:
                    debug.log(f"Shodan error: {e}")

    # Ownership / RDAP (optional; skip if --no-whois)
    ownership = {}
    if not args.no_whois:
        with console.status("[bold cyan]RDAP ownership lookups...", spinner="dots"):
            ownership = await classify_ownership(list(resolved.keys()), rate_limit=args.rate_limit)
            if debug:
                debug.log("Ownership lookups completed")

    # Minimal placeholder payload enriched with counts
    payload = {
        "meta": {
            "run_id": datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"),
            "input_file": str(args.input),
            "mode": args.mode,
            "autoscope_version": __version__,
        },
        "targets": [
            {
                "identifier": h,
                "type": "hostname",
                "resolved_ips": ips,
                "live": bool(live_map.get(h, False)),
                "services": [
                    {"port": p, "proto": "tcp"}
                    for p in services.get(h, [])
                ],
                "technologies": technologies.get(h, []),
                "whois": ownership.get(h, {}),
                "shodan": shodan_results.get(h, []),
                "notes": (["excluded"] if is_excluded(h, excludes) else []),
            }
            for h, ips in resolved.items()
        ],
        "summary": {
            "input_count": len(scope_items),
            "discovered_hostnames": len(discovered),
            "live_hosts": sum(1 for v in live_map.values() if v),
            "open_ports_total": sum(len(v) for v in services.values()),
        },
    }

    formats = [f.strip() for f in args.report_format.split(",") if f.strip()]
    if "json" in formats:
        write_json_report(out_dir, payload)
    if "md" in formats:
        write_markdown_report(out_dir, payload)
    if "csv" in formats:
        write_csv_report(out_dir, payload)

    # Final summary table
    table = Table(title="AutoScope Summary")
    table.add_column("Metric")
    table.add_column("Value")
    for k in ["input_count", "discovered_hostnames", "live_hosts", "open_ports_total"]:
        table.add_row(k, str(payload["summary"].get(k, 0)))
    console.print(table)

    info("AutoScope run completed.")
    return 0


def main(argv: list[str] | None = None) -> int:
    return asyncio.run(run(argv))


