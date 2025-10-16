# AutoScope

AutoScope is a command-line pipeline that accepts a simple scope file (domains, wildcard patterns, CIDRs, IPs), performs discovery, validates ownership/legality, enumerates live hosts and services, and produces structured, report-ready JSON and Markdown output for pentest engagement reporting.

Status: MVP pipeline implemented (discovery, resolve, liveness, scanning, ownership, reports). See `Autopscope-prompts.txt` for the full specification.

Quick start (skeleton):

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
pip install -e .
python -m autoscope --help

# Example run (lab/owned targets only)
autoscope -i examples/scope.txt -o ./results -m default --assume-consent --concurrency 30 --report-format json,md,csv --rate-limit 2
```

Flags overview:
- `-i/--input`: scope file (domains, wildcard, CIDR, IP)
- `-o/--output`: output directory (default autoscope_results)
- `-m/--mode`: `fast|default|deep` (nmap templates)
- `--concurrency`: async concurrency for liveness checks
- `--exclude`: CSV domains/CIDRs to exclude
- `--report-format`: `json,md,csv`
- `--no-whois`: skip RDAP ownership checks
- `--shodan-key`: reserved for future feature
 - `--shodan-key`: optional Shodan API key for enrichment
- `--assume-consent`: bypass prompt for lab use
- `--rate-limit`: requests/sec to external APIs (crt.sh/RDAP)
- `--timeout`: network timeout seconds
- `--debug`: write `debug.log` with progress details

Legal & Safety: Only use AutoScope against systems you own or have explicit permission to test.

License: Apache-2.0. See `LICENSE`.

Kali dependencies (install via apt):
```bash
sudo apt update
sudo apt install -y subfinder amass nmap whatweb dnsutils
```

Systemd service (example):
```ini
[Unit]
Description=AutoScope scheduled scan
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
WorkingDirectory=/opt/autoscope
ExecStart=/usr/bin/env autoscope -i /opt/autoscope/scope.txt -o /opt/autoscope/results --assume-consent -m fast

[Install]
WantedBy=multi-user.target
```

Troubleshooting:
- Missing binaries: install via apt as above; re-run and check warnings.
- Permission/consent: ensure `--assume-consent` only for lab use.
- Network blocks: set `--rate-limit` and higher `--timeout`.

Security Review Checklist:
- Confirm explicit permission to scan targets.
- Set conservative modes (`fast` first), and avoid destructive NSE scripts.
- Use exclude lists for any ranges/domains out-of-scope.
- Keep `audit.log` and `debug.log` for accountability.

Example outputs:
- See `examples/output/autoscope.json` (JSON report)
- See `examples/output/autoscope.md` (Markdown summary)
- See `examples/output/autoscope.csv` (CSV targets)

Release:
- v0.1.0: MVP per spec. To tag and push:
```bash
git tag v0.1.0
git push origin v0.1.0
```


