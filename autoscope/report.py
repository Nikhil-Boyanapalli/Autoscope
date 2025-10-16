from __future__ import annotations

from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List
import json
import csv


@dataclass
class Meta:
    run_id: str
    input_file: str
    mode: str
    autoscope_version: str


def default_run_id() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def write_json_report(output_dir: Path, payload: Dict[str, Any]) -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    out = output_dir / "autoscope.json"
    out.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return out


def write_markdown_report(output_dir: Path, payload: Dict[str, Any]) -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    out = output_dir / "autoscope.md"
    lines: List[str] = ["# AutoScope Report", ""]
    summary = payload.get("summary", {})
    for k, v in summary.items():
        lines.append(f"- {k}: {v}")
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return out


def write_csv_report(output_dir: Path, payload: Dict[str, Any]) -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    out = output_dir / "autoscope.csv"
    fields = ["identifier", "type", "resolved_ips", "live", "services"]
    with out.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        for t in payload.get("targets", []):
            writer.writerow({
                "identifier": t.get("identifier"),
                "type": t.get("type"),
                "resolved_ips": ";".join(t.get("resolved_ips", [])),
                "live": t.get("live", False),
                "services": ";".join(str(s.get("port")) for s in t.get("services", [])),
            })
    return out


