from __future__ import annotations

from pathlib import Path
from typing import Iterable, List
import ipaddress
import re


def read_scope_file(path: Path) -> List[str]:
    """Read a scope file and return non-empty, non-comment lines.

    Skeleton only; full validation will be implemented later.
    """
    lines: List[str] = []
    for raw in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        lines.append(s)
    return lines


_DOMAIN_RE = re.compile(r"^(\*\.)?[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")


def validate_scope_items(items: List[str]) -> List[str]:
    """Return a list of invalid lines for helpful error messages."""
    invalid: List[str] = []
    for s in items:
        if s.startswith("*."):
            candidate = s[2:]
            if not _DOMAIN_RE.match(candidate):
                invalid.append(s)
            continue
        if _DOMAIN_RE.match(s):
            continue
        try:
            if "/" in s:
                ipaddress.ip_network(s, strict=False)
            else:
                ipaddress.ip_address(s)
            continue
        except ValueError:
            invalid.append(s)
    return invalid


def ensure_output_dir(base: Path | None) -> Path:
    """Return output directory path (creating if needed). Placeholder logic."""
    out = base or Path.cwd() / "autoscope_results"
    out.mkdir(parents=True, exist_ok=True)
    return out


