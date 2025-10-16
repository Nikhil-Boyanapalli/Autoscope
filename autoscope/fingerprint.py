from __future__ import annotations

from typing import Dict, Iterable, List

from .utils import run_command
from .logger import AuditLogger


async def _whatweb(url: str, audit: AuditLogger | None = None) -> List[str]:
    res = await run_command(["whatweb", "--log-brief", "-q", url], timeout=60, audit=audit)
    if res.returncode != 0:
        return []
    # whatweb output format: URL [Tech1][Tech2] ...
    parts = res.stdout.strip().split(" ")
    techs: List[str] = []
    for p in parts:
        if p.startswith("[") and p.endswith("]"):
            techs.append(p.strip("[]"))
    return techs


async def fingerprint_services(services: Dict[str, List[int]], audit: AuditLogger | None = None) -> Dict[str, List[str]]:
    out: Dict[str, List[str]] = {}
    for host, ports in services.items():
        techs: List[str] = []
        for port in ports:
            scheme = "https" if port == 443 else "http"
            url = f"{scheme}://{host}:{port}"
            try:
                t = await _whatweb(url, audit=audit)
                techs.extend(t)
            except Exception:
                continue
        out[host] = sorted(set(techs))
    return out


