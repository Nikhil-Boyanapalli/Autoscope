from __future__ import annotations

import asyncio
import json
from typing import Iterable, List, Set

from .utils import run_command, RateLimiter
from .logger import AuditLogger


async def _run_subfinder(domain: str, audit: AuditLogger | None = None) -> List[str]:
    res = await run_command(["subfinder", "-silent", "-d", domain], timeout=60, audit=audit)
    if res.returncode != 0:
        return []
    return [line.strip() for line in res.stdout.splitlines() if line.strip()]


async def _run_amass(domain: str, audit: AuditLogger | None = None) -> List[str]:
    res = await run_command(["amass", "enum", "-passive", "-d", domain], timeout=120, audit=audit)
    if res.returncode != 0:
        return []
    return [line.strip() for line in res.stdout.splitlines() if line.strip()]


async def _run_crtsh(domain: str, limiter: RateLimiter | None = None) -> List[str]:
    # minimal passive query using crt.sh JSON
    import aiohttp

    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    try:
        if limiter:
            await limiter.wait()
        async with aiohttp.ClientSession() as session:
            async with session.get(url, timeout=30) as resp:
                if resp.status != 200:
                    return []
                data = await resp.text()
                try:
                    arr = json.loads(data)
                except Exception:
                    return []
                out: Set[str] = set()
                for item in arr:
                    name = item.get("name_value", "")
                    for part in name.split("\n"):
                        p = part.strip().lower()
                        if p and "*" not in p:
                            out.add(p)
                return sorted(out)
    except Exception:
        return []


def _is_domain(item: str) -> bool:
    return any(c.isalpha() for c in item) and "." in item and "/" not in item


async def discover(inputs: Iterable[str], rate_limit: float | None = None, audit: AuditLogger | None = None) -> List[str]:
    """Passive discovery for domain inputs via subfinder/amass/crt.sh."""
    domains = [i.strip() for i in inputs if _is_domain(i)]
    results: Set[str] = set(domains)
    limiter = RateLimiter(rate_limit)

    tasks = []
    for d in domains:
        tasks.append(_run_subfinder(d, audit=audit))
        tasks.append(_run_amass(d, audit=audit))
        tasks.append(_run_crtsh(d, limiter))

    for coro in asyncio.as_completed(tasks):
        try:
            subs = await coro
        except Exception:
            subs = []
        for s in subs:
            results.add(s)
    return sorted(results)


