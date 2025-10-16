from __future__ import annotations

import asyncio
from typing import Dict, Iterable, List
from pathlib import Path

import dns.resolver

from .utils import TTLCache


async def _resolve_one(resolver: dns.resolver.Resolver, hostname: str) -> List[str]:
    addrs: List[str] = []
    try:
        ans = await asyncio.get_event_loop().run_in_executor(None, resolver.resolve, hostname, "A")
        addrs.extend([r.to_text() for r in ans])
    except Exception:
        pass
    try:
        ans6 = await asyncio.get_event_loop().run_in_executor(None, resolver.resolve, hostname, "AAAA")
        addrs.extend([r.to_text() for r in ans6])
    except Exception:
        pass
    return addrs


async def resolve_hostnames(hostnames: Iterable[str], cache_path: str | None = None) -> Dict[str, List[str]]:
    cache = TTLCache(Path(cache_path) if cache_path else Path(".autoscope_cache.json"), ttl_seconds=86400)
    resolver = dns.resolver.Resolver()
    out: Dict[str, List[str]] = {}
    tasks = []
    for h in hostnames:
        cached = cache.get(f"dns:{h}")
        if cached is not None:
            out[h] = list(cached)
            continue
        tasks.append((h, _resolve_one(resolver, h)))

    for host, coro in tasks:
        addrs = await coro
        out[host] = addrs
        cache.set(f"dns:{host}", addrs)

    return out


