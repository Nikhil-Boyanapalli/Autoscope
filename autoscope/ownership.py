from __future__ import annotations

import ipaddress
from typing import Dict, Iterable, Optional

import aiohttp


async def _rdap_ip(ip: str) -> Optional[dict]:
    url = f"https://rdap.apnic.net/ip/{ip}"
    try:
        async with aiohttp.ClientSession() as session:
            async with session.get(url, timeout=20) as resp:
                if resp.status != 200:
                    return None
                return await resp.json()
    except Exception:
        return None


async def _rdap_domain(domain: str) -> Optional[dict]:
    url = f"https://rdap.org/domain/{domain}"
    try:
        async with aiohttp.ClientSession() as session:
            async with session.get(url, timeout=20) as resp:
                if resp.status != 200:
                    return None
                return await resp.json()
    except Exception:
        return None


def _confidence_from_rdap(data: dict) -> str:
    # naive heuristic based on country/network name presence
    if not data:
        return "low"
    score = 0
    if data.get("name"):
        score += 1
    if data.get("country"):
        score += 1
    if data.get("handle"):
        score += 1
    if score >= 2:
        return "high"
    if score == 1:
        return "medium"
    return "low"


async def classify_ownership(identifiers: Iterable[str], rate_limit: float | None = None) -> Dict[str, dict]:
    """Classify ownership using RDAP. Returns a dict mapping identifier to RDAP snippet."""
    from .utils import RateLimiter
    limiter = RateLimiter(rate_limit)
    out: Dict[str, dict] = {}
    for i in identifiers:
        try:
            ipaddress.ip_address(i)
            await limiter.wait()
            data = await _rdap_ip(i)
        except ValueError:
            await limiter.wait()
            data = await _rdap_domain(i)
        entry = data or {}
        entry["ownership_confidence"] = _confidence_from_rdap(entry)
        out[i] = entry
    return out


