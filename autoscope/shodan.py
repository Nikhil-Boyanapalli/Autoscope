from __future__ import annotations

from typing import Dict, List, Optional

import aiohttp

from .utils import RateLimiter


async def shodan_host(ip: str, api_key: str, session: aiohttp.ClientSession) -> Optional[dict]:
    url = f"https://api.shodan.io/shodan/host/{ip}?key={api_key}"
    try:
        async with session.get(url, timeout=30) as resp:
            if resp.status != 200:
                return None
            return await resp.json()
    except Exception:
        return None


async def enrich_shodan(host_to_ips: Dict[str, List[str]], api_key: str, rate_limit: float | None = None) -> Dict[str, List[dict]]:
    limiter = RateLimiter(rate_limit)
    results: Dict[str, List[dict]] = {}
    async with aiohttp.ClientSession() as session:
        for host, ips in host_to_ips.items():
            host_results: List[dict] = []
            for ip in ips:
                await limiter.wait()
                data = await shodan_host(ip, api_key, session)
                if data:
                    host_results.append({"ip": ip, "data": data})
            results[host] = host_results
    return results


