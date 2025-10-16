from __future__ import annotations

import asyncio
import socket
from typing import Dict, Iterable, List

import aiohttp


async def _http_head(session: aiohttp.ClientSession, url: str, timeout: float) -> bool:
    try:
        async with session.head(url, timeout=timeout, allow_redirects=False) as resp:
            return 200 <= resp.status < 500
    except Exception:
        return False


async def _tcp_connect(host: str, port: int, timeout: float) -> bool:
    try:
        fut = asyncio.open_connection(host, port)
        reader, writer = await asyncio.wait_for(fut, timeout=timeout)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return True
    except Exception:
        return False


async def _check_one_host(host: str, timeout: float) -> bool:
    # Try HTTP/HTTPS HEAD first
    conn = aiohttp.TCPConnector(ssl=False)
    async with aiohttp.ClientSession(connector=conn) as session:
        if await _http_head(session, f"http://{host}", timeout):
            return True
        if await _http_head(session, f"https://{host}", timeout):
            return True
    # Try a few common TCP ports
    for port in (80, 443, 22, 53, 3389):
        if await _tcp_connect(host, port, timeout):
            return True
    return False


async def check_liveness(items: Iterable[str], concurrency: int = 20, timeout: float = 3.0) -> Dict[str, bool]:
    sem = asyncio.Semaphore(concurrency)
    results: Dict[str, bool] = {}

    async def run(host: str) -> None:
        async with sem:
            results[host] = await _check_one_host(host, timeout)

    await asyncio.gather(*(run(i) for i in items))
    return results


