from __future__ import annotations

import asyncio
import json
import shlex
import time
from pathlib import Path
from typing import Any, Awaitable, Callable, Dict, Iterable, List, Optional


async def gather_with_semaphore(concurrency: int, tasks: Iterable[Callable[[], Awaitable[Any]]]) -> List[Any]:
    sem = asyncio.Semaphore(concurrency)

    async def wrapped(fn: Callable[[], Awaitable[Any]]):
        async with sem:
            return await fn()

    return await asyncio.gather(*(wrapped(t) for t in tasks))


class SubprocessResult:
    def __init__(self, cmd: List[str], returncode: int, stdout: str, stderr: str) -> None:
        self.cmd = cmd
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


async def run_command(cmd: List[str], timeout: float | None = 60.0, audit: Any | None = None) -> SubprocessResult:
    """Run external command safely and capture output."""
    if audit:
        try:
            audit.log({"event": "exec", "cmd": cmd})
        except Exception:
            pass
    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()
        res = SubprocessResult(cmd, -1, "", f"timeout after {timeout}s")
        if audit:
            try:
                audit.log({"event": "result", "cmd": cmd, "rc": res.returncode})
            except Exception:
                pass
        return res
    res = SubprocessResult(cmd, proc.returncode, stdout_b.decode(errors="ignore"), stderr_b.decode(errors="ignore"))
    if audit:
        try:
            audit.log({"event": "result", "cmd": cmd, "rc": res.returncode})
        except Exception:
            pass
    return res


class TTLCache:
    def __init__(self, path: Path, ttl_seconds: int = 86400) -> None:
        self.path = path
        self.ttl = ttl_seconds
        self._data: Dict[str, Any] = {}
        self._load()

    def _load(self) -> None:
        try:
            raw = self.path.read_text(encoding="utf-8")
            self._data = json.loads(raw)
        except Exception:
            self._data = {}

    def _save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(self._data), encoding="utf-8")

    def get(self, key: str) -> Optional[Any]:
        item = self._data.get(key)
        if not item:
            return None
        ts = item.get("ts", 0)
        if time.time() - ts > self.ttl:
            return None
        return item.get("value")

    def set(self, key: str, value: Any) -> None:
        self._data[key] = {"ts": time.time(), "value": value}
        self._save()


class RateLimiter:
    def __init__(self, rate_per_sec: float | None) -> None:
        self.rate = rate_per_sec
        self._last: float = 0.0
        self._lock = asyncio.Lock()

    async def wait(self) -> None:
        if not self.rate or self.rate <= 0:
            return
        async with self._lock:
            now = time.time()
            interval = 1.0 / self.rate
            delta = now - self._last
            if delta < interval:
                await asyncio.sleep(interval - delta)
            self._last = time.time()



