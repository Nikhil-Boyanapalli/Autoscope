from __future__ import annotations

from typing import Dict, Iterable, List, Optional

from .utils import run_command
from .logger import AuditLogger


def _nmap_args_for_mode(mode: str) -> List[str]:
    if mode == "fast":
        return ["-Pn", "-T4", "-F", "-oG", "-"]
    if mode == "deep":
        return ["-sS", "-sV", "-A", "-Pn", "-T4", "-oG", "-"]
    return ["-sS", "-Pn", "-p", "1-1024", "-T4", "-oG", "-"]


def _parse_greppable(output: str) -> Dict[str, List[int]]:
    result: Dict[str, List[int]] = {}
    for line in output.splitlines():
        line = line.strip()
        if not line.startswith("Host:"):
            continue
        # Example: Host: 1.2.3.4 ()  Ports: 22/open/tcp//ssh///, 80/open/tcp//http///
        try:
            parts = line.split("Ports:")
            host_part = parts[0]
            ports_part = parts[1] if len(parts) > 1 else ""
            host_ip = host_part.split()[1]
            open_ports: List[int] = []
            for p in ports_part.split(","):
                p = p.strip()
                if "/open/" in p:
                    try:
                        portnum = int(p.split("/")[0])
                        open_ports.append(portnum)
                    except Exception:
                        pass
            result[host_ip] = sorted(set(open_ports))
        except Exception:
            continue
    return result


async def scan_targets(
    targets: Iterable[str],
    mode: str = "default",
    batch_size: int = 50,
    audit: Optional[AuditLogger] = None,
) -> Dict[str, List[int]]:
    targets_list = [t for t in targets]
    if not targets_list:
        return {}

    all_results: Dict[str, List[int]] = {}
    args = _nmap_args_for_mode(mode)

    for i in range(0, len(targets_list), batch_size):
        batch = targets_list[i : i + batch_size]
        cmd = ["nmap", *args, *batch]
        if audit:
            audit.log({"event": "exec", "cmd": cmd})
        res = await run_command(cmd, timeout=600)
        if audit:
            audit.log({"event": "result", "cmd": cmd, "rc": res.returncode})
        if res.returncode == 0 and res.stdout:
            parsed = _parse_greppable(res.stdout)
            all_results.update(parsed)
    return all_results


