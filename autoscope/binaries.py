from __future__ import annotations

import shutil
from typing import Dict, List


APT_HINTS: Dict[str, str] = {
    "subfinder": "sudo apt install -y subfinder",
    "amass": "sudo apt install -y amass",
    "nmap": "sudo apt install -y nmap",
    "whatweb": "sudo apt install -y whatweb",
}


def which(binary: str) -> bool:
    return shutil.which(binary) is not None


def check_binaries(mode: str) -> List[str]:
    """Return a list of human-readable warnings for missing binaries.

    - nmap required for modes other than 'fast'
    - whatweb optional (fingerprinting)
    - subfinder/amass optional (passive discovery has crt.sh fallback)
    """
    warnings: List[str] = []
    if mode != "fast" and not which("nmap"):
        warnings.append(f"Missing 'nmap' (required for mode={mode}). Hint: {APT_HINTS['nmap']}")
    if not which("whatweb"):
        warnings.append(f"Missing 'whatweb' (fingerprinting optional). Hint: {APT_HINTS['whatweb']}")
    if not which("subfinder"):
        warnings.append(f"Missing 'subfinder' (discovery optional). Hint: {APT_HINTS['subfinder']}")
    if not which("amass"):
        warnings.append(f"Missing 'amass' (discovery optional). Hint: {APT_HINTS['amass']}")
    return warnings


