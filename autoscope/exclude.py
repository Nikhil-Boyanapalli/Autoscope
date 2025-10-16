from __future__ import annotations

import ipaddress
from typing import Iterable, List, Set


def parse_excludes(csv: str) -> Set[str]:
    return {s.strip().lower() for s in csv.split(',') if s.strip()}


def is_excluded(identifier: str, excludes: Set[str]) -> bool:
    ident = identifier.lower()
    if ident in excludes:
        return True
    for ex in excludes:
        if '.' in ex and ident.endswith('.' + ex):
            return True
    # CIDR/IP handling
    try:
        ident_ip = ipaddress.ip_address(ident)
        for ex in excludes:
            try:
                net = ipaddress.ip_network(ex, strict=False)
                if ident_ip in net:
                    return True
            except ValueError:
                continue
    except ValueError:
        pass
    return False


