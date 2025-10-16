from __future__ import annotations

import importlib
import pkgutil
from typing import List

from . import __path__ as plugins_path  # type: ignore[attr-defined]
from . import Plugin


def load_plugins() -> List[Plugin]:
    loaded: List[Plugin] = []
    for finder, name, ispkg in pkgutil.iter_modules(plugins_path):
        if name == "loader":
            continue
        try:
            mod = importlib.import_module(f"autoscope.plugins.{name}")
            for attr in dir(mod):
                obj = getattr(mod, attr)
                if isinstance(obj, type) and issubclass(obj, Plugin) and obj is not Plugin:
                    loaded.append(obj())
        except Exception:
            continue
    return loaded


