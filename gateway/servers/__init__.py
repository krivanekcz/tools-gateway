"""Registry of integrations the gateway can host.

Each integration is a module exposing::

    def register(mcp: FastMCP, config: dict, data_dir: pathlib.Path) -> None

It should register its tools with a name prefix (e.g. ``mikrotik_``) so that
tools from different integrations never collide.
"""

from __future__ import annotations

import importlib
from types import ModuleType

REGISTRY: dict[str, str] = {
    "mikrotik": "gateway.servers.mikrotik",
    "kodi": "gateway.servers.kodi",
    "sophos": "gateway.servers.sophos",
    "pihole": "gateway.servers.pihole",
    "suricata": "gateway.servers.suricata",
}


def load(name: str) -> ModuleType:
    try:
        module_path = REGISTRY[name]
    except KeyError:
        known = ", ".join(sorted(REGISTRY))
        raise ValueError(f"Unknown integration '{name}'. Known: {known}") from None
    return importlib.import_module(module_path)
