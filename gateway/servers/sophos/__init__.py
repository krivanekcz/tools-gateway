"""Sophos Firewall (SFOS) integration over the XML API, read-only.

Only <Get> requests are ever built (see api.build_get), and the firewall user should
have a read-only administrator profile as well. Secret-looking fields (passwords,
pre-shared keys, private keys, tokens) are replaced with '***' in every result.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any, Literal

import anyio
from mcp.server.fastmcp import FastMCP

from .api import CertPins, Firewall, Settings, SophosClient, SophosError, Transport, make_https_transport

log = logging.getLogger("gateway.sophos")

# Entity names for sophos_get. The XML API has many more; Sophos documents them per
# entity in the API reference (docs.sophos.com, "Sophos Firewall API").
KNOWN_ENTITIES: dict[str, list[str]] = {
    "rules": ["FirewallRule", "FirewallRuleGroup", "NATRule", "LocalServiceACL"],
    "network": ["Interface", "VLAN", "Alias", "LAG", "Zone", "UnicastRoute", "GatewayHost",
                "SDWANPolicyRoute", "DNS", "DNSHostEntry", "DHCPServer"],
    "objects": ["IPHost", "IPHostGroup", "FQDNHost", "FQDNHostGroup", "MACHost", "Services", "ServiceGroup"],
    "vpn": ["VPNIPSecConnection", "VPNProfile", "SSLTunnelAccessSettings", "SSLVPNPolicy"],
    "users": ["User", "UserGroup", "AdministrationProfile", "AuthenticationServer"],
    "system": ["AdminSettings", "HAConfigure", "Time", "SyslogServers", "Certificate",
               "CertificateAuthority", "BackupRestore"],
}

# Entities counted by sophos_overview (missing/unsupported ones are reported, not fatal).
OVERVIEW = ["FirewallRule", "NATRule", "Interface", "VLAN", "Zone", "IPHost", "Services",
            "VPNIPSecConnection", "User", "UnicastRoute"]

Criteria = Literal["like", "=", "!="]


def _name(rec: dict[str, Any]) -> str:
    n = rec.get("Name")
    return n if isinstance(n, str) else ""


def register(mcp: FastMCP, config: dict[str, Any], data_dir: Path, transport: Transport | None = None) -> None:
    settings = Settings.from_dict(config.get("settings"))
    firewalls = {n: Firewall.from_dict(n, d or {}, settings) for n, d in (config.get("firewalls") or {}).items()}
    if not firewalls:
        log.warning("sophos: no firewalls configured")
    send = transport or make_https_transport(CertPins(data_dir / "known_certs.json"))

    def client(name: str) -> SophosClient:
        try:
            return SophosClient(firewalls[name], settings, send)
        except KeyError:
            raise ValueError(f"Unknown firewall '{name}'. Configured: {', '.join(firewalls)}") from None

    async def get(name: str, entity: str, name_filter: str | None = None,
                  criteria: str = "like") -> list[dict[str, Any]]:
        c = client(name)
        return await anyio.to_thread.run_sync(c.get, entity, name_filter, criteria)

    @mcp.tool()
    def sophos_list_firewalls() -> list[dict[str, Any]]:
        """List the configured Sophos firewalls (name, description, address, TLS check)."""
        return [{"name": fw.name, "description": fw.description, "address": f"{fw.host}:{fw.port}",
                 "username": fw.username,
                 "tls": "pinned fingerprint" if fw.tls_fingerprint else fw.tls_verify}
                for fw in firewalls.values()]

    @mcp.tool()
    def sophos_entities() -> dict[str, list[str]]:
        """Common XML API entity names to use with sophos_get, grouped by area.

        The API has more; names are case-sensitive (e.g. FirewallRule, not firewallrule)."""
        return KNOWN_ENTITIES

    @mcp.tool()
    async def sophos_get(firewall: str, entity: str, name_filter: str | None = None,
                         criteria: Criteria = "like", limit: int = 100,
                         names_only: bool = False) -> dict[str, Any]:
        """Read configuration records of one entity type from a Sophos firewall (XML API <Get>).

        entity: XML API entity, e.g. FirewallRule, NATRule, Interface, VLAN, Zone, IPHost,
        Services, VPNIPSecConnection, User, LocalServiceACL (see sophos_entities).
        name_filter/criteria: filter on the record Name ('like' = contains).
        names_only: return just the record names (cheap way to see what exists).
        Secrets are redacted."""
        records = await get(firewall, entity, name_filter, criteria)
        limit = max(1, min(int(limit), 1000))
        if names_only:
            return {"entity": entity, "total": len(records), "names": [_name(r) for r in records][:limit]}
        return {"entity": entity, "total": len(records), "truncated": len(records) > limit,
                "records": records[:limit]}

    @mcp.tool()
    async def sophos_overview(firewall: str) -> dict[str, Any]:
        """Counts of the main configuration objects on a firewall (rules, NAT, interfaces,
        VLANs, zones, hosts, services, IPsec, users, routes), to get oriented quickly."""
        out: dict[str, Any] = {"firewall": firewall, "counts": {}, "errors": {}}
        for entity in OVERVIEW:
            try:
                out["counts"][entity] = len(await get(firewall, entity))
            except SophosError as exc:
                if "login failed" in str(exc) or "cannot reach" in str(exc) or "TLS" in str(exc):
                    raise
                out["errors"][entity] = str(exc)
        if not out["errors"]:
            del out["errors"]
        return out

    @mcp.tool()
    async def sophos_compare(entity: str, firewall_a: str, firewall_b: str,
                             name_filter: str | None = None) -> dict[str, Any]:
        """Compare one entity type between two firewalls by record Name: which names exist
        on only one side, and which exist on both but differ."""
        a = {(_name(r) or str(i)): r for i, r in enumerate(await get(firewall_a, entity, name_filter))}
        b = {(_name(r) or str(i)): r for i, r in enumerate(await get(firewall_b, entity, name_filter))}
        differ = sorted(n for n in a.keys() & b.keys() if a[n] != b[n])
        return {
            "entity": entity,
            f"only_on_{firewall_a}": sorted(a.keys() - b.keys()),
            f"only_on_{firewall_b}": sorted(b.keys() - a.keys()),
            "differ": differ,
            "identical": len(a.keys() & b.keys()) - len(differ),
        }
