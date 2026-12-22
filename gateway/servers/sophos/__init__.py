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

from . import audit as audit_mod
from . import summary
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
Severity = Literal["high", "medium", "low", "info"]

# Errors that mean the firewall can't be used at all (vs. one entity not being readable).
FATAL = ("login failed", "cannot reach", "TLS", "certificate", "API access", "HTTP ")


def _fatal(exc: Exception) -> bool:
    return any(k in str(exc) for k in FATAL)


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

    async def get_many(name: str, entities: list[str]) -> dict[str, list[dict[str, Any]] | None]:
        """Read several entities (4 at a time); an unreadable entity becomes None."""
        client(name)  # unknown firewall -> error before any request
        out: dict[str, list[dict[str, Any]] | None] = {}
        limiter = anyio.CapacityLimiter(4)
        fatal: list[Exception] = []

        async def one(entity: str) -> None:
            async with limiter:
                try:
                    out[entity] = await get(name, entity)
                except SophosError as exc:
                    out[entity] = None
                    if _fatal(exc):
                        fatal.append(exc)

        async with anyio.create_task_group() as tg:
            for e in entities:
                tg.start_soon(one, e)
        if fatal:
            raise fatal[0]
        return out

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

    @mcp.tool()
    async def sophos_firewall_rules(firewall: str, name_filter: str | None = None,
                                    include_disabled: bool = True) -> dict[str, Any]:
        """Firewall rules in their evaluation order, one compact row each: position, name,
        status, type (Network/User), action, source/destination zones and networks, services,
        identity (user rules), logging, IPS and other security features when set.
        Missing source/destination/service means Any. name_filter: substring of the rule name."""
        recs = await get(firewall, "FirewallRule")
        rows = summary.firewall_rules(recs, name_filter, include_disabled)
        return {"firewall": firewall, "total": len(recs), "shown": len(rows), "rules": rows}

    @mcp.tool()
    async def sophos_nat_rules(firewall: str, name_filter: str | None = None,
                               include_disabled: bool = True) -> dict[str, Any]:
        """NAT rules in order: kind (DNAT/SNAT/both), original source/destination/service and
        what they are translated to, outbound interfaces. name_filter: substring of the name."""
        recs = await get(firewall, "NATRule")
        rows = summary.nat_rules(recs, name_filter, include_disabled)
        return {"firewall": firewall, "total": len(recs), "shown": len(rows), "rules": rows}

    @mcp.tool()
    async def sophos_admin_access(firewall: str) -> dict[str, Any]:
        """Who can reach and administer the firewall: services enabled per zone (device
        access), local service ACL exception rules, admin console ports and login security,
        administrator accounts with their profile and whether OTP covers them, OTP settings."""
        d = await get_many(firewall, ["Zone", "LocalServiceACL", "AdminSettings", "User", "OTPSettings"])
        otp = summary.otp_state((d.get("OTPSettings") or [{}])[0])
        adm = (d.get("AdminSettings") or [{}])[0]
        return {
            "firewall": firewall,
            "zones": summary.zone_access(d.get("Zone") or []),
            "acl_exceptions": summary.acl_rows(d.get("LocalServiceACL") or []),
            "web_admin": adm.get("WebAdminSettings"),
            "login_security": adm.get("LoginSecurity"),
            "password_policy": adm.get("PasswordComplexitySettings"),
            "administrators": summary.admins(d.get("User") or [], otp),
            "otp": otp,
            "unreadable": sorted(k for k, v in d.items() if v is None),
        }

    @mcp.tool()
    async def sophos_vpn(firewall: str) -> dict[str, Any]:
        """VPN overview: IPsec connections (type, remote, authentication, networks, the
        policy's phase 1/2 algorithms and DH groups), SSL VPN server settings and SSL VPN
        policies (members, full tunnel, permitted networks)."""
        d = await get_many(firewall, ["VPNIPSecConnection", "VPNProfile", "SSLTunnelAccessSettings",
                                      "SSLVPNPolicy"])
        profiles = summary.ipsec_profiles(d.get("VPNProfile") or [])
        ssl = (d.get("SSLTunnelAccessSettings") or [{}])[0]
        policies = []
        for p in summary.unwrap(d.get("SSLVPNPolicy") or [], "TunnelPolicy"):
            policies.append({
                "name": p.get("Name", ""), "description": p.get("Description", ""),
                "members": summary.names(p.get("PolicyMembers"), "Member"),
                "full_tunnel": summary.enabled(p.get("UseAsDefaultGateway")),
                "networks": summary.names(p.get("PermittedNetworkResourcesIPv4"), "Resource"),
            })
        return {
            "firewall": firewall,
            "ipsec": summary.ipsec_connections(d.get("VPNIPSecConnection") or [], profiles),
            "ssl_vpn_server": {k: ssl.get(k) for k in (
                "Protocol", "Port", "OverrideHostName", "IPLeaseRange", "SubnetMask", "EncryptionAlgorithm",
                "AuthenticationAlgorithm", "Keysize", "KeyLifetime", "DisconnectIdlePeerAfter") if k in ssl},
            "ssl_vpn_policies": policies,
            "unreadable": sorted(k for k, v in d.items() if v is None),
        }

    @mcp.tool()
    async def sophos_interfaces(firewall: str) -> dict[str, Any]:
        """Physical interfaces, VLANs and aliases: zone, IP/netmask, link status, gateway."""
        d = await get_many(firewall, ["Interface", "VLAN", "Alias"])
        return {"firewall": firewall,
                "interfaces": summary.interfaces(d.get("Interface") or [], d.get("VLAN") or [],
                                                 d.get("Alias") or []),
                "unreadable": sorted(k for k, v in d.items() if v is None)}

    @mcp.tool()
    async def sophos_security_audit(firewall: str, min_severity: Severity = "info") -> dict[str, Any]:
        """Heuristic security audit of a Sophos firewall's configuration, with severity,
        evidence and a recommended fix per finding. Checks admin access from WAN (device
        access, ACL exceptions to countries/Any), OTP for admins/SSL VPN/VPN portal, login
        security and password policy, risky firewall rules (any-any, from WAN without IPS, no
        logging, disabled), services published by DNAT (remote access/file services to the
        internet), IPsec/SSL VPN crypto, spoof/DoS protection, ATP, hotfix and pattern
        updates, backups, SNMP v1/v2, AD over plain LDAP, PPTP users. Live state (firmware
        version, tunnel status, logs) is not available through the XML API."""
        data = await get_many(firewall, audit_mod.ENTITIES)
        findings = audit_mod.audit(data)
        limit = audit_mod.SEVERITY_ORDER[min_severity]
        counts: dict[str, int] = {}
        for f in findings:
            counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        return {"firewall": firewall, "counts": counts,
                "findings": [f for f in findings if audit_mod.SEVERITY_ORDER[f["severity"]] <= limit]}
