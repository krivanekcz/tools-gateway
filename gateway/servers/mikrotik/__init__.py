"""MikroTik RouterOS integration (read-only, over SSH)."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

import anyio
from mcp.server.fastmcp import FastMCP

from . import analysis, guard
from .parse import parse_log, parse_settings, parse_terse, parse_version, redact
from .ssh import Router, RouterError, Settings, SSHRunner

log = logging.getLogger("gateway.mikrotik")

OVERVIEW_COMMANDS = {
    "identity": "/system identity print",
    "resource": "/system resource print",
    "routerboard": "/system routerboard print",
    "clock": "/system clock print",
    "interfaces": "/interface print terse",
    "addresses": "/ip address print terse",
    "routes": "/ip route print terse where active",
    "dhcp_client": "/ip dhcp-client print terse",
    "dhcp_leases": "/ip dhcp-server lease print terse",
}


def register(mcp: FastMCP, config: dict[str, Any], data_dir: Path) -> None:
    settings = Settings.from_dict(config.get("settings"))
    routers = {
        name: Router.from_dict(name, r or {}) for name, r in (config.get("routers") or {}).items()
    }
    if not routers:
        log.warning("mikrotik: no routers configured")
    runner = SSHRunner(settings, data_dir / "known_hosts")

    def get_router(name: str) -> Router:
        try:
            return routers[name]
        except KeyError:
            raise ValueError(f"Unknown router '{name}'. Configured: {', '.join(routers)}") from None

    async def run(router: str, commands: list[str]) -> list[str]:
        r = get_router(router)
        return await anyio.to_thread.run_sync(runner.run, r, commands)

    async def run_map(router: str, commands: dict[str, str]) -> dict[str, str]:
        outs = await run(router, list(commands.values()))
        return dict(zip(commands.keys(), outs))

    # ------------------------------------------------------------------ tools

    @mcp.tool()
    def mikrotik_list_routers() -> list[dict[str, Any]]:
        """List the MikroTik routers this gateway can reach (name, host, description)."""
        return [
            {"name": r.name, "host": r.host, "port": r.port, "description": r.description}
            for r in routers.values()
        ]

    @mcp.tool()
    async def mikrotik_overview(router: str) -> dict[str, Any]:
        """Overview of a router: identity, version, hardware, uptime, CPU/memory,
        interfaces, IP addresses, active routes, DHCP client state and leases."""
        raw = await run_map(router, OVERVIEW_COMMANDS)
        out: dict[str, Any] = {}
        for key, text in raw.items():
            if analysis.ros_error(text):
                out[key] = {"unavailable": analysis.ros_error(text)}
            elif key in {"identity", "resource", "routerboard", "clock"}:
                out[key] = parse_settings(text)
            else:
                items = parse_terse(text)
                for i in items:
                    i["_flags"] = "".join(sorted(i["_flags"]))
                out[key] = items
        return out

    @mcp.tool()
    async def mikrotik_export_config(router: str, section: str = "", verbose: bool = False) -> str:
        """Export the router configuration as a RouterOS script, with secrets hidden.

        section: optional menu path to export only part of it, e.g. "/ip firewall"
                 or "/interface wireguard". Empty = whole config.
        verbose: include default values too (much longer).
        """
        path = guard.check_path(section) if section.strip() else ""
        r = get_router(router)

        def _do() -> str:
            with runner.session(r) as exec_:
                res = parse_settings(exec_("/system resource print"))
                ver = parse_version(res.get("version", ""))
                # v7 hides sensitive values by default; v6 needs hide-sensitive.
                args = [f"{path} export" if path else "/export"]
                if ver and ver[0] < 7:
                    args.append("hide-sensitive")
                if verbose:
                    args.append("verbose")
                return exec_(" ".join(args))

        text = await anyio.to_thread.run_sync(_do)
        if err := analysis.ros_error(text):
            raise RouterError(f"{router}: export failed: {err}")
        return redact(text)

    @mcp.tool()
    async def mikrotik_get_logs(
        router: str, topic: str = "", contains: str = "", limit: int = 200
    ) -> list[dict[str, Any]]:
        """Read the router's log buffer (newest last).

        topic: only entries with this topic (e.g. "firewall", "error", "dhcp", "system").
        contains: only entries whose message contains this text (case-insensitive).
        limit: return at most this many of the newest matching entries (max 2000).
        """
        (text,) = await run(router, ["/log print terse"])
        if err := analysis.ros_error(text):
            raise RouterError(f"{router}: cannot read log: {err}")
        entries = parse_log(text)
        if topic:
            entries = [e for e in entries if topic.lower() in e["topics"]]
        if contains:
            c = contains.lower()
            entries = [e for e in entries if c in e["message"].lower()]
        return entries[-max(1, min(limit, 2000)) :]

    @mcp.tool()
    async def mikrotik_analyze_logs(router: str) -> dict[str, Any]:
        """Summarise the router's log buffer: counts by topic and severity, failed and
        successful logins (by source IP / user), interface link flaps, the most common
        message patterns and the most recent warnings/errors."""
        (text,) = await run(router, ["/log print terse"])
        if err := analysis.ros_error(text):
            raise RouterError(f"{router}: cannot read log: {err}")
        return analysis.analyze_logs(parse_log(text))

    @mcp.tool()
    async def mikrotik_security_audit(router: str) -> dict[str, Any]:
        """Run heuristic security checks: RouterOS/firmware version, exposed services,
        default admin, IPv4/IPv6 firewall input/forward drop rules, neighbor discovery,
        MAC server, DNS open resolver risk, UPnP, SOCKS/proxy, SSH crypto, SNMP, NTP.
        Returns findings sorted by severity with a recommended fix for each."""
        raw = await run_map(router, analysis.AUDIT_COMMANDS)
        return analysis.security_audit(raw)

    @mcp.tool()
    async def mikrotik_run_command(router: str, command: str) -> str:
        """Run one read-only RouterOS console command and return its raw output.

        Allowed: print / export / getall, 'monitor ... once', 'monitor-traffic ... once',
        ping/traceroute with count=1..10. No scripting ([ ] ; $ { }), no file=, no follow.
        Examples: "/interface print stats", "/ip firewall filter print stats",
        "/interface ethernet monitor ether1 once", "/ip arp print",
        "/interface wifi registration-table print", "/ip firewall connection print count-only".
        """
        cmd = guard.check(command)
        (text,) = await run(router, [cmd])
        return redact(text)

    @mcp.tool()
    async def mikrotik_ping(router: str, address: str, count: int = 4) -> str:
        """Ping an address from the router (count 1..10)."""
        addr = guard.check_host(address)
        count = max(1, min(int(count), guard.MAX_DIAG_COUNT))
        (text,) = await run(router, [f"/ping {addr} count={count}"])
        return text

    @mcp.tool()
    async def mikrotik_traceroute(router: str, address: str) -> str:
        """Traceroute to an address from the router (one probe per hop)."""
        addr = guard.check_host(address)
        (text,) = await run(router, [f"/tool traceroute {addr} count=1"])
        return text
