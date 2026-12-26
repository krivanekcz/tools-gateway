"""Pi-hole v6 integration over its REST API.

Reading is always allowed. Turning blocking on/off needs ``allow_control: true``;
changing domain rules and updating the block lists needs ``allow_modify: true``.
Pi-hole's own settings are never changed, and nothing can flush logs or restart DNS.
"""

from __future__ import annotations

import logging
import re
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Literal

from mcp.server.fastmcp import FastMCP

from . import rules
from .api import PiholeClient, PiholeError, Server, Settings, seg

log = logging.getLogger("gateway.pihole")

RuleType = Literal["allow", "deny"]
Match = Literal["exact", "subdomains", "regex"]
DAY = 86400
GRAVITY_MAX_AGE_DAYS = 8  # Pi-hole updates its lists weekly
ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def when(ts: float | None) -> str | None:
    return datetime.fromtimestamp(ts).astimezone().isoformat(timespec="seconds") if ts else None


def clean(d: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in d.items() if v not in (None, "", [])}


def gravity_lines(output: str) -> list[str]:
    """Gravity's output without the terminal codes it uses to redraw progress lines."""
    return [ln for ln in (ANSI.sub("", raw).strip() for raw in re.split(r"[\r\n]+", output)) if ln]


def query_row(q: dict[str, Any]) -> dict[str, Any]:
    client = q.get("client") or {}
    reply = q.get("reply") or {}
    return clean({
        "time": when(q.get("time")), "client": client.get("ip"), "client_name": client.get("name"),
        "type": q.get("type"), "domain": q.get("domain"), "status": q.get("status"),
        "blocked_cname": q.get("cname"), "reply": reply.get("type"), "upstream": q.get("upstream"),
    })


def register(mcp: FastMCP, config: dict[str, Any], data_dir: Path, transport=None) -> None:
    settings = Settings.from_dict(config.get("settings"))
    clients = {n: PiholeClient(Server.from_dict(n, d or {}), settings, transport)
               for n, d in (config.get("servers") or {}).items()}
    if not clients:
        log.warning("pihole: no servers configured")

    def get(name: str) -> PiholeClient:
        try:
            return clients[name]
        except KeyError:
            raise ValueError(f"Unknown Pi-hole '{name}'. Configured: {', '.join(clients)}") from None

    def controllable(name: str) -> PiholeClient:
        c = get(name)
        if not c.server.allow_control:
            raise PermissionError(f"{name}: control is disabled (set allow_control: true in the gateway config)")
        return c

    def modifiable(name: str) -> PiholeClient:
        c = get(name)
        if not c.server.allow_modify:
            raise PermissionError(f"{name}: changes are disabled (set allow_modify: true in the gateway config)")
        return c

    async def groups(c: PiholeClient) -> dict[int, str]:
        return {g["id"]: g["name"] for g in (await c.get("groups")).get("groups", [])}

    def rule_row(r: dict[str, Any], names: dict[int, str]) -> dict[str, Any]:
        return clean({
            "domain": r.get("domain"), "type": r.get("type"), "kind": r.get("kind"), "enabled": r.get("enabled"),
            "comment": r.get("comment"), "groups": [names.get(g, str(g)) for g in r.get("groups") or []],
            "modified": when(r.get("date_modified")),
        })

    def list_row(r: dict[str, Any], names: dict[int, str]) -> dict[str, Any]:
        return clean({
            "address": r.get("address"), "type": r.get("type"), "enabled": r.get("enabled"),
            "comment": r.get("comment"), "groups": [names.get(g, str(g)) for g in r.get("groups") or []],
            "domains": r.get("number"), "invalid_domains": r.get("invalid_domains") or None,
            "updated": when(r.get("date_updated")),
        })

    # ----------------------------------------------------------- read tools

    @mcp.tool()
    def pihole_list_servers() -> list[dict[str, Any]]:
        """List the Pi-hole DNS servers this gateway knows, and what each allows."""
        return [{"name": c.server.name, "url": c.server.url, "description": c.server.description,
                 "control_allowed": c.server.allow_control, "modify_allowed": c.server.allow_modify}
                for c in clients.values()]

    @mcp.tool()
    async def pihole_overview(server: str) -> dict[str, Any]:
        """Pi-hole health and today's statistics: blocking state, queries, share blocked, active
        clients, upstream servers with response times, block list size and age, versions with
        available updates, diagnosis messages, and findings that need attention."""
        c = get(server)
        summary = await c.get("stats/summary")
        blocking = await c.get("dns/blocking")
        ups = await c.get("stats/upstreams")
        versions = (await c.get("info/version")).get("version") or {}
        messages = (await c.get("info/messages")).get("messages") or []
        q, gravity = summary.get("queries") or {}, summary.get("gravity") or {}

        findings = []
        if blocking.get("blocking") != "enabled":
            timer = blocking.get("timer")
            findings.append(f"blocking is {blocking.get('blocking')}"
                            + (f", changes back in {round(timer)} s" if timer else ""))
        age = (time.time() - gravity["last_update"]) / DAY if gravity.get("last_update") else None
        if age is None or age > GRAVITY_MAX_AGE_DAYS:
            findings.append("block lists were never updated" if age is None
                            else f"block lists are {age:.0f} days old")
        failed = {k: q.get("replies", {}).get(k, 0) for k in ("SERVFAIL", "REFUSED")}
        total = q.get("total") or 0
        if total and sum(failed.values()) / total > 0.05:
            findings.append(f"many failed answers: {failed}")
        vers = {}
        for part, v in versions.items():
            local, remote = v.get("local"), v.get("remote")
            local = local.get("version") if isinstance(local, dict) else local
            remote = remote.get("version") if isinstance(remote, dict) else remote
            if local:
                vers[part] = clean({"installed": local, "latest": remote})
        # In Docker the image is what gets updated; its parts follow.
        for part in (["docker"] if "docker" in vers else list(vers)):
            if vers[part].get("latest") not in (None, vers[part]["installed"]):
                findings.append(f"update available for {part}: {vers[part]['installed']} -> {vers[part]['latest']}")
        if messages:
            findings.append(f"{len(messages)} diagnosis message(s)")
        return {
            "blocking": blocking.get("blocking"),
            "findings": findings,
            "last_24h": {
                "queries": total, "blocked": q.get("blocked"),
                "percent_blocked": round(q.get("percent_blocked") or 0, 1),
                "cached": q.get("cached"), "forwarded": q.get("forwarded"),
                "unique_domains": q.get("unique_domains"),
                "status": {k: v for k, v in (q.get("status") or {}).items() if v},
                "replies": {k: v for k, v in (q.get("replies") or {}).items() if v},
            },
            "clients": summary.get("clients"),
            "upstreams": [clean({"name": u.get("name"), "ip": u.get("ip"),
                                 "port": u["port"] if u.get("port", -1) > 0 else None,
                                 "queries": u.get("count"),
                                 "avg_response_ms": round(((u.get("statistics") or {}).get("response") or 0) * 1000, 1)
                                 or None})
                          for u in ups.get("upstreams", [])],
            "block_lists": {"domains": gravity.get("domains_being_blocked"),
                            "updated": when(gravity.get("last_update"))},
            "versions": vers,
            "messages": [clean({"time": when(m.get("timestamp")), "type": m.get("type"),
                                "message": m.get("plain") or m.get("message")}) for m in messages],
        }

    @mcp.tool()
    async def pihole_top(
        server: str,
        what: Literal["domains", "blocked_domains", "clients", "blocked_clients"] = "blocked_domains",
        hours: float | None = None,
        limit: int = 15,
    ) -> dict[str, Any]:
        """Most queried or most blocked domains, or the busiest / most blocked clients.
        hours: look this far back in the long-term database; leave out for the last 24 hours."""
        kind = "clients" if what.endswith("clients") else "domains"
        params: dict[str, Any] = {"blocked": what.startswith("blocked_"), "count": max(1, min(int(limit), 200))}
        path = f"stats/top_{kind}"
        if hours is not None:
            now = int(time.time())
            path = f"stats/database/top_{kind}"
            params |= {"from": now - int(hours * 3600), "until": now}
        res = await get(server).get(path, **params)
        return {"total_queries": res.get("total_queries"), "blocked_queries": res.get("blocked_queries"),
                what: [clean(r) for r in res.get(kind, [])]}

    @mcp.tool()
    async def pihole_queries(
        server: str,
        client: str = "",
        domain: str = "",
        blocked_only: bool = False,
        status: str = "",
        type: str = "",
        hours: float = 24,
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        """Search the DNS query log, newest first.

        client: IP address or host name; domain: name. Both accept * wildcards (*.example.com).
        blocked_only: only queries Pi-hole blocked.
        status: one exact status, e.g. GRAVITY (block list), DENYLIST, REGEX, FORWARDED, CACHE.
        type: A, AAAA, HTTPS, PTR...  hours: how far back; over 24 reads the long-term database.
        The log shows what people in the household look up: ask narrowly.
        """
        now = time.time()
        params: dict[str, Any] = {
            "from": int(now - hours * 3600), "until": int(now) + 1,
            "length": max(1, min(int(limit), 500)), "start": max(0, int(offset)),
            "domain": domain.strip().lower() or None, "status": status.strip().upper() or None,
            "type": type.strip().upper() or None, "upstream": "blocklist" if blocked_only else None,
            "disk": True if hours > 24 else None,
        }
        if client.strip():
            is_ip = all(ch in "0123456789abcdefABCDEF.:*" for ch in client.strip()) and any(ch in client for ch in ".:")
            params["client_ip" if is_ip else "client_name"] = client.strip()
        res = await get(server).get("queries", **params)
        return {"matching": res.get("recordsFiltered"), "queries": [query_row(q) for q in res.get("queries", [])]}

    @mcp.tool()
    async def pihole_check_domain(server: str, domain: str) -> dict[str, Any]:
        """Why is a domain blocked (or not)? Finds every rule and block list that matches it, says
        which one wins, and shows its latest queries with their real outcome. Use this first
        when a site or app doesn't work. A domain can also be blocked through a CNAME it points to
        (blocked_cname in the queries): then check that name as well."""
        c = get(server)
        name = rules.check_domain(domain)
        search = (await c.get(f"search/{seg(name)}", N=50)).get("search") or {}
        names = await groups(c)
        blocking = (await c.get("dns/blocking")).get("blocking")
        recent = await c.get("queries", domain=name, length=10)
        result, reason = rules.verdict(search)
        return {
            "domain": name, "result": result, "reason": reason, "blocking": blocking,
            "note": "Rules and lists only apply to clients in the same group; "
                    "a query's own status is what really happened.",
            "matching_rules": [rule_row(r, names) for r in search.get("domains") or []],
            "matching_lists": [list_row(r, names) for r in search.get("gravity") or []],
            "recent_queries": [query_row(q) for q in recent.get("queries", [])],
        }

    @mcp.tool()
    async def pihole_rules(server: str) -> dict[str, Any]:
        """The configured allow/deny domain rules (exact and regex), the subscribed block lists with
        their size and last update, and the groups they apply to."""
        c = get(server)
        names = await groups(c)
        return {
            "domains": [rule_row(r, names) for r in (await c.get("domains")).get("domains", [])],
            "lists": [list_row(r, names) for r in (await c.get("lists")).get("lists", [])],
            "groups": list(names.values()),
        }

    @mcp.tool()
    async def pihole_clients(server: str, limit: int = 100) -> dict[str, Any]:
        """Devices seen on the network (MAC, vendor, IPs, names, query count, last query), and the
        clients that have their own group assignment in Pi-hole."""
        c = get(server)
        names = await groups(c)
        devices = (await c.get("network/devices", max_devices=max(1, min(int(limit), 500)), max_addresses=5))
        configured = (await c.get("clients")).get("clients", [])
        return {
            "devices": [clean({
                "mac": d.get("hwaddr"), "vendor": d.get("macVendor"),
                "addresses": [clean({"ip": i.get("ip"), "name": i.get("name")}) for i in d.get("ips") or []],
                "queries": d.get("numQueries"), "first_seen": when(d.get("firstSeen")),
                "last_query": when(d.get("lastQuery")),
            }) for d in devices.get("devices", [])],
            "configured_clients": [clean({
                "client": x.get("client"), "name": x.get("name"), "comment": x.get("comment"),
                "groups": [names.get(g, str(g)) for g in x.get("groups") or []],
            }) for x in configured],
        }

    @mcp.tool()
    async def pihole_dns_settings(server: str) -> dict[str, Any]:
        """Pi-hole's DNS settings, read-only: upstream servers, local DNS records (hosts, CNAME),
        conditional forwarding, DNSSEC, listening mode, cache, blocking mode and rate limit."""
        dns = ((await get(server).get("config/dns")).get("config") or {}).get("dns") or {}
        keys = ("upstreams", "hosts", "cnameRecords", "revServers", "domain", "dnssec", "interface",
                "listeningMode", "queryLogging", "domainNeeded", "bogusPriv", "CNAMEdeepInspect",
                "blockTTL", "blocking", "specialDomains", "cache", "rateLimit")
        return {k: dns[k] for k in keys if k in dns}

    # -------------------------------------------------------- control tools

    @mcp.tool()
    async def pihole_set_blocking(server: str, enabled: bool, minutes: float | None = None) -> dict[str, Any]:
        """Turn ad blocking on, or off for a while (needs allow_control). It affects every device
        on the network; DNS itself keeps working.
        minutes: required to turn it off (at most 1440); blocking then comes back by itself."""
        c = controllable(server)
        if enabled:
            res = await c.post("dns/blocking", {"blocking": True, "timer": None})
        else:
            if minutes is None or not 0 < minutes <= 1440:
                raise ValueError("turning blocking off needs 'minutes' between 0 and 1440")
            now = await c.get("dns/blocking")
            # With a timer, Pi-hole would turn a permanent "off" into "on" when it runs out.
            if now.get("blocking") == "disabled" and not now.get("timer"):
                return {"blocking": "disabled", "note": "already off without a time limit, nothing changed"}
            res = await c.post("dns/blocking", {"blocking": False, "timer": round(minutes * 60)})
        return clean({"blocking": res.get("blocking"), "seconds_left": res.get("timer")})

    # --------------------------------------------------------- modify tools

    @mcp.tool()
    async def pihole_add_domain(
        server: str,
        domain: str,
        type: RuleType,
        match: Match = "exact",
        comment: str = "",
        group: str = "Default",
    ) -> dict[str, Any]:
        """Add an allow or deny rule (needs allow_modify). It works at once, without a list update.

        match: exact = only this name; subdomains = the name and everything under it;
               regex = 'domain' is a Pi-hole regular expression.
        group: the rule applies to clients in this group.
        Deny regexes that would block unrelated ordinary domains are refused. Prefer the
        narrowest rule: to unblock a site, allow the exact name found by pihole_check_domain.
        """
        c = modifiable(server)
        if match == "exact":
            value = rules.check_domain(domain)
        else:
            value = rules.subdomain_regex(domain) if match == "subdomains" else domain.strip()
            if not value:
                raise ValueError("empty regex")
            if type == "deny":
                rules.check_deny_regex(value)
        names = await groups(c)
        ids = [i for i, n in names.items() if n.lower() == group.lower()]
        if not ids:
            raise ValueError(f"Unknown group '{group}'. Groups: {', '.join(names.values())}")
        kind = "exact" if match == "exact" else "regex"
        res = await c.post(f"domains/{type}/{kind}", {"domain": value, "comment": comment or None,
                                                       "groups": ids, "enabled": True})
        added = [r for r in res.get("domains", []) if r.get("domain") == value]
        return {"added": [rule_row(r, names) for r in added] or value}

    @mcp.tool()
    async def pihole_remove_domain(server: str, domain: str, type: RuleType,
                                   kind: Literal["exact", "regex"] = "exact") -> dict[str, Any]:
        """Remove one allow or deny rule (needs allow_modify). domain, type and kind exactly as
        pihole_rules shows them. Returns the removed rule, so it can be added again."""
        c = modifiable(server)
        value = domain.strip()
        found = [r for r in (await c.get(f"domains/{type}/{kind}")).get("domains", []) if r.get("domain") == value]
        if not found:
            raise PiholeError(f"{server}: no {type}/{kind} rule '{value}'")
        names = await groups(c)
        await c.request("DELETE", f"domains/{type}/{kind}/{seg(value)}")
        return {"removed": rule_row(found[0], names)}

    @mcp.tool()
    async def pihole_update_lists(server: str) -> dict[str, Any]:
        """Download the subscribed block lists again and rebuild the blocking database, like
        `pihole -g` (needs allow_modify). Can take a few minutes. Not needed after adding rules."""
        c = modifiable(server)
        lines = gravity_lines(await c.update_gravity())
        after = (await c.get("stats/summary")).get("gravity") or {}
        return {"problems": [ln for ln in lines if ln.startswith("[✗]")],
                "domains": after.get("domains_being_blocked"), "updated": when(after.get("last_update")),
                "output_end": lines[-15:]}
