"""Log analysis and security audit heuristics for RouterOS."""

from __future__ import annotations

import re
from collections import Counter
from typing import Any

from .parse import is_true, parse_settings, parse_terse, parse_version

# ---------------------------------------------------------------- helpers

ROS_ERROR_RE = re.compile(
    r"^(bad command name|syntax error|expected end of command|no such item|"
    r"input does not match|failure:|not enough permissions|invalid value)",
    re.I | re.M,
)


def ros_error(text: str) -> str | None:
    m = ROS_ERROR_RE.search(text or "")
    return text.strip().splitlines()[0] if m else None


IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b|\b[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}\b", re.I)
MAC_RE = re.compile(r"\b(?:[0-9A-F]{2}:){5}[0-9A-F]{2}\b", re.I)
NUM_RE = re.compile(r"\b\d+\b")


def normalise(msg: str) -> str:
    msg = MAC_RE.sub("<mac>", msg)
    msg = IP_RE.sub("<ip>", msg)
    return NUM_RE.sub("<n>", msg)


# ---------------------------------------------------------------- logs

LOGIN_FAIL_RE = re.compile(r"login failure for user (?P<user>.+?) from (?P<ip>\S+) via (?P<via>\S+)")
LOGIN_OK_RE = re.compile(r"user (?P<user>\S+) logged in from (?P<ip>\S+) via (?P<via>\S+)")
LINK_RE = re.compile(r"^(?P<iface>\S+) link (?P<state>up|down)")
SEVERE = {"critical", "error", "warning"}


def analyze_logs(entries: list[dict[str, Any]]) -> dict[str, Any]:
    topics: Counter[str] = Counter()
    severity: Counter[str] = Counter()
    fail_ip: Counter[str] = Counter()
    fail_user: Counter[str] = Counter()
    logins: Counter[str] = Counter()
    link: Counter[str] = Counter()
    patterns: Counter[str] = Counter()
    severe_recent: list[dict[str, Any]] = []

    for e in entries:
        t = e["topics"]
        topics.update(t)
        sev = SEVERE.intersection(t)
        severity.update(sev)
        if sev:
            severe_recent.append(e)
        msg = e["message"]
        patterns[(",".join(t), normalise(msg))] += 1
        if m := LOGIN_FAIL_RE.search(msg):
            fail_ip[m["ip"]] += 1
            fail_user[m["user"]] += 1
        elif m := LOGIN_OK_RE.search(msg):
            logins[f'{m["user"]} from {m["ip"]} via {m["via"]}'] += 1
        if m := LINK_RE.search(msg):
            link[f'{m["iface"]} {m["state"]}'] += 1

    flapping = sorted(
        {k.rsplit(" ", 1)[0] for k, n in link.items() if k.endswith(" down") and n >= 3}
    )
    return {
        "entries": len(entries),
        "first": entries[0]["time"] if entries else None,
        "last": entries[-1]["time"] if entries else None,
        "by_topic": dict(topics.most_common(20)),
        "by_severity": dict(severity),
        "login_failures": {
            "total": sum(fail_ip.values()),
            "by_source": dict(fail_ip.most_common(15)),
            "by_user": dict(fail_user.most_common(10)),
        },
        "successful_logins": dict(logins.most_common(15)),
        "link_events": dict(link.most_common(20)),
        "flapping_interfaces": flapping,
        "top_patterns": [
            {"count": n, "topics": tp, "pattern": p} for (tp, p), n in patterns.most_common(15)
        ],
        "recent_severe": severe_recent[-20:],
    }


# ---------------------------------------------------------------- audit

AUDIT_COMMANDS: dict[str, str] = {
    "resource": "/system resource print",
    "routerboard": "/system routerboard print",
    "services": "/ip service print terse",
    "users": "/user print terse",
    "filter": "/ip firewall filter print terse",
    "ipv6_filter": "/ipv6 firewall filter print terse",
    "ipv6_address": "/ipv6 address print terse",
    "dns": "/ip dns print",
    "neighbor": "/ip neighbor discovery-settings print",
    "mac_server": "/tool mac-server print",
    "mac_winbox": "/tool mac-server mac-winbox print",
    "bandwidth_server": "/tool bandwidth-server print",
    "upnp": "/ip upnp print",
    "socks": "/ip socks print",
    "proxy": "/ip proxy print",
    "ssh": "/ip ssh print",
    "snmp": "/snmp print",
    "snmp_community": "/snmp community print terse",
    "ntp": "/system ntp client print",
    "interface_lists": "/interface list print terse",
}


def _f(sev: str, check: str, finding: str, rec: str) -> dict[str, str]:
    return {"severity": sev, "check": check, "finding": finding, "recommendation": rec}


def security_audit(raw: dict[str, str]) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    unavailable: dict[str, str] = {}
    data: dict[str, str] = {}
    for key, out in raw.items():
        err = ros_error(out)
        if err:
            unavailable[key] = err
        else:
            data[key] = out

    info: dict[str, Any] = {}

    # --- version / firmware
    if "resource" in data:
        res = parse_settings(data["resource"])
        info["version"] = res.get("version")
        info["board"] = res.get("board-name")
        info["uptime"] = res.get("uptime")
        ver = parse_version(res.get("version", ""))
        if ver and ver[0] < 7:
            findings.append(_f("medium", "routeros-version",
                f"RouterOS {res.get('version')} (v6 only gets long-term fixes).",
                "Plan an upgrade to RouterOS v7 (stable channel) after reviewing the changelog."))
    if "routerboard" in data:
        rb = parse_settings(data["routerboard"])
        cur, upg = rb.get("current-firmware"), rb.get("upgrade-firmware")
        info["firmware"] = cur
        if cur and upg and cur != upg:
            findings.append(_f("low", "firmware",
                f"RouterBOOT firmware {cur} differs from available {upg}.",
                "Run /system routerboard upgrade and reboot."))

    # --- services
    if "services" in data:
        svcs = parse_terse(data["services"])
        exposed = []
        for s in svcs:
            # X = disabled; c = a live connection listed under the service (v7)
            if "X" in s["_flags"] or "c" in s["_flags"]:
                continue
            name = s.get("name", "?")
            # RouterOS 7.25 renamed `address` to `available-from`
            key = "available-from" if "available-from" in s else "address"
            addr = s.get(key, "")
            exposed.append(f"{name}:{s.get('port')}" + (f" ({addr})" if addr else " (any address)"))
            if "D" in s["_flags"]:
                continue  # dynamic (ipsec, detnet, ...): no address setting to recommend
            if name in {"telnet", "ftp"}:
                findings.append(_f("high", "services",
                    f"Plain-text service '{name}' is enabled.",
                    f"/ip service disable {name}"))
            elif name in {"www", "api"}:
                findings.append(_f("medium", "services",
                    f"Unencrypted service '{name}' is enabled" + ("" if addr else " for any address") + ".",
                    f"Disable it (/ip service disable {name}) or use the -ssl variant; restrict {key}=."))
            elif not addr:
                findings.append(_f("low", "services",
                    f"Service '{name}' accepts connections from any address.",
                    f"/ip service set {name} {key}=<your LAN/management subnets>"))
        info["enabled_services"] = exposed

    # --- users
    if "users" in data:
        users = parse_terse(data["users"])
        info["users"] = [f"{u.get('name')} ({u.get('group')})" + (" disabled" if "X" in u["_flags"] else "")
                         for u in users]
        if any(u.get("name") == "admin" and "X" not in u["_flags"] for u in users):
            findings.append(_f("medium", "users",
                "Default 'admin' account is enabled.",
                "Create a personal full-rights user, then disable or remove 'admin'."))

    # --- firewall
    if "filter" in data:
        rules = [r for r in parse_terse(data["filter"]) if "X" not in r["_flags"]]
        info["firewall_filter_rules"] = len(rules)
        inp = [r for r in rules if r.get("chain") == "input"]
        fwd = [r for r in rules if r.get("chain") == "forward"]
        if not any(r.get("action") == "drop" for r in inp):
            findings.append(_f("high", "firewall",
                "No drop rule in the IPv4 input chain: the router accepts traffic to itself from anywhere.",
                "Add accept established,related + LAN, then 'drop in-interface-list=!LAN' (or a final drop)."))
        if not any(r.get("action") == "drop" for r in fwd):
            findings.append(_f("high", "firewall",
                "No drop rule in the IPv4 forward chain.",
                "Drop invalid and 'connection-nat-state=!dstnat in-interface-list=WAN' traffic in forward."))
        if not any("invalid" in r.get("connection-state", "") and r.get("action") == "drop" for r in rules):
            findings.append(_f("low", "firewall",
                "No rule drops connection-state=invalid.",
                "Add 'connection-state=invalid action=drop' to input and forward."))

    if "ipv6_address" in data:
        addrs = parse_terse(data["ipv6_address"])
        has_global = any(not a.get("address", "").lower().startswith("fe80") and a.get("address")
                         and "X" not in a["_flags"] for a in addrs)
        v6rules = parse_terse(data.get("ipv6_filter", "")) if "ipv6_filter" in data else []
        v6_input_drop = any(r.get("chain") == "input" and r.get("action") == "drop"
                            and "X" not in r["_flags"] for r in v6rules)
        if has_global and not v6_input_drop:
            findings.append(_f("high", "firewall-ipv6",
                "IPv6 has global addresses but the IPv6 input chain has no drop rule.",
                "Apply the MikroTik default IPv6 firewall (input + forward) or disable IPv6."))

    # --- discovery / L2 access
    if "neighbor" in data:
        nd = parse_settings(data["neighbor"])
        lst = nd.get("discover-interface-list", "")
        if lst in {"all", ""}:
            findings.append(_f("medium", "neighbor-discovery",
                f"Neighbor discovery runs on interface list '{lst or 'all'}' (includes WAN).",
                "/ip neighbor discovery-settings set discover-interface-list=LAN"))
    for key, label in (("mac_server", "MAC telnet"), ("mac_winbox", "MAC winbox")):
        if key in data:
            ms = parse_settings(data[key])
            lst = ms.get("allowed-interface-list")
            if lst in {"all"}:
                findings.append(_f("medium", "mac-server",
                    f"{label} is allowed on all interfaces.",
                    "Set allowed-interface-list=LAN (or none) under /tool mac-server."))

    def enabled(key: str, field: str = "enabled") -> bool:
        return key in data and is_true(parse_settings(data[key]).get(field))

    if enabled("bandwidth_server"):
        findings.append(_f("low", "bandwidth-server", "Bandwidth-test server is enabled.",
                           "/tool bandwidth-server set enabled=no"))
    if enabled("dns", "allow-remote-requests"):
        findings.append(_f("medium", "dns",
            "DNS allow-remote-requests=yes: ensure port 53 is blocked from WAN in the input chain, "
            "otherwise the router is an open resolver.",
            "Verify an input drop rule covers UDP/TCP 53 from WAN."))
    if enabled("upnp"):
        findings.append(_f("low", "upnp", "UPnP is enabled (LAN devices can open ports).",
                           "Disable unless needed: /ip upnp set enabled=no"))
    if enabled("socks"):
        findings.append(_f("high", "socks", "SOCKS proxy is enabled (common malware persistence).",
                           "/ip socks set enabled=no and check /system scheduler, /system script."))
    if enabled("proxy"):
        findings.append(_f("medium", "proxy", "Web proxy is enabled.",
                           "Disable unless needed; make sure it is not reachable from WAN."))
    if "ssh" in data and not is_true(parse_settings(data["ssh"]).get("strong-crypto")):
        findings.append(_f("low", "ssh", "SSH strong-crypto is off.",
                           "/ip ssh set strong-crypto=yes"))
    if enabled("snmp"):
        comm = parse_terse(data.get("snmp_community", ""))
        if any(c.get("name") == "public" and "X" not in c["_flags"] for c in comm):
            findings.append(_f("medium", "snmp", "SNMP is enabled with community 'public'.",
                               "Disable SNMP or use a non-default community restricted by address."))
    if "ntp" in data and not enabled("ntp"):
        findings.append(_f("low", "ntp", "NTP client is disabled; log timestamps may be wrong.",
                           "/system ntp client set enabled=yes servers=pool.ntp.org"))
    if "interface_lists" in data:
        names = {i.get("name") for i in parse_terse(data["interface_lists"])}
        info["interface_lists"] = sorted(n for n in names if n)
        if not {"WAN", "LAN"} <= names:
            findings.append(_f("info", "interface-lists",
                "No WAN/LAN interface lists (firewall heuristics above may be less accurate).",
                "Using WAN/LAN interface lists makes firewall rules simpler and safer."))

    order = {"high": 0, "medium": 1, "low": 2, "info": 3}
    findings.sort(key=lambda f: order[f["severity"]])
    return {
        "info": info,
        "summary": dict(Counter(f["severity"] for f in findings)),
        "findings": findings,
        "unavailable_checks": unavailable,
        "note": "Heuristic checks; verify each finding against the full config (mikrotik_export_config).",
    }
