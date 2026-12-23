"""Live state of a Sophos firewall over SNMPv3 (SFOS-FIREWALL-MIB, IF-MIB). Reads only.

Only SNMPv3 with authentication and encryption is supported: v1/v2c send the community
string and all data in clear text. OIDs are numeric, so no MIB files are needed.
"""

from __future__ import annotations

import asyncio
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Awaitable, Callable

BASE = "1.3.6.1.4.1.2604.5.1"
AUTH = {"SHA256": "usmHMAC192SHA256AuthProtocol", "SHA512": "usmHMAC384SHA512AuthProtocol"}
MAX_VALUES = 5000

INFO = {"1.1": "name", "1.2": "model", "1.3": "firmware", "1.5": "webcat_version", "1.6": "ips_version",
        "2.1": "date"}
USAGE = {"2.4.1": "disk_mb", "2.4.2": "disk_percent", "2.5.1": "memory_mb", "2.5.2": "memory_percent",
         "2.5.3": "swap_mb", "2.5.4": "swap_percent", "2.6": "live_users"}
SERVICES = ["pop3", "imap4", "smtp", "ftp", "http", "antivirus", "antispam", "dns", "ha", "ips", "apache",
            "ntp", "tomcat", "ssl_vpn", "ipsec_vpn", "database", "network", "garner", "drouting", "sshd", "dgd"]
SERVICE_STATE = ["untouched", "stopped", "initializing", "running", "exiting", "dead", "frozen", "unregistered"]
LICENCES = ["base_firewall", "network_protection", "web_protection", "email_protection",
            "web_server_protection", "sandstorm_zero_day", "enhanced_support", "enhanced_plus_support",
            "central_orchestration"]
LICENCE_STATE = ["none", "evaluating", "not subscribed", "subscribed", "expired", "deactivated"]
HA_STATE = ["not applicable", "auxiliary", "standalone", "primary", "faulty", "ready"]
TUNNEL_TYPE = {1: "host-to-host", 2: "site-to-site", 3: "tunnel-interface"}
TUNNEL_STATE = ["inactive", "active", "partially active"]

IF_COLUMNS = {"1.3.6.1.2.1.2.2.1.2": "name", "1.3.6.1.2.1.2.2.1.8": "status",
              "1.3.6.1.2.1.2.2.1.14": "in_errors", "1.3.6.1.2.1.2.2.1.20": "out_errors",
              "1.3.6.1.2.1.31.1.1.1.6": "in_octets", "1.3.6.1.2.1.31.1.1.1.10": "out_octets"}
IF_STATUS = {1: "up", 2: "down", 3: "testing", 4: "unknown", 5: "dormant", 6: "not present", 7: "lower layer down"}
CPU_LOAD = "1.3.6.1.2.1.25.3.3.1.2"  # HOST-RESOURCES-MIB; the Sophos MIB has no CPU usage


class SnmpError(RuntimeError):
    pass


@dataclass
class SnmpTarget:
    host: str
    username: str
    auth_password: str = field(repr=False)
    priv_password: str = field(repr=False)
    port: int = 161
    auth: str = "SHA256"
    timeout: float = 3
    retries: int = 2

    @classmethod
    def from_dict(cls, where: str, host: str, d: dict[str, Any],
                  secret: Callable[[str, dict[str, Any], str], str | None]) -> "SnmpTarget":
        auth_pw, priv_pw = (secret(where, d, k) for k in ("auth_password", "priv_password"))
        if not (d.get("username") and auth_pw and priv_pw):
            raise ValueError(f"{where}: snmp needs username, auth_password_env and priv_password_env "
                             "(SNMPv3 with encryption)")
        auth = str(d.get("auth", "SHA256")).upper().replace("-", "")
        if auth not in AUTH:
            raise ValueError(f"{where}: snmp auth must be one of {sorted(AUTH)}")
        return cls(host=str(d.get("host", host)), username=str(d["username"]), auth_password=auth_pw,
                   priv_password=priv_pw, port=int(d.get("port", 161)), auth=auth,
                   timeout=float(d.get("timeout", 3)))


# (target, subtree OIDs) -> {oid: int | str}
Walk = Callable[[SnmpTarget, list[str]], Awaitable[dict[str, Any]]]


async def walk(t: SnmpTarget, roots: list[str]) -> dict[str, Any]:
    from pysnmp.hlapi.v3arch import asyncio as h

    engine = h.SnmpEngine()
    auth = h.UsmUserData(t.username, t.auth_password, t.priv_password,
                         authProtocol=getattr(h, AUTH[t.auth]), privProtocol=h.usmAesCfb128Protocol)
    out: dict[str, Any] = {}
    try:
        try:
            target = await h.UdpTransportTarget.create((t.host, t.port), timeout=t.timeout, retries=t.retries)
        except Exception as exc:
            raise SnmpError(f"SNMP: cannot resolve {t.host}: {exc}") from None
        for root in roots:
            prefix, oid = root + ".", root
            while len(out) < MAX_VALUES:
                err, status, _, binds = await h.bulk_cmd(
                    engine, auth, target, h.ContextData(), 0, 25,
                    h.ObjectType(h.ObjectIdentity(oid)), lookupMib=False)
                if err:
                    raise SnmpError(f"SNMP {t.host}:{t.port}: {err} (check the SNMPv3 user, its passwords and "
                                    "algorithms, and that SNMP is allowed from this host)")
                if status:
                    break
                previous = oid
                for name, value in binds:
                    oid = str(name)
                    kind = type(value).__name__
                    if not oid.startswith(prefix) or kind in ("EndOfMibView", "NoSuchObject", "NoSuchInstance"):
                        oid = ""
                        break
                    out[oid] = _plain(value, kind)
                if not oid or oid == previous:
                    break
        return out
    finally:
        engine.close_dispatcher()


def _plain(value: Any, kind: str) -> Any:
    if kind == "IpAddress":
        return value.prettyPrint()
    try:
        return int(value)
    except (TypeError, ValueError):
        pass
    return bytes(value).decode("utf-8", "replace").strip("\0 ") if hasattr(value, "asOctets") else str(value)


def _enum(names: list[str] | dict[int, str], v: Any) -> Any:
    if isinstance(names, dict):
        return names.get(v, v)
    return names[v] if isinstance(v, int) and 0 <= v < len(names) else v


def _text(v: Any) -> str:
    return str(v)  # an all-digit DisplayString (a tunnel named "123") is converted to int


def _table(data: dict[str, Any], entry: str) -> dict[str, dict[int, Any]]:
    """{row index: {column: value}} for one table entry OID."""
    rows: dict[str, dict[int, Any]] = {}
    for oid, value in data.items():
        if oid.startswith(entry + "."):
            col, _, index = oid[len(entry) + 1:].partition(".")
            rows.setdefault(index, {})[int(col)] = value
    return rows


def decode(data: dict[str, Any]) -> dict[str, Any]:
    def g(oid: str) -> Any:
        return data.get(f"{BASE}.{oid}.0")

    device = {k: _text(g(o)) for o, k in INFO.items() if g(o) not in (None, "")}
    if (ticks := g("2.2")) is not None:
        device["uptime"] = str(timedelta(seconds=int(ticks) // 100))
    out: dict[str, Any] = {"device": device, "usage": {k: g(o) for o, k in USAGE.items() if g(o) is not None}}
    cpu = [v for o, v in sorted(data.items()) if o.startswith(CPU_LOAD + ".")]
    if cpu:
        out["usage"]["cpu_percent"] = round(sum(cpu) / len(cpu), 1)
    for oid, key in (("9.1", "npu_temperature_c"), ("9.2", "cpu_temperature_c")):
        if g(oid):
            out["usage"][key] = g(oid) / 10
    fans = [r.get(2) for r in _table(data, f"{BASE}.9.3.1").values()]
    if fans:
        out["fans_rpm"] = fans
    psu = [_enum({1: "up", 2: "down"}, r.get(2)) for r in _table(data, f"{BASE}.9.4.1").values()]
    if psu:
        out["power_supplies"] = psu
    out["services"] = {n: _enum(SERVICE_STATE, g(f"3.{i}")) for i, n in enumerate(SERVICES, 1)
                       if g(f"3.{i}") is not None}
    if g("4.1") is not None:
        out["ha"] = {"enabled": g("4.1") == 1}
        if g("4.1") == 1:
            out["ha"].update(this_device=_enum(HA_STATE, g("4.4")), peer=_enum(HA_STATE, g("4.5")),
                             mode=g("4.6"))
    out["licences"] = {n: {"status": _enum(LICENCE_STATE, g(f"5.{i}.1")), "expires": _text(g(f"5.{i}.2") or "")}
                       for i, n in enumerate(LICENCES, 1) if g(f"5.{i}.1") is not None}
    out["ipsec_tunnels"] = [
        {"name": _text(r.get(2, "")), "policy": _text(r.get(4, "")), "type": _enum(TUNNEL_TYPE, r.get(6)),
         "enabled": r.get(10) == 1, "status": _enum(TUNNEL_STATE, r.get(9)), "active_tunnels": r.get(8)}
        for r in _table(data, f"{BASE}.6.1.1.1.1").values()]
    return out


def findings(live: dict[str, Any], now: datetime | None = None) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []

    def add(sev: str, text: str) -> None:
        out.append({"severity": sev, "finding": text})

    use = live["usage"]
    for key, warn, bad in (("disk_percent", 80, 90), ("memory_percent", 85, 95), ("cpu_percent", 80, 95)):
        v = use.get(key)
        if v is not None and v >= warn:
            add("high" if v >= bad else "medium", f"{key.split('_')[0]} usage is {v} %")
    for name, state in live["services"].items():
        if state in ("dead", "frozen"):
            add("high", f"service {name} is {state}")
    for t in live["ipsec_tunnels"]:
        if t["enabled"] and t["status"] != "active":
            add("medium", f"IPsec connection {t['name']} is enabled but {t['status']}")
    if "faulty" in (live.get("ha", {}).get("this_device"), live.get("ha", {}).get("peer")):
        add("high", "an HA cluster member is faulty")
    if "down" in live.get("power_supplies", []):
        add("medium", "a power supply is down (or not connected)")
    for name, lic in live["licences"].items():
        if lic["status"] == "expired":
            add("medium", f"licence {name} has expired ({lic['expires']})")
        elif lic["status"] in ("subscribed", "evaluating") and (exp := parse_date(lic["expires"])):
            days = (exp - (now or datetime.now(timezone.utc))).days
            if 0 <= days <= 30:
                add("medium", f"licence {name} expires in {days} days ({lic['expires']})")
    return out


def parse_date(text: str) -> datetime | None:
    text = re.sub(r"\s+", " ", text).strip()
    for fmt in ("%b %d %Y", "%Y-%m-%d", "%d %b %Y", "%B %d, %Y", "%b %d, %Y"):
        try:
            return datetime.strptime(text, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    return None


async def live_status(t: SnmpTarget, do_walk: Walk = walk) -> dict[str, Any]:
    data = await do_walk(t, [f"{BASE}.{s}" for s in ("1", "2", "3", "4", "5", "6.1.1.1", "9")] + [CPU_LOAD])
    if not any(o.startswith(BASE) for o in data):
        raise SnmpError(f"SNMP {t.host}: answered, but without any Sophos (SFOS-FIREWALL-MIB) data")
    live = decode(data)
    live["findings"] = findings(live)
    return live


def _interfaces(data: dict[str, Any]) -> dict[str, dict[str, Any]]:
    rows: dict[str, dict[str, Any]] = {}
    for oid, value in data.items():
        for col, name in IF_COLUMNS.items():
            if oid.startswith(col + "."):
                rows.setdefault(oid[len(col) + 1:], {})[name] = value
    return rows


async def traffic(t: SnmpTarget, seconds: float, do_walk: Walk = walk) -> list[dict[str, Any]]:
    """Current throughput per interface from two counter samples."""
    a, t0 = _interfaces(await do_walk(t, list(IF_COLUMNS))), time.monotonic()
    await asyncio.sleep(seconds)
    b, t1 = _interfaces(await do_walk(t, [c for c, n in IF_COLUMNS.items() if n.endswith("octets")])), time.monotonic()
    out = []
    for index, row in a.items():
        d = {"interface": _text(row.get("name", index)), "status": _enum(IF_STATUS, row.get("status"))}
        for key, label in (("in_octets", "in_mbit_s"), ("out_octets", "out_mbit_s")):
            if key in row and key in b.get(index, {}):
                d[label] = round(max(0, b[index][key] - row[key]) * 8 / (t1 - t0) / 1e6, 3)
        d.update(in_errors=row.get("in_errors"), out_errors=row.get("out_errors"))
        out.append(d)
    if not out:
        raise SnmpError(f"SNMP {t.host}: no interface counters (IF-MIB)")
    return sorted(out, key=lambda d: -(d.get("in_mbit_s", 0) + d.get("out_mbit_s", 0)))
