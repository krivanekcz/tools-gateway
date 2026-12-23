import datetime

import anyio
import pytest
from mcp.server.fastmcp import FastMCP

from gateway.servers import sophos as sophos_mod
from gateway.servers.sophos import api, snmp

FW = {"host": "192.0.2.1", "username": "ro", "password": "x"}
SNMP_FW = {**FW, "snmp": {"username": "u", "auth_password": "authpass1234", "priv_password": "privpass1234"}}


def make(tmp_path, firewalls, samples=None):
    async def walk(target, roots):
        data = samples.pop(0) if len(samples) > 1 else samples[0]
        return {o: v for o, v in data.items() if any(o.startswith(r + ".") for r in roots)}
    mcp = FastMCP("t")
    sophos_mod.register(mcp, {"firewalls": firewalls}, tmp_path, transport=lambda *a: "", snmp_walk=walk)
    return mcp


def call(mcp, name, args):
    async def go():
        return (await mcp.call_tool(name, args))[1]
    return anyio.run(go)


def test_snmp_config(tmp_path):
    with pytest.raises(ValueError, match="SNMPv3"):
        make(tmp_path, {"fw1": {**FW, "snmp": {"username": "u"}}})
    with pytest.raises(ValueError, match="auth must be"):
        make(tmp_path, {"fw1": {**FW, "snmp": {**SNMP_FW["snmp"], "auth": "MD5"}}})
    assert "pass1234" not in repr(api.Firewall.from_dict("a", SNMP_FW, api.Settings()).snmp)
    names = {t.name for t in anyio.run(make(tmp_path, {"fw1": FW}).list_tools)}
    assert "sophos_get" in names and "sophos_live_status" not in names


def test_live_status(tmp_path):
    b = snmp.BASE
    soon = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=10)).strftime("%b %d %Y")
    data = {f"{b}.1.3.0": "22.0.3", f"{b}.2.2.0": 8640000, f"{b}.2.4.2.0": 93, f"{b}.2.6.0": 12,
            f"{b}.3.15.0": 3, f"{b}.3.10.0": 5, f"{b}.4.1.0": 1, f"{b}.4.4.0": 3, f"{b}.4.5.0": 4,
            f"{b}.5.1.1.0": 3, f"{b}.5.1.2.0": soon, f"{b}.9.2.0": 455,
            f"{snmp.CPU_LOAD}.1": 10, f"{snmp.CPU_LOAD}.2": 20}
    for i, (name, status, active) in enumerate([("Bratislava", 0, 1), (123, 1, 1), ("old", 0, 0)], 1):
        for col, v in ((2, name), (6, 2), (8, 1), (9, status), (10, active)):
            data[f"{b}.6.1.1.1.1.{col}.{i}"] = v
    mcp = make(tmp_path, {"fw1": SNMP_FW, "fw2": FW}, [data])
    r = call(mcp, "sophos_live_status", {"firewall": "fw1"})
    assert r["device"]["firmware"] == "22.0.3" and r["device"]["uptime"] == "1 day, 0:00:00"
    assert r["usage"]["cpu_percent"] == 15 and r["usage"]["cpu_temperature_c"] == 45.5
    assert r["services"] == {"ips": "dead", "ipsec_vpn": "running"} and r["ha"]["peer"] == "faulty"
    assert [t["status"] for t in r["ipsec_tunnels"]] == ["inactive", "active", "inactive"]
    text = str(r["findings"])
    assert all(s in text for s in ("disk usage is 93", "ips is dead", "Bratislava", "HA cluster", "expires in"))
    assert "old" not in text and len(r["findings"]) == 5
    with pytest.raises(Exception, match="No SNMP"):
        call(mcp, "sophos_live_status", {"firewall": "fw2"})


def test_live_traffic(tmp_path):
    def sample(n):
        return {"1.3.6.1.2.1.2.2.1.2.1": "Port1", "1.3.6.1.2.1.2.2.1.8.1": 1,
                "1.3.6.1.2.1.31.1.1.1.6.1": n, "1.3.6.1.2.1.31.1.1.1.10.1": 5}
    mcp = make(tmp_path, {"fw1": SNMP_FW}, [sample(0), sample(1_250_000)])
    row = call(mcp, "sophos_live_traffic", {"firewall": "fw1", "seconds": 1})["interfaces"][0]
    assert row["interface"] == "Port1" and 8 < row["in_mbit_s"] <= 10 and row["out_mbit_s"] == 0
