import json
import os
from datetime import datetime, timedelta

import anyio
import pytest
from mcp.server.fastmcp import FastMCP

from gateway.servers import suricata
from gateway.servers.suricata import eve, rules

HOME = "203.0.113.5"
NOW = datetime.now().astimezone()
RULES = r'''alert tcp $HOME_NET any -> $EXTERNAL_NET 25 (msg:"LOCAL Outbound SMTP\; spam"; flags:S,12; reference:url,example.org/a; classtype:trojan-activity; sid:1000002; rev:1;)
# alert http any any -> any any (msg:"ET Old CVE-2020-1234"; content:"a|3b|(b)"; sid:2000001; rev:3;)
alert http any any -> any any (msg:"ET New CVE-2026-9999 attempt"; sid:20000010; rev:1;)
'''


def stamp(minutes_ago):
    return (NOW - timedelta(minutes=minutes_ago)).strftime("%Y-%m-%dT%H:%M:%S.%f%z")


def alert(minutes_ago, sid=1, severity=2, src="198.51.100.7", dst=HOME, dport=80, **extra):
    return {"timestamp": stamp(minutes_ago), "event_type": "alert", "src_ip": src, "src_port": 4000,
            "dest_ip": dst, "dest_port": dport, "proto": "TCP",
            "alert": {"action": "allowed", "signature_id": sid, "signature": f"Sig {sid}", "category": "Misc",
                      "severity": severity},
            "flow": {"src_ip": src, "dest_ip": dst, "pkts_toserver": 1, "pkts_toclient": 0}, **extra}


def stats(minutes_ago, uptime, packets, drops=0, failed=0):
    return {"timestamp": stamp(minutes_ago), "event_type": "stats", "stats": {
        "uptime": uptime, "capture": {"kernel_packets": packets, "kernel_drops": drops},
        "decoder": {"bytes": packets * 500},
        "detect": {"engines": [{"rules_loaded": 10, "rules_failed": failed}], "alert_queue_overflow": 0}}}


def write(path, items, mtime_minutes_ago=0):
    path.write_text("".join(json.dumps(i, separators=(",", ":")) + "\n" for i in items))
    t = (NOW - timedelta(minutes=mtime_minutes_ago)).timestamp()
    os.utime(path, (t, t))


@pytest.fixture
def env(tmp_path):
    for d in ("log", "rules", "etc", "data"):
        (tmp_path / d).mkdir()
    (tmp_path / "rules/suricata.rules").write_text(RULES)
    (tmp_path / "etc/disable.conf").write_text("group:x.rules\n")
    (tmp_path / "etc/update.yaml").write_text("secret-code: abc123\n")
    mcp = FastMCP("t")
    suricata.register(mcp, {"sensors": {"wan": {
        "log_dir": str(tmp_path / "log"), "rules_dir": str(tmp_path / "rules"), "etc_dir": str(tmp_path / "etc"),
        "home_net": [HOME + "/32"]}}}, tmp_path / "data")

    def call(tool, **args):
        async def run():
            return await mcp._tool_manager.call_tool(tool, {"sensor": "wan", **args})
        return anyio.run(run)
    return tmp_path, call


def test_alerts_across_files_newest_first(env):
    tmp, call = env
    write(tmp / "log/eve-b.json", [alert(3000, 1), alert(100, 2)], 100)
    write(tmp / "log/eve-a.json", [alert(50, 3), alert(10, 4)])
    with (tmp / "log/eve-a.json").open("a") as fh:
        fh.write('{"timestamp":"2027","event_type":"alert","al')  # being written
    res = call("suricata_alerts")
    assert [a["sid"] for a in res["alerts"]] == [4, 3, 2] and res["matching"] == 3
    res = call("suricata_alerts", limit=1, offset=1)
    assert [a["sid"] for a in res["alerts"]] == [3] and res["matching"] == 3
    assert call("suricata_alerts", offset=10)["alerts"] == []
    assert call("suricata_alerts", hours=100)["matching"] == 4


@pytest.mark.parametrize("args,sids", [
    ({"severity": 1}, [2]), ({"severity": 2}, [2, 1]), ({"sid": 3}, [3]), ({"ip": "192.0.2.0/24"}, [2]),
    ({"ip": "198.51.100.7"}, [3, 1]), ({"port": 25}, [2]), ({"text": "sig 3"}, [3]),
])
def test_filters(env, args, sids):
    tmp, call = env
    write(tmp / "log/eve.json", [alert(30, 1), alert(20, 2, 1, HOME, "192.0.2.9", 25), alert(10, 3, 3)])
    assert [a["sid"] for a in call("suricata_alerts", **args)["alerts"]] == sids


def test_bad_input(env):
    tmp, call = env
    write(tmp / "log/eve.json", [alert(1)])
    for args, msg in (({"ip": "nope"}, "not an IP"), ({"hours": 0}, "hours"), ({"sensor": "x"}, "Unknown sensor")):
        with pytest.raises(Exception, match=msg):
            call("suricata_alerts", **args)


def test_alert_details(env):
    tmp, call = env
    write(tmp / "log/eve.json", [alert(5, src=HOME, dst="2001:db8::1", http={"url": "/" + "a" * 900},
                                       payload="c2VjcmV0", packet="eA==")])
    a = call("suricata_alerts")["alerts"][0]
    assert a["destination"] == "[2001:db8::1]:80" and a["connection"]["opened_by"] == "home"
    assert len(a["http"]["url"]) == eve.MAX_TEXT + 1 and "payload" not in a and "packet" not in a


def test_top(env):
    tmp, call = env
    write(tmp / "log/eve.json", [alert(30, 1), alert(20, 1), alert(10, 2, src=HOME, dst="192.0.2.9", dport=25)])
    top = call("suricata_top")["top"]
    assert [(t["sid"], t["alerts"]) for t in top] == [(1, 2), (2, 1)]
    assert {t["external_ip"] for t in call("suricata_top", by="external_ip")["top"]} == {"198.51.100.7", "192.0.2.9"}
    assert sum(t["alerts"] for t in call("suricata_top", by="hour")["top"]) == 3
    assert call("suricata_top", by="destination_port", sid=2)["top"][0]["destination_port"] == "TCP/25"


def test_overview_healthy_and_restart(env):
    tmp, call = env
    write(tmp / "log/eve.json", [stats(16, 1000, 5000), stats(11, 1300, 6000), stats(6, 100, 300),
                                 alert(5), stats(1, 400, 800)])
    res = call("suricata_overview")
    assert res["findings"] == [] and res["alerts"]["by_severity"] == {"2": 1}
    t = res["traffic"]
    assert (t["packets"], t["restarts"], t["packets_last_interval"]) == (1000 + 300 + 500, 1, 500)


@pytest.mark.parametrize("items,finding", [
    ([alert(5)], "no engine statistics"),
    ([stats(60, 300, 10), stats(55, 600, 20)], "probably stopped"),
    ([stats(6, 300, 10), stats(1, 600, 10)], "no packets"),
    ([stats(6, 300, 10), stats(1, 600, 110, 50)], "dropped"),
    ([stats(1, 600, 10, failed=2)], "2 rule"),
    ([stats(1, 600, 10), alert(1, severity=1)], "severity 1"),
])
def test_overview_findings(env, items, finding):
    tmp, call = env
    write(tmp / "log/eve.json", items)
    assert any(finding in f for f in call("suricata_overview")["findings"])


def test_old_rules(env):
    tmp, call = env
    write(tmp / "log/eve.json", [stats(1, 600, 10)])
    old = (NOW - timedelta(days=9)).timestamp()
    os.utime(tmp / "rules/suricata.rules", (old, old))
    assert call("suricata_overview")["findings"] == ["rules are 9 days old"]


def test_missing_logs(env):
    with pytest.raises(Exception, match="mounted"):
        env[1]("suricata_overview")


def test_rules(env):
    tmp, call = env
    write(tmp / "log/eve.json", [alert(5, 1000002)])
    r = call("suricata_rule", sid=1000002)
    assert r["signature"] == "LOCAL Outbound SMTP; spam" and r["enabled"] and r["alerts_last_7_days"] == 1
    assert r["references"] == ["url,example.org/a"]
    off = call("suricata_rule", sid=2000001)
    assert not off["enabled"] and off["rule"].startswith("alert http")
    with pytest.raises(Exception, match="no rule 200000"):
        call("suricata_rule", sid=200000)
    assert call("suricata_search_rules", text="cve attempt")["matching"] == 1
    assert call("suricata_search_rules", text="CVE-2020-1234")["matching"] == 0
    assert call("suricata_search_rules", text="CVE-2020-1234", enabled_only=False)["rules"][0]["sid"] == 2000001


def test_config(env):
    res = env[1]("suricata_config")
    assert res == {"disable.conf": "group:x.rules\n", "update.yaml": "secret-code: (hidden)\n"}
