import json
import time
import urllib.parse
from datetime import datetime, timedelta, timezone

import anyio
import pytest
from mcp.server.fastmcp import FastMCP

from gateway.servers import sophos as sophos_mod
from gateway.servers.sophos import api, logviewer

TZ = timezone(timedelta(hours=1))
FW = {"host": "192.0.2.1", "username": "ro", "password": "p&w'1", "log_viewer": True}


def ev(age, **kw):
    t = datetime.fromtimestamp(time.time() - age, TZ)
    return {"datetime": t.strftime("%Y-%m-%d %H:%M:%S"), "tz_offset": "+0100", "device_name": "fw",
            "log_type": "Firewall", "log_component": "Firewall Rule", "log_subtype": "Allowed", "user": "", **kw}


def fail(age, user, ip):
    return ev(age, log_type="Event", log_component="VPN Portal Authentication", log_subtype="Authentication",
              status="Failed", user=user, src_ip=ip)


class FakeFirewall:
    """Numbered files of entries; answers like Log Viewer on SFOS 22."""

    def __init__(self, files, first=100):
        self.files = {first + i: sorted(f, key=lambda r: r["datetime"], reverse=True) for i, f in enumerate(files)}
        self.calls, self.login_status, self.signed_in, self.garbage = [], 200, False, False

    def __call__(self, fw, method, path, body, headers, timeout):
        q = dict(urllib.parse.parse_qsl(body or ""))
        self.calls.append((method, path, q.get("mode")))
        if path.endswith("login.jsp"):
            return 200, [("Set-Cookie", "JSESSIONID=abc; Path=/webconsole; Secure")], ""
        assert headers["Cookie"] == "JSESSIONID=abc"
        if q.get("mode") == "151":
            assert json.loads(q["json"])["password"] == fw.password
            self.signed_in = self.login_status == 200
            return 200, [], json.dumps({"status": self.login_status})
        if path.endswith("index.jsp"):
            return 200, [], "x; Cyberoam.c$rFt0k3n = 'tok1'; y"
        if path.endswith("logout.jsp"):
            self.signed_in = False
            return 302, [], ""
        assert self.signed_in and headers["X-CSRF-Token"] == "tok1" and q["mode"] == "5001"
        if self.garbage:
            return 200, [], "<html>new version</html>"
        return 200, [], json.dumps(self.logs(json.loads(q["json"])))

    def logs(self, r):
        def match(row):
            for f in r["filter"].values():
                v, k = f["value"].lower(), str(row.get(f["fieldkey"], "")).lower()
                if not f["fieldkey"]:
                    ok = any(w.startswith(v) for x in row.values() for w in str(x).lower().split())
                else:
                    ok = {"=": k == v, "<>": k != v, "like": k.startswith(v)}[f["condition"]]
                if not ok:
                    return False
            return True
        n = max(self.files)
        off = 0
        if not r["isLive"] and int(r["dbName"][:-3]) in self.files:
            n, off = int(r["dbName"][:-3]), int(r["offset"])
        out = []
        while True:
            rows = [x for x in self.files[n] if match(x)][off:]
            take = rows[:r["limit"] - len(out)]
            out += take
            off += len(take)
            if len(out) == r["limit"] or n - 1 not in self.files:
                return {"status": 200, "syslog": [json.dumps(x) for x in out], "dbName": f"{n}.db", "offset": str(off), "rowid": ""}
            n, off = n - 1, 0


@pytest.fixture
def fake():
    old = [ev(90000 + i, src_ip="10.0.0.9") for i in range(5)]
    mid = [ev(5000, src_ip="10.0.0.1", dst_port="443", fw_rule_id="5", bytes_sent="100", bytes_received="900"),
           ev(4900, src_ip="10.0.0.1", bytes_sent="7", con_event="Interim"),
           ev(4800, src_ip="198.51.100.7", dst_port="22", protocol="TCP", log_subtype="Denied"),
           ev(4700, src_ip="10.0.0.10")]
    new = [ev(60, log_type="Content Filtering", user="Denied", url="https://bob:pw@x.example/?token=abc123&x=1")]
    new += [fail(50 - i, f"user{i}", "55.55.55.56") for i in range(6)] + [fail(40, "bob", "10.0.0.2")] * 25
    return FakeFirewall([old, mid, new])


def server(fake, tmp_path, fw=FW):
    mcp = FastMCP("t")
    sophos_mod.register(mcp, {"firewalls": {"fw1": fw}}, tmp_path, transport=lambda *a: "", log_request=fake)

    def call(name, **args):
        async def go():
            return (await mcp.call_tool(name, {"firewall": "fw1", **args}))[1]
        return anyio.run(go)
    call.tools = {t.name for t in anyio.run(mcp.list_tools)}
    return call


def test_off_by_default(fake, tmp_path):
    fw = {k: v for k, v in FW.items() if k != "log_viewer"}
    assert "sophos_logs" not in server(fake, tmp_path, fw).tools
    # Only a real true turns it on, not a string such as "false"
    assert "sophos_logs" not in server(fake, tmp_path, {**FW, "log_viewer": "false"}).tools


def test_search_and_exact_ip(fake, tmp_path):
    call = server(fake, tmp_path)
    r = call("sophos_logs", since="2h", ip="10.0.0.1")
    assert [e["src_ip"] for e in r["entries"]] == ["10.0.0.1"] * 2 and r["complete"]  # not 10.0.0.10
    assert "device_name" not in r["entries"][0]
    r = call("sophos_logs", since="2d", denied_only=True)
    assert [e["src_ip"] for e in r["entries"]] == ["198.51.100.7"]
    r = call("sophos_logs", user="BO", limit=3)
    assert r["shown"] == 3 and r["more_available"]
    assert call("sophos_logs", since="2h", ip="10.0.0.9")["shown"] == 0
    r = str(call("sophos_logs", text="https"))
    assert "abc123" not in r and "bob:pw" not in r and "x=1" in r


def test_always_signs_out_and_only_reads(fake, tmp_path):
    call = server(fake, tmp_path)
    call("sophos_analyze_logs", since="1d")
    fake.garbage = True
    with pytest.raises(Exception, match="firmware update"):
        call("sophos_logs")
    assert not fake.signed_in and fake.calls[-1][1].endswith("logout.jsp")
    assert {m for _, _, m in fake.calls} == {None, "151", "5001"}
    s = logviewer.Session(api.Firewall.from_dict("a", FW, api.Settings()), fake, 5)
    with pytest.raises(ValueError, match="only sign-in"):
        s._post(41, {})


def test_refused_login_is_not_repeated(fake, tmp_path):
    fake.login_status = -1
    call = server(fake, tmp_path)
    for _ in range(3):
        with pytest.raises(Exception, match="login refused") as e:
            call("sophos_logs")
        assert "p&w" not in str(e.value)
    assert sum(m == "151" for _, _, m in fake.calls) == 1


def test_pages_and_jump_to_older_time(tmp_path, monkeypatch):
    # 40 files of 30 entries, 10 minutes each
    fake = FakeFirewall([[ev((40 - f) * 600 - i * 20, n=str(f * 30 + i)) for i in range(30)] for f in range(40)])
    call = server(fake, tmp_path)
    monkeypatch.setattr(logviewer, "PAGE", 7)
    monkeypatch.setattr(logviewer.Session.search, "__defaults__", (7,))
    r = call("sophos_log_top", fields=["n"], since="3h", limit=200)
    assert r["entries"] in (539, 540, 541) and r["distinct"] == r["entries"] and r["complete"]  # none twice
    fake.calls.clear()
    now = time.time()
    a, b = (datetime.fromtimestamp(now - x, timezone.utc).isoformat() for x in (18000, 17400))
    r = call("sophos_logs", since=a, until=b, limit=200)
    assert r["shown"] in (30, 31) and r["complete"]
    assert len(fake.calls) < 30  # jumped instead of reading five hours


def test_top_bytes_and_validation(fake, tmp_path):
    call = server(fake, tmp_path)
    r = call("sophos_log_top", fields=["src_ip"], since="1d", log_type="Firewall", by_bytes=True)
    assert r["top"][0] == {"src_ip": "10.0.0.1", "count": 2, "bytes": 1000}  # Interim not added
    with pytest.raises(Exception, match="invalid field"):
        call("sophos_log_top", fields=["a') --"])
    with pytest.raises(Exception, match="invalid time"):
        call("sophos_logs", since="yesterday")


def test_analyze(fake, tmp_path):
    r = server(fake, tmp_path)("sophos_analyze_logs", since="1d")
    assert [f["severity"] for f in r["findings"]] == ["high", "medium"] and r["complete"]
    assert "55.55.55.56" in r["findings"][0]["finding"] and "10.0.0.2" in r["findings"][1]["finding"]
    assert r["denied_by_port"][0]["dst_port"] == "22" and "ips" not in r


def test_distributed_guessing_finding():
    rows = [{"src_ip": f"1.2.3.{i}", "user": "admin", "count": 2} for i in range(60)]
    f = logviewer.findings({"failed_logins": rows, "active_threats": [], "malware": [], "ips": []})
    assert "120 failed logins from 60 different" in f[0]["finding"]


def test_time_limit_is_reported(fake, tmp_path, monkeypatch):
    monkeypatch.setattr(logviewer, "BUDGET", -1.0)
    r = server(fake, tmp_path)("sophos_logs", since="2d")
    assert not r["complete"] and "time limit" in r["note"]
