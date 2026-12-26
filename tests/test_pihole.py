import json
import re

import anyio
import httpx
import pytest
from mcp.server.fastmcp import FastMCP

from gateway.servers import pihole as pihole_mod
from gateway.servers.pihole import rules
from gateway.servers.pihole.api import Server


# ------------------------------------------------------------------ rules

@pytest.mark.parametrize("raw,want", [
    ("Example.COM.", "example.com"),
    (" _dmarc.example.org ", "_dmarc.example.org"),
    ("háčky.cz", "xn--hky-fla7l.cz"),
])
def test_check_domain(raw, want):
    if raw.isascii():
        assert rules.check_domain(raw) == want
    else:
        assert rules.check_domain(raw) == raw.encode("idna").decode()


@pytest.mark.parametrize("raw", ["", "com", "a b.com", "http://example.com/x", "*.example.com",
                                 "-bad.com", "a..b", "x" * 64 + ".com", "../auth"])
def test_check_domain_rejects(raw):
    with pytest.raises(rules.RuleRejected):
        rules.check_domain(raw)


def test_subdomain_regex():
    rx = re.compile(rules.subdomain_regex("ads.example.com"))
    assert rx.search("ads.example.com") and rx.search("x.ads.example.com")
    assert not rx.search("badads.example.com") and not rx.search("adsxexample.com")


@pytest.mark.parametrize("rx", [".*", ".", "", "[a-z]+", r"\.(com|org)$", "^doubleclick$;invert",
                                ".*;querytype=AAAA"])
def test_broad_deny_regex_rejected(rx):
    with pytest.raises(rules.RuleRejected):
        rules.check_deny_regex(rx)


@pytest.mark.parametrize("rx", [r"(\.|^)tiktok\.com$", r"^ads?[0-9]*\.", r"\.zip$", "(("])
def test_narrow_deny_regex_ok(rx):
    rules.check_deny_regex(rx)


def _r(type_, kind="exact", enabled=True):
    return {"domain": f"{type_}-{kind}", "type": type_, "kind": kind, "enabled": enabled}


def _l(type_, enabled=True):
    return {"address": f"http://{type_}", "type": type_, "enabled": enabled}


@pytest.mark.parametrize("domains,gravity,want", [
    ([], [], "allowed"),
    ([], [_l("block")], "blocked"),
    ([], [_l("block", False)], "allowed"),
    ([], [_l("block"), _l("allow")], "allowed"),
    ([_r("allow")], [_l("block")], "allowed"),
    ([_r("allow", enabled=False)], [_l("block")], "blocked"),
    ([_r("deny"), _r("allow", "regex")], [], "allowed"),
    ([_r("deny")], [_l("allow")], "blocked"),
    ([_r("deny", "regex")], [_l("allow")], "allowed"),
    ([_r("deny", "regex")], [], "blocked"),
])
def test_verdict(domains, gravity, want):
    assert rules.verdict({"domains": domains, "gravity": gravity})[0] == want


def test_gravity_lines():
    out = "  [i] Status: Pending...\r\x1b[K  [\u2717] Status: Not found\n\n\x1b[K  [\u2713] Done\n"
    assert pihole_mod.gravity_lines(out) == ["[i] Status: Pending...", "[\u2717] Status: Not found", "[\u2713] Done"]


# ------------------------------------------------------------------ config

def test_config(monkeypatch):
    monkeypatch.setenv("PW", "hunter2")
    s = Server.from_dict("home", {"url": "http://10.0.0.2:8888/admin/", "password_env": "PW"})
    assert s.url == "http://10.0.0.2:8888"
    assert not s.allow_control and not s.allow_modify
    assert "hunter2" not in repr(s)


def test_config_errors(monkeypatch):
    monkeypatch.delenv("PW", raising=False)
    with pytest.raises(ValueError, match="url"):
        Server.from_dict("home", {})
    with pytest.raises(ValueError, match="PW"):
        Server.from_dict("home", {"url": "http://x", "password_env": "PW"})


# ------------------------------------------------------------------ tools

class FakePihole:
    def __init__(self):
        self.logins = 0
        self.valid = None
        self.calls = []
        self.blocking = {"blocking": "enabled", "timer": None}
        self.rules = [{"domain": r"(\.|^)a/b?\.com$", "type": "deny", "kind": "regex", "groups": [0],
                       "enabled": True, "comment": "c"}]

    def __call__(self, req: httpx.Request) -> httpx.Response:
        path = req.url.raw_path.decode().split("?")[0].removeprefix("/api/")
        body = json.loads(req.content) if req.content else None
        if path == "auth":
            if body["password"] != "pw":
                return httpx.Response(401, json={"session": {"valid": False}})
            self.logins += 1
            self.valid = f"sid{self.logins}"
            return httpx.Response(200, json={"session": {"valid": True, "sid": self.valid}})
        if req.headers.get("X-FTL-SID") != self.valid:
            return httpx.Response(401, json={"error": {"message": "Unauthorized"}})
        self.calls.append((req.method, path, dict(req.url.params), body))
        if path == "dns/blocking":
            if req.method == "POST":
                self.blocking = {"blocking": "enabled" if body["blocking"] else "disabled", "timer": body["timer"]}
            return httpx.Response(200, json=self.blocking)
        if path == "groups":
            return httpx.Response(200, json={"groups": [{"id": 0, "name": "Default"}, {"id": 3, "name": "Kids"}]})
        if req.method == "DELETE":
            return httpx.Response(204)
        if path == "domains/deny/exact" and req.method == "POST":
            if body["domain"] == "dup.com":
                return httpx.Response(400, json={"error": {"message": "Could not add", "hint": "already present"}})
            return httpx.Response(201, json={"domains": [{**body, "type": "deny", "kind": "exact"}],
                                             "processed": {"errors": []}})
        if path == "domains/deny/regex":
            return httpx.Response(200, json={"domains": self.rules})
        if path == "queries":
            return httpx.Response(200, json={"recordsFiltered": 1, "queries": [
                {"time": 1798308890.9, "type": "A", "status": "GRAVITY", "domain": "x.com",
                 "client": {"ip": "10.0.0.9", "name": None}, "reply": {"type": "IP"}, "cname": None}]})
        return httpx.Response(404, json={"error": {"message": "Not found"}})


def make(tmp_path, fake, **server):
    mcp = FastMCP("t")
    pihole_mod.register(mcp, {"servers": {"home": {"url": "http://pi", "password": "pw", **server}}},
                        tmp_path, transport=httpx.MockTransport(fake))

    async def call(tool, **args):
        res = await mcp._tool_manager.call_tool(tool, {"server": "home", **args})
        return res

    return call


def test_session_reused_and_renewed(tmp_path):
    fake = FakePihole()
    call = make(tmp_path, fake)

    async def run():
        await call("pihole_queries")
        await call("pihole_queries")
        assert fake.logins == 1
        fake.valid = "restarted"
        await call("pihole_queries")
        assert fake.logins == 2
    anyio.run(run)


def test_wrong_password_is_reported_without_it(tmp_path):
    call = make(tmp_path, FakePihole(), password="secret-wrong")
    with pytest.raises(Exception, match="rejected the password") as e:
        anyio.run(lambda: call("pihole_queries"))
    assert "secret-wrong" not in str(e.value)


@pytest.mark.parametrize("client,key", [("192.168.5.*", "client_ip"), ("fe80::1", "client_ip"),
                                        ("laptop", "client_name"), ("cafe", "client_name")])
def test_query_filters(tmp_path, client, key):
    fake = FakePihole()
    call = make(tmp_path, fake)
    res = anyio.run(lambda: call("pihole_queries", client=client, blocked_only=True, hours=48))
    params = fake.calls[-1][2]
    assert params[key] == client and params["upstream"] == "blocklist" and params["disk"] == "true"
    assert res["queries"][0]["status"] == "GRAVITY"


@pytest.mark.parametrize("tool,args", [
    ("pihole_set_blocking", {"enabled": False, "minutes": 5}),
    ("pihole_add_domain", {"domain": "x.com", "type": "deny"}),
    ("pihole_remove_domain", {"domain": "x.com", "type": "deny"}),
    ("pihole_update_lists", {}),
])
def test_changes_off_by_default(tmp_path, tool, args):
    fake = FakePihole()
    call = make(tmp_path, fake)
    with pytest.raises(Exception, match="allow_"):
        anyio.run(lambda: call(tool, **args))
    assert fake.calls == [] and fake.logins == 0


def test_set_blocking(tmp_path):
    fake = FakePihole()
    call = make(tmp_path, fake, allow_control=True)
    with pytest.raises(Exception, match="minutes"):
        anyio.run(lambda: call("pihole_set_blocking", enabled=False))
    assert anyio.run(lambda: call("pihole_set_blocking", enabled=False, minutes=5)) == {
        "blocking": "disabled", "seconds_left": 300}
    assert anyio.run(lambda: call("pihole_set_blocking", enabled=True)) == {"blocking": "enabled"}
    fake.blocking = {"blocking": "disabled", "timer": None}
    n = sum(c[0] == "POST" for c in fake.calls)
    assert "already off" in anyio.run(lambda: call("pihole_set_blocking", enabled=False, minutes=5))["note"]
    assert sum(c[0] == "POST" for c in fake.calls) == n


def test_add_and_remove_domain(tmp_path):
    fake = FakePihole()
    call = make(tmp_path, fake, allow_modify=True)
    res = anyio.run(lambda: call("pihole_add_domain", domain="X.com", type="deny", group="kids"))
    assert res["added"][0]["groups"] == ["Kids"] and fake.calls[-1][3]["domain"] == "x.com"
    with pytest.raises(Exception, match="already present"):
        anyio.run(lambda: call("pihole_add_domain", domain="dup.com", type="deny"))
    with pytest.raises(Exception, match="Unknown group"):
        anyio.run(lambda: call("pihole_add_domain", domain="x.com", type="deny", group="nope"))
    with pytest.raises(Exception, match="too broad"):
        anyio.run(lambda: call("pihole_add_domain", domain=".*", type="deny", match="regex"))
    rx = fake.rules[0]["domain"]
    assert anyio.run(lambda: call("pihole_remove_domain", domain=rx, type="deny", kind="regex"))["removed"]["domain"] == rx
    assert fake.calls[-1][:2] == ("DELETE", "domains/deny/regex/%28%5C.%7C%5E%29a%2Fb%3F%5C.com%24")
    with pytest.raises(Exception, match="no deny/regex rule"):
        anyio.run(lambda: call("pihole_remove_domain", domain="nope", type="deny", kind="regex"))
