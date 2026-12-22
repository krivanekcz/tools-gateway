import datetime
import hashlib
import ssl
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import anyio
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from mcp.server.fastmcp import FastMCP

from gateway.servers import sophos as sophos_mod
from gateway.servers.sophos import api

SETTINGS = api.Settings()


def fw(**kw):
    d = {"host": "192.0.2.1", "username": "mcp-ro", "password": "p<&>\"'w"}
    d.update(kw)
    return api.Firewall.from_dict("fw1", d, SETTINGS)


# ------------------------------------------------------------------ request building

def test_build_get_escapes_and_only_gets():
    x = api.build_get(fw(), "FirewallRule", 'a</key><Set>', "like")
    assert "<Get><FirewallRule>" in x and "<Set>" not in x
    assert "p&lt;&amp;&gt;" in x
    assert x.count("<Get>") == 1 and "<Set" not in x and "<Remove" not in x


@pytest.mark.parametrize("entity", ["Firewall Rule", "FirewallRule><Set", "", "1abc", "a" * 70])
def test_build_get_rejects_bad_entity(entity):
    with pytest.raises(ValueError):
        api.build_get(fw(), entity)


def test_build_get_rejects_bad_criteria():
    with pytest.raises(ValueError):
        api.build_get(fw(), "IPHost", "x", "startswith")


def test_api_version_optional():
    assert "APIVersion" not in api.build_get(fw(), "IPHost")
    assert 'APIVersion="2200.1"' in api.build_get(fw(api_version="2200.1"), "IPHost")


def test_config_validation(monkeypatch):
    with pytest.raises(ValueError):
        api.Firewall.from_dict("x", {"host": "h", "username": "u"}, SETTINGS)
    with pytest.raises(ValueError):
        api.Firewall.from_dict("x", {"host": "h", "username": "u", "password_env": "NOPE_NOT_SET"}, SETTINGS)
    with pytest.raises(ValueError):
        fw(tls_verify="maybe")
    with pytest.raises(ValueError):
        fw(tls_fingerprint="abcd")
    monkeypatch.setenv("FW_PW", "s3cret")
    f = api.Firewall.from_dict("x", {"host": "h", "username": "u", "password_env": "FW_PW"}, SETTINGS)
    assert f.password == "s3cret" and "s3cret" not in repr(f)
    assert fw(tls_fingerprint="AB:" * 31 + "AB").tls_fingerprint == "ab" * 32


# ------------------------------------------------------------------ response parsing

LOGIN_OK = "<Login><status>Authetication Successful</status></Login>"

RULES = f"""<?xml version="1.0" encoding="UTF-8"?>
<Response APIVersion="2200.1" IPS_CAT_VER="1">{LOGIN_OK}
<FirewallRule transactionid=""><Name>LAN to WAN</Name><Status>Enable</Status>
  <NetworkPolicy><Action>Accept</Action><SourceZones><Zone>LAN</Zone></SourceZones>
  <DestinationZones><Zone>WAN</Zone><Zone>VPN</Zone></DestinationZones></NetworkPolicy></FirewallRule>
<FirewallRule transactionid=""><Name>Drop all</Name><Status>Disable</Status></FirewallRule>
</Response>"""


def test_parse_records_and_lists():
    recs = api.parse_response("fw1", "FirewallRule", RULES)
    assert [r["Name"] for r in recs] == ["LAN to WAN", "Drop all"]
    pol = recs[0]["NetworkPolicy"]
    assert pol["SourceZones"]["Zone"] == "LAN"
    assert pol["DestinationZones"]["Zone"] == ["WAN", "VPN"]
    assert "@transactionid" not in recs[0]


def test_parse_redacts_secrets():
    xml = f"""<Response>{LOGIN_OK}<VPNIPSecConnection transactionid="">
      <Name>site</Name><PresharedKey>abc</PresharedKey>
      <Password hashform="mode1">$sfos$7$0$xyz</Password><EmptyPassword></EmptyPassword>
      <Remote><PrivateKey>k</PrivateKey><Address>1.2.3.4</Address></Remote>
      <KeyLifeTime>3600</KeyLifeTime>
      <PasswordComplexitySettings><MinimumLength>12</MinimumLength></PasswordComplexitySettings>
      <PSKList><Key>a</Key><Key>b</Key></PSKList>
      <System><Password>Read-Only</Password></System><MinimumPasswordLength>12</MinimumPasswordLength>
      <PasswordComplexityCheck>Enable</PasswordComplexityCheck><AuthenticationType>PresharedKey</AuthenticationType>
      <AdminPassword>Disable2024!</AdminPassword></VPNIPSecConnection></Response>"""
    rec = api.parse_response("fw1", "VPNIPSecConnection", xml)[0]
    assert rec["PresharedKey"] == "***"
    assert rec["Password"] == {"@hashform": "mode1", "#text": "***"}
    assert rec["Remote"]["PrivateKey"] == "***" and rec["Remote"]["Address"] == "1.2.3.4"
    assert rec["KeyLifeTime"] == "3600"  # not a secret
    assert rec["EmptyPassword"] == ""
    assert rec["PasswordComplexitySettings"] == {"MinimumLength": "12"}
    assert rec["PSKList"]["Key"] == ["***", "***"]
    assert rec["System"]["Password"] == "Read-Only"              # permission level, not a secret
    assert rec["MinimumPasswordLength"] == "12" and rec["PasswordComplexityCheck"] == "Enable"
    assert rec["AuthenticationType"] == "PresharedKey"
    assert rec["AdminPassword"] == "***"
    assert "xyz" not in str(rec) and "abc" not in str(rec)


def test_parse_login_failure():
    xml = "<Response><Login><status>Authentication Failure</status></Login></Response>"
    with pytest.raises(api.SophosError, match="login failed"):
        api.parse_response("fw1", "IPHost", xml)


def test_parse_api_access_denied():
    xml = '<Response><Status code="534">API operations are not allowed from the requester IP address</Status></Response>'
    with pytest.raises(api.SophosError, match="534.*API access"):
        api.parse_response("fw1", "IPHost", xml)


def test_parse_zero_records_and_entity_error():
    zero = f'<Response>{LOGIN_OK}<IPHost transactionid=""><Status>No. of records Zero.</Status></IPHost></Response>'
    assert api.parse_response("fw1", "IPHost", zero) == []
    bad = f'<Response>{LOGIN_OK}<Bogus transactionid=""><Status code="529">Input request file is Invalid</Status></Bogus></Response>'
    with pytest.raises(api.SophosError, match="529"):
        api.parse_response("fw1", "Bogus", bad)


def test_parse_not_xml():
    with pytest.raises(api.SophosError, match="not XML"):
        api.parse_response("fw1", "IPHost", "<html><body>login")


# ------------------------------------------------------------------ TLS transport against a real local server

def _self_signed(cn: str, tmp: Path, tag: str):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=30)).sign(key, hashes.SHA256()))
    c, k = tmp / f"{tag}.crt", tmp / f"{tag}.key"
    c.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    k.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption()))
    return c, k, hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()


class FakeFirewall:
    def __init__(self, tmp: Path, tag: str = "a"):
        self.received: list[str] = []
        self.cert, self.key, self.fp = _self_signed("fw.example.test", tmp, tag)
        outer = self

        class H(BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"])).decode()
                outer.received.append(urllib.parse.parse_qs(body)["reqxml"][0])
                out = RULES.encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

            def log_message(self, *a):
                pass

        self.httpd = HTTPServer(("127.0.0.1", 0), H)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(self.cert, self.key)
        self.httpd.socket = ctx.wrap_socket(self.httpd.socket, server_side=True)
        self.port = self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self):
        self.httpd.shutdown()


def test_tofu_pins_and_refuses_changed_cert(tmp_path):
    pins = api.CertPins(tmp_path / "known_certs.json")
    send = api.make_https_transport(pins)
    a = FakeFirewall(tmp_path, "a")
    f = fw(host="127.0.0.1", port=a.port)
    try:
        recs = api.SophosClient(f, SETTINGS, send).get("FirewallRule")
        assert len(recs) == 2 and len(a.received) == 1
        assert "<Get><FirewallRule></FirewallRule></Get>" in a.received[0]
        assert a.fp in (tmp_path / "known_certs.json").read_text()
    finally:
        a.close()

    b = FakeFirewall(tmp_path, "b")  # same name, different certificate (e.g. MITM)
    f = fw(host="127.0.0.1", port=b.port)
    try:
        with pytest.raises(api.SophosError, match="certificate changed"):
            api.SophosClient(f, SETTINGS, send).get("FirewallRule")
        assert b.received == []  # credentials never sent
    finally:
        b.close()


def test_explicit_fingerprint_and_ca_mode(tmp_path):
    send = api.make_https_transport(api.CertPins(tmp_path / "pins.json"))
    s = FakeFirewall(tmp_path, "c")
    try:
        ok = fw(host="127.0.0.1", port=s.port, tls_fingerprint=s.fp)
        assert len(api.SophosClient(ok, SETTINGS, send).get("FirewallRule")) == 2
        wrong = fw(host="127.0.0.1", port=s.port, tls_fingerprint="00" * 32)
        with pytest.raises(api.SophosError, match="does not match"):
            api.SophosClient(wrong, SETTINGS, send).get("FirewallRule")
        ca = fw(host="127.0.0.1", port=s.port, tls_verify="ca", server_name="fw.example.test")
        with pytest.raises(api.SophosError, match="TLS verification failed"):
            api.SophosClient(ca, SETTINGS, send).get("FirewallRule")
        assert len(s.received) == 1  # only the matching-fingerprint request got through
        assert not (tmp_path / "pins.json").exists()  # explicit pin / ca never write TOFU pins
    finally:
        s.close()


def test_unreachable(tmp_path):
    send = api.make_https_transport(api.CertPins(tmp_path / "p.json"))
    f = fw(host="127.0.0.1", port=1)
    with pytest.raises(api.SophosError, match="cannot reach"):
        api.SophosClient(f, api.Settings(timeout=2), send).get("IPHost")


# ------------------------------------------------------------------ tools

class FakeTransport:
    def __init__(self):
        self.calls: list[tuple[str, str]] = []
        self.data = {
            "fw1": {"FirewallRule": ["A", "B", "C"], "NATRule": ["n1"]},
            "fw2": {"FirewallRule": ["A", "B", "D"]},
        }

    def __call__(self, f, reqxml, timeout):
        entity = reqxml.split("<Get><", 1)[1].split(">", 1)[0]
        self.calls.append((f.name, entity))
        names = self.data[f.name].get(entity)
        if names is None:
            return (f'<Response>{LOGIN_OK}<{entity} transactionid=""><Status code="529">'
                    f"Input request file is Invalid</Status></{entity}></Response>")
        extra = {"B": "<Status>Disable</Status>"} if f.name == "fw2" else {}
        recs = "".join(f'<{entity} transactionid=""><Name>{n}</Name>{extra.get(n, "")}</{entity}>' for n in names)
        return f"<Response>{LOGIN_OK}{recs}</Response>"


def make(tmp_path):
    t = FakeTransport()
    mcp = FastMCP("t")
    sophos_mod.register(mcp, {"firewalls": {
        "fw1": {"host": "192.0.2.1", "username": "ro", "password": "x", "description": "HQ"},
        "fw2": {"host": "192.0.2.2", "username": "ro", "password": "y", "tls_verify": "ca", "server_name": "fw2.example"},
    }}, tmp_path, transport=t)
    return mcp, t


def call(mcp, name, args):
    async def go():
        _, structured = await mcp.call_tool(name, args)
        return structured.get("result", structured) if isinstance(structured, dict) else structured
    return anyio.run(go)


def test_tools_list_and_get(tmp_path):
    mcp, t = make(tmp_path)
    fws = call(mcp, "sophos_list_firewalls", {})
    assert [f["name"] for f in fws] == ["fw1", "fw2"] and "password" not in str(fws)
    r = call(mcp, "sophos_get", {"firewall": "fw1", "entity": "FirewallRule", "limit": 2})
    assert r["total"] == 3 and r["truncated"] and len(r["records"]) == 2
    r = call(mcp, "sophos_get", {"firewall": "fw1", "entity": "FirewallRule", "names_only": True})
    assert r["names"] == ["A", "B", "C"]


def test_tool_overview_tolerates_missing_entities(tmp_path):
    mcp, _ = make(tmp_path)
    r = call(mcp, "sophos_overview", {"firewall": "fw1"})
    assert r["counts"] == {"FirewallRule": 3, "NATRule": 1}
    assert "Interface" in r["errors"]


def test_tool_compare(tmp_path):
    mcp, _ = make(tmp_path)
    r = call(mcp, "sophos_compare", {"entity": "FirewallRule", "firewall_a": "fw1", "firewall_b": "fw2"})
    assert r["only_on_fw1"] == ["C"] and r["only_on_fw2"] == ["D"]
    assert r["differ"] == ["B"] and r["identical"] == 1


def test_unknown_firewall(tmp_path):
    mcp, _ = make(tmp_path)
    with pytest.raises(Exception, match="Unknown firewall"):
        call(mcp, "sophos_get", {"firewall": "nope", "entity": "IPHost"})
