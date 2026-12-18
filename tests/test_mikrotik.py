import pytest

from gateway.servers.mikrotik import analysis, guard
from gateway.servers.mikrotik.parse import parse_log, parse_settings, parse_terse, redact


@pytest.mark.parametrize("cmd", [
    "/ip address print",
    "/ip/firewall/filter print stats where chain=input",
    "/ip route print where dst-address=10.0.0.0/24",
    "/export",
    "/ip firewall export",
    "/interface ethernet monitor ether1 once",
    "/interface monitor-traffic ether1 once",
    "/ping 1.1.1.1 count=3",
    "/tool traceroute 1.1.1.1 count=1",
    '/log print where message~"login"',
])
def test_guard_allows(cmd):
    assert guard.check(cmd) == cmd


@pytest.mark.parametrize("cmd", [
    "ip address print",                     # not absolute
    "/system reboot",
    "/ip service set telnet print",         # write verb in path
    "/ip service set telnet disabled=yes",
    "/user remove admin",
    "/system script run x",
    ":put [/system reboot]",
    "/ip address print; /system reboot",
    "/export file=x",
    "/log print follow",
    "/interface monitor-traffic ether1",    # no once
    "/ping 1.1.1.1",                         # no count
    "/ping 1.1.1.1 count=1000",
    "/export show-sensitive",
    "/system reset-configuration",
    "/ip address print $x",
])
def test_guard_rejects(cmd):
    with pytest.raises(guard.CommandRejected):
        guard.check(cmd)


def test_check_path():
    assert guard.check_path("ip firewall") == "/ip firewall"
    assert guard.check_path("/interface/wireguard") == "/interface wireguard"
    with pytest.raises(guard.CommandRejected):
        guard.check_path("/ip; /system reboot")


def test_parse_terse_flags_and_quotes():
    text = (
        ' 0 X name=telnet port=23 address="" vrf=main\n'
        ' 1   name=ssh port=22 address=192.168.88.0/24\n'
        ' 2 X name=www port=80 address="" comment="a \\"b\\" c"\n'
    )
    items = parse_terse(text)
    assert items[0]["_flags"] == {"X"} and items[0]["name"] == "telnet" and items[0]["address"] == ""
    assert items[1]["_flags"] == set() and items[1]["address"] == "192.168.88.0/24"
    assert items[2]["comment"] == 'a "b" c'


def test_parse_settings():
    s = parse_settings("                   uptime: 1d2h\n                  version: 7.16.1 (stable)\n")
    assert s == {"uptime": "1d2h", "version": "7.16.1 (stable)"}


def test_parse_log_v6_and_v7():
    text = (
        "2026-12-18 10:00:01 system,error,critical login failure for user admin from 1.2.3.4 via ssh\n"
        "dec/18 10:00:02 interface,info ether1 link down\n"
        "10:00:03 system,info,account user jk logged in from 192.168.88.10 via winbox\n"
    )
    e = parse_log(text)
    assert [x["topics"][0] for x in e] == ["system", "interface", "system"]
    r = analysis.analyze_logs(e)
    assert r["login_failures"]["by_source"] == {"1.2.3.4": 1}
    assert r["link_events"] == {"ether1 down": 1}
    assert "jk from 192.168.88.10 via winbox" in r["successful_logins"]


def test_redact():
    out = redact('add name=x password=hunter2 public-key="abc" private-key="sec ret"')
    assert "hunter2" not in out and "sec ret" not in out and 'public-key="abc"' in out


def test_security_audit():
    raw = {k: "" for k in analysis.AUDIT_COMMANDS}
    raw.update({
        "resource": "version: 6.49.10 (long-term)",
        "services": ' 0   name=telnet port=23 address=""\n 1   name=ssh port=22 address=""\n',
        "users": ' 0   name=admin group=full\n',
        "filter": ' 0   chain=input action=accept\n',
        "dns": "allow-remote-requests: yes",
        "ipv6_filter": "bad command name ipv6 (line 1 column 2)",
    })
    r = analysis.security_audit(raw)
    checks = {(f["severity"], f["check"]) for f in r["findings"]}
    assert ("high", "services") in checks
    assert ("high", "firewall") in checks
    assert ("medium", "routeros-version") in checks
    assert ("medium", "users") in checks
    assert ("medium", "dns") in checks
    assert "ipv6_filter" in r["unavailable_checks"]
    assert r["findings"][0]["severity"] == "high"


def test_parse_terse_lowercase_and_multi_flags():
    text = (
        ' 2 D c name=ssh port=22 proto=tcp local=192.168.5.2 remote=192.168.5.19:47082\n'
        ' 3 XI chain=input action=drop\n'
        ' 4 ;;; drop all chain=input action=drop\n'
        ' 5     name=ssh port=22\n'
    )
    items = parse_terse(text)
    assert items[0]["_flags"] == {"D", "c"} and items[0]["name"] == "ssh"
    assert items[1]["_flags"] == {"X", "I"}
    assert items[2]["_flags"] == set() and items[2]["chain"] == "input"
    assert items[3]["_flags"] == set() and items[3]["name"] == "ssh"


# `/ip service print terse` from RouterOS 7.25.3 (address renamed available-from)
SERVICES_V7_25 = (
    ' 0  X  name=ftp port=21 proto=tcp available-from= vrf=main max-sessions=20\n'
    ' 1     name=ssh port=22 proto=tcp available-from=192.168.5.0/24,192.168.100.2/32 vrf=main\n'
    ' 2 D c name=ssh port=22 proto=tcp local=192.168.5.2 remote=192.168.5.19:47082\n'
    ' 6     name=reverse-proxy port=443 proto=tcp available-from= certificate=none vrf=main\n'
    ' 8     name=winbox port=8291 proto=tcp available-from=192.168.5.0/24 vrf=main\n'
    '11 D   name=detnet port=34546 proto=udp\n'
)


def test_security_audit_available_from():
    raw = {k: "" for k in analysis.AUDIT_COMMANDS}
    raw["services"] = SERVICES_V7_25
    r = analysis.security_audit(raw)
    svc = [f for f in r["findings"] if f["check"] == "services"]
    # only reverse-proxy is unrestricted; connections and dynamic entries are not findings
    assert [f["finding"] for f in svc] == ["Service 'reverse-proxy' accepts connections from any address."]
    assert "available-from=" in svc[0]["recommendation"]
    assert r["info"]["enabled_services"] == [
        "ssh:22 (192.168.5.0/24,192.168.100.2/32)",
        "reverse-proxy:443 (any address)",
        "winbox:8291 (192.168.5.0/24)",
        "detnet:34546 (any address)",
    ]
