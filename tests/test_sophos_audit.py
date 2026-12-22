"""Summary and audit over records shaped like real SFOS 22 API output (anonymized)."""

import anyio
from mcp.server.fastmcp import FastMCP

from gateway.servers import sophos as sophos_mod
from gateway.servers.sophos import audit, summary


def rule(name, action="Accept", status="Enable", src_zones=None, src_nets=None, dst_nets=None,
         services=None, log="Enable", ips="None", user=False, identity=None):
    p = {"Action": action, "LogTraffic": log, "IntrusionPrevention": ips, "Schedule": "All The Time"}
    if src_zones:
        p["SourceZones"] = {"Zone": src_zones if len(src_zones) > 1 else src_zones[0]}
    if src_nets:
        p["SourceNetworks"] = {"Network": src_nets}
    if dst_nets:
        p["DestinationNetworks"] = {"Network": dst_nets}
    if services:
        p["Services"] = {"Service": services}
    if identity:
        p["Identity"] = {"Member": identity}
    return {"Name": name, "Status": status, "PolicyType": "User" if user else "Network",
            "UserPolicy" if user else "NetworkPolicy": p}


def nat(name, src=None, dst_to="srv-1", services=None, to_src="Original", status="Enable"):
    r = {"Name": name, "Status": status, "TranslatedDestination": dst_to, "TranslatedSource": to_src,
         "TranslatedService": "Original"}
    if src:
        r["OriginalSourceNetworks"] = {"Network": src}
    if services:
        r["OriginalServices"] = {"Service": services}
    return r


def base_data(**over):
    d = {
        "Zone": [
            {"Name": "LAN", "Type": "LAN", "ApplianceAccess": {"AdminServices": {"HTTPS": "Enable"}}},
            {"Name": "WAN", "Type": "WAN", "ApplianceAccess": {"VPNServices": {"SSLVPN": "Enable", "VPNPortal": "Enable"}}},
        ],
        "LocalServiceACL": [
            {"RuleName": "admins", "SourceZone": "Any", "Hosts": {"Host": "ADMIN_IPS"},
             "Services": {"Service": ["HTTPS", "SSH"]}, "Action": "accept"},
        ],
        "AdminSettings": [{"LoginSecurity": {"LogoutSession": "10", "BlockLogin": "Enable"},
                           "PasswordComplexitySettings": {"PasswordComplexityCheck": "Enable",
                                                          "PasswordComplexity": {"MinimumPasswordLengthValue": "14"}}}],
        "User": [
            {"Username": "boss", "UserType": "Administrator", "Profile": "Administrator", "Status": "Active",
             "Group": "Admins", "PasswordHash": {"@hashform": "mode1", "#text": "***"}},
            {"Username": "api-ro", "UserType": "Administrator", "Profile": "Read only", "Status": "Active",
             "Group": "Open Group", "PasswordHash": {"@hashform": "mode1", "#text": "***"}},
            {"Username": "alice", "UserType": "User", "Status": "Active", "PPTP": "Enable"},
        ],
        "OTPSettings": [{"otp": "0", "allUsers": "0", "otpUsers": {"user": "boss"}, "otpWebAdmin": "1",
                         "otpSSLVPN": "1", "otpVPNPortal": "1", "otpUserPortal": "1", "otpIPsec": "0"}],
        "FirewallRule": [rule("LAN to WAN", src_zones=["LAN"], dst_nets=["Internet IPv4 group"],
                              ips="LAN TO WAN")],
        "NATRule": [],
        "VPNIPSecConnection": [{"Configuration": [{"Name": "site", "ConnectionType": "SiteToSite",
                                                    "AuthenticationType": "DigitalCertificate", "Policy": "strong",
                                                    "RemoteHost": "198.51.100.1"}]}],
        "VPNProfile": [{"Name": "strong", "Phase1": {"EncryptionAlgorithm1": "AES256", "AuthenticationAlgorithm1": "SHA2_256",
                                                     "SupportedDHGroups": {"DHGroup": ["14(DH2048)", "19(ecp256)"]}},
                        "Phase2": {"EncryptionAlgorithm1": "AES256", "AuthenticationAlgorithm1": "SHA2_256"}}],
        "SSLTunnelAccessSettings": [{"EncryptionAlgorithm": "AES-256-GCM", "AuthenticationAlgorithm": "SHA256"}],
        "SpoofPrevention": [{"SpoofPrevention": "Enable"}],
        "DoSSettings": [{"SYNFlood": {"Source": {"ApplyFlag": "Enable"}}}],
        "ATP": [{"ThreatProtectionStatus": "Enable", "Policy": "Log and Drop"}],
        "Hotfix": [{"AllowAutoInstallOfHotFixes": "Enable"}],
        "PatternDownload": [{"AutoUpdate": "On"}],
        "BackupRestore": [{"ScheduleBackup": {"BackupMode": "Mail", "BackupFrequency": "Daily"}}],
        "SNMPCommunity": [],
        "AuthenticationServer": [{"ActiveDirectory": {"ServerName": "AD", "ConnectionSecurity": "SSL",
                                                      "ValidCertReq": "Enable"}}],
        "IPHost": [{"Name": "srv-1"}], "IPHostGroup": [{"Name": "ADMIN_IPS"}],
        "FQDNHost": [], "FQDNHostGroup": [],
        "PPTPConfiguration": [{"PPTPSettings": {"PPTPGeneralSettings": "Disable"}}],
        "L2TPConfiguration": [{"L2TPSettings": {"L2TPGeneralSettings": "Disable"}}],
    }
    d.update(over)
    return d


def checks(data, severity=None):
    return {f["check"] for f in audit.audit(data) if severity is None or f["severity"] == severity}


def test_clean_config_has_no_problems():
    found = audit.audit(base_data())
    assert [f for f in found if f["severity"] in ("high", "medium")] == []
    # read-only API admin without OTP is only 'low'; known admin IPs are 'info'
    assert checks(base_data()) <= {"readonly_admin_without_otp", "acl_admin_exception"}


def test_wan_admin_and_user_portal():
    d = base_data(Zone=[{"Name": "WAN", "Type": "WAN", "ApplianceAccess": {
        "AdminServices": {"HTTPS": "Enable", "SSH": "Enable"}, "OtherServices": {"UserPortal": "Enable"}}}])
    assert {"wan_admin_access"} <= checks(d, "high")
    assert {"wan_user_portal"} <= checks(d, "medium")


def test_acl_admin_to_countries_is_high_known_hosts_info():
    d = base_data(LocalServiceACL=[
        {"RuleName": "world", "SourceZone": "WAN", "Hosts": {"Host": ["Czech Republic", "Europe"]},
         "Services": {"Service": ["HTTPS", "Ping"]}, "Action": "accept"},
        {"RuleName": "admins", "SourceZone": "Any", "Hosts": {"Host": "ADMIN_IPS"},
         "Services": {"Service": "SSH"}, "Action": "accept"},
    ])
    found = {f["check"]: f for f in audit.audit(d)}
    assert found["acl_admin_broad"]["severity"] == "high"
    assert "Europe" in found["acl_admin_broad"]["finding"]
    assert found["acl_admin_exception"]["severity"] == "info"


def test_otp_gaps():
    otp = [{"allUsers": "0", "otpUsers": {"user": "someone-else"}, "otpWebAdmin": "1",
            "otpSSLVPN": "0", "otpVPNPortal": "0"}]
    found = {f["check"]: f for f in audit.audit(base_data(OTPSettings=otp))}
    assert found["admin_without_otp"]["severity"] == "high"
    assert found["admin_without_otp"]["evidence"]["admins"] == ["boss"]
    assert found["otp_ssl_vpn"]["severity"] == "high"       # SSL VPN on WAN zone, no OTP
    assert found["otp_vpn_portal"]["severity"] == "medium"
    assert found["readonly_admin_without_otp"]["severity"] == "low"
    # OTP via group membership counts
    otp_group = [{"allUsers": "0", "otpUsers": {"group": "Admins"}, "otpWebAdmin": "1",
                  "otpSSLVPN": "1", "otpVPNPortal": "1"}]
    assert "admin_without_otp" not in checks(base_data(OTPSettings=otp_group))
    no_webadmin = [{"allUsers": "1", "otpWebAdmin": "0", "otpSSLVPN": "1", "otpVPNPortal": "1"}]
    assert "otp_web_admin" in checks(base_data(OTPSettings=no_webadmin), "high")


def test_ssl_vpn_only_via_acl_to_countries_still_counts():
    zones = [{"Name": "WAN", "Type": "WAN"}]
    acl = [{"RuleName": "vpn", "SourceZone": "WAN", "Hosts": {"Host": ["Europe"]},
            "Services": {"Service": ["SSLVPN"]}, "Action": "accept"}]
    otp = [{"allUsers": "1", "otpWebAdmin": "1", "otpSSLVPN": "0", "otpVPNPortal": "0"}]
    c = checks(base_data(Zone=zones, LocalServiceACL=acl, OTPSettings=otp))
    assert "otp_ssl_vpn" in c and "otp_vpn_portal" not in c


def test_login_and_password_policy():
    adm = [{"LoginSecurity": {"LogoutSession": "60", "BlockLogin": "Disable"},
            "PasswordComplexitySettings": {"PasswordComplexityCheck": "Enable",
                                           "PasswordComplexity": {"MinimumPasswordLengthValue": "8"}}}]
    c = checks(base_data(AdminSettings=adm))
    assert {"login_block", "admin_session_timeout", "password_length"} <= c


def test_firewall_rule_checks():
    rules = [
        rule("open door", src_zones=["WAN"]),                                   # any-any from WAN
        rule("lan any", src_zones=["LAN"]),                                     # any-any internal
        rule("web in", src_zones=["WAN"], dst_nets=["srv-1"], services=["HTTPS"]),  # no IPS
        rule("quiet", src_zones=["LAN"], dst_nets=["srv-1"], services=["DNS"], log="Disable"),
        rule("old", status="Disable"),
        rule("drop bad", action="Drop", src_zones=["WAN"], src_nets=["Russia"]),
    ]
    found = {f["check"]: f for f in audit.audit(base_data(FirewallRule=rules))}
    assert found["rule_any_from_wan"]["severity"] == "high"
    assert found["rule_any_any"]["evidence"] == ["lan any"]
    assert "web in" in found["rule_wan_without_ips"]["evidence"]
    assert "drop bad" not in found["rule_wan_without_ips"]["evidence"]
    assert found["rule_no_logging"]["evidence"] == ["quiet"]
    assert found["rule_disabled"]["evidence"] == ["old"]


def test_nat_checks_and_sinkhole():
    nats = [
        nat("rdp", src=["Internet IPv4 group"], services=["RDP"]),
        nat("web", services=["HTTPS"]),                       # no source = Any
        nat("partner ssh", src=["ADMIN_IPS"], services=["SSH"]),  # known source: fine
        nat("Blocked", src=["Russia"], dst_to="WAN GW"),      # sinkhole, dropped by same-named rule
        nat("snat only", dst_to="Original", to_src="MASQ"),
    ]
    rules = [rule("Blocked", action="Drop", src_zones=["WAN"], src_nets=["Russia"])]
    found = {f["check"]: f for f in audit.audit(base_data(NATRule=nats, FirewallRule=rules))}
    assert [e["rule"] for e in found["nat_risky_service_public"]["evidence"]] == ["rdp"]
    assert [e["rule"] for e in found["nat_published"]["evidence"]] == ["rdp", "web"]


def test_vpn_crypto_and_psk():
    profiles = [{"Name": "old", "Phase1": {"EncryptionAlgorithm1": "3DES", "AuthenticationAlgorithm1": "MD5",
                                           "SupportedDHGroups": {"DHGroup": ["2(DH1024)", "14(DH2048)"]}}}]
    conns = [{"Configuration": [{"Name": "legacy", "AuthenticationType": "PresharedKey", "Policy": "old"}]}]
    found = {f["check"]: f for f in audit.audit(base_data(VPNProfile=profiles, VPNIPSecConnection=conns,
                                                           SSLTunnelAccessSettings=[{"EncryptionAlgorithm": "BF-CBC"}]))}
    assert "3DES" in found["ipsec_weak_crypto"]["finding"] and "2(DH1024)" in found["ipsec_weak_crypto"]["finding"]
    assert found["ipsec_psk"]["severity"] == "low"
    assert found["sslvpn_weak_crypto"]["severity"] == "medium"
    # AES-128-CBC / SHA256 (SFOS default) is fine
    assert "sslvpn_weak_crypto" not in checks(base_data(SSLTunnelAccessSettings=[
        {"EncryptionAlgorithm": "AES-128-CBC", "AuthenticationAlgorithm": "SHA256"}]))


def test_system_checks():
    d = base_data(
        SpoofPrevention=[{"SpoofPrevention": "Disable"}],
        DoSSettings=[{"SYNFlood": {"Source": {"ApplyFlag": "Disable"}, "Destination": {"ApplyFlag": "Disable"}}}],
        ATP=[{"ThreatProtectionStatus": "Enable", "Policy": "Log only"}],
        Hotfix=[{"AllowAutoInstallOfHotFixes": "Disable"}],
        PatternDownload=[{"AutoUpdate": "Off"}],
        BackupRestore=[{"ScheduleBackup": {"BackupMode": "FTP", "BackupFrequency": "Daily", "FTPServer": "x"}}],
        SNMPCommunity=[{"Name": "public"}],
        AuthenticationServer=[{"ActiveDirectory": {"ServerName": "AD", "ConnectionSecurity": "Simple"}}],
        PPTPConfiguration=[{"PPTPSettings": {"PPTPGeneralSettings": "Enable"}, "PPTPMembers": {"UserName": ["alice"]}}],
        L2TPConfiguration=[{"L2TPSettings": {"L2TPGeneralSettings": "Enable"}}],
    )
    assert {"spoof_prevention", "hotfix_auto", "pattern_updates", "snmp_v1v2", "ad_plaintext",
            "pptp_enabled"} <= checks(d, "medium")
    assert {"dos_protection", "atp_log_only", "backup_ftp", "l2tp_enabled"} <= checks(d, "low")
    no_backup = base_data(BackupRestore=[{"ScheduleBackup": {"BackupFrequency": "Never"}}])
    assert "backup_schedule" in checks(no_backup, "medium")


def test_pptp_user_flags_ignored_when_service_off():
    assert "pptp_enabled" not in checks(base_data())  # alice has PPTP=Enable, service is off


def test_unreadable_entities_reported_and_sorted():
    d = base_data(SpoofPrevention=None, ATP=None, SpoofPreventionX=None)
    found = audit.audit(d)
    nc = [f for f in found if f["check"] == "not_checked"][0]
    assert nc["evidence"] == ["ATP", "SpoofPrevention"]
    sev = [audit.SEVERITY_ORDER[f["severity"]] for f in found]
    assert sev == sorted(sev)


# ------------------------------------------------------------------ summaries

def test_rule_rows_any_and_user_rules():
    rows = summary.firewall_rules([
        rule("a", src_zones=["LAN", "VPN"], services=["HTTPS", "SSH"]),
        rule("b", user=True, src_zones=["VPN"], identity=["VPN Users"], status="Disable"),
    ])
    assert rows[0]["pos"] == 1 and rows[0]["src_zones"] == ["LAN", "VPN"]
    assert rows[0]["dst_networks"] == ["Any"] and rows[0]["services"] == ["HTTPS", "SSH"]
    assert rows[1]["identity"] == ["VPN Users"] and rows[1]["type"] == "User"
    assert [r["name"] for r in summary.firewall_rules([rule("a"), rule("b", status="Disable")],
                                                      include_disabled=False)] == ["a"]
    assert [r["name"] for r in summary.firewall_rules([rule("Web in"), rule("x")], name_filter="web")] == ["Web in"]


def test_nat_kinds():
    assert summary.nat_kind(nat("d")) == "DNAT"
    assert summary.nat_kind(nat("s", dst_to="Original", to_src="MASQ")) == "SNAT"
    assert summary.nat_kind(nat("b", to_src="MASQ")) == "DNAT+SNAT"
    assert summary.nat_kind(nat("n", dst_to="Original")) == "no NAT"


def test_admins_and_zone_access():
    otp = summary.otp_state(base_data()["OTPSettings"][0])
    adm = {a["username"]: a for a in summary.admins(base_data()["User"], otp)}
    assert adm["boss"]["otp_web_admin"] and not adm["api-ro"]["otp_web_admin"]
    assert "alice" not in adm
    z = {r["zone"]: r for r in summary.zone_access(base_data()["Zone"])}
    assert z["LAN"]["admin"] == ["HTTPS"] and z["WAN"]["other"] == ["SSLVPN", "VPNPortal"]


# ------------------------------------------------------------------ tool wiring

class DataTransport:
    """Serves base_data() as XML through the real parser."""

    def __init__(self, data):
        self.data = data

    def __call__(self, fw, reqxml, timeout):
        entity = reqxml.split("<Get><", 1)[1].split(">", 1)[0]
        recs = self.data.get(entity)
        login = "<Login><status>Authetication Successful</status></Login>"
        if recs is None:
            return (f'<Response>{login}<{entity} transactionid=""><Status code="529">Input request module '
                    f"is Invalid</Status></{entity}></Response>")
        return f"<Response>{login}{''.join(_xml(entity, r) for r in recs)}</Response>"


def _xml(tag, v):
    if isinstance(v, list):
        return "".join(_xml(tag, x) for x in v)
    if isinstance(v, dict):
        attrs = "".join(f' {k[1:]}="{x}"' for k, x in v.items() if k.startswith("@"))
        inner = "".join(_xml(k, x) for k, x in v.items() if not k.startswith(("@", "#")))
        return f"<{tag}{attrs}>{v.get('#text', '')}{inner}</{tag}>"
    return f"<{tag}>{v}</{tag}>"


def test_audit_tool_end_to_end(tmp_path):
    d = base_data(SpoofPrevention=[{"SpoofPrevention": "Disable"}], ATP=None)
    mcp = FastMCP("t")
    sophos_mod.register(mcp, {"firewalls": {"fw": {"host": "192.0.2.1", "username": "u", "password": "p"}}},
                        tmp_path, transport=DataTransport(d))

    async def go():
        _, r = await mcp.call_tool("sophos_security_audit", {"firewall": "fw", "min_severity": "medium"})
        _, a = await mcp.call_tool("sophos_admin_access", {"firewall": "fw"})
        _, v = await mcp.call_tool("sophos_vpn", {"firewall": "fw"})
        return r, a, v
    r, a, v = anyio.run(go)
    assert r["counts"]["medium"] == 1 and [f["check"] for f in r["findings"]] == ["spoof_prevention"]
    assert {x["username"] for x in a["administrators"]} == {"boss", "api-ro"}
    assert v["ipsec"][0]["algorithms"]["phase1"]["dh_groups"] == ["14(DH2048)", "19(ecp256)"]
