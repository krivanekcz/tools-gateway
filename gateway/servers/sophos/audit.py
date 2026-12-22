"""Heuristic security checks over SFOS configuration.

Input: entity name -> records (None when the entity could not be read). Output:
findings with severity (high, medium, low, info), what was found, the evidence and a
recommended fix. Heuristics, not a compliance scan: findings are for a human to judge.
"""

from __future__ import annotations

import re
from typing import Any

from .summary import (ADMIN_SERVICES, ANY, acl_rows, admins, as_list, enabled, ipsec_connections,
                      ipsec_profiles, names, nat_kind, otp_state, policy, zone_access)

# Entities the audit reads.
ENTITIES = [
    "Zone", "LocalServiceACL", "AdminSettings", "User", "OTPSettings", "FirewallRule", "NATRule",
    "VPNIPSecConnection", "VPNProfile", "SSLTunnelAccessSettings", "SpoofPrevention", "DoSSettings",
    "ATP", "Hotfix", "PatternDownload", "BackupRestore", "SNMPCommunity", "AuthenticationServer",
    "IPHost", "IPHostGroup", "FQDNHost", "FQDNHostGroup", "PPTPConfiguration", "L2TPConfiguration",
]

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}

# Services that should not be published to the whole internet.
RISKY_SERVICE = re.compile(
    r"\b(ssh|rdp|3389|telnet|smb|cifs|netbios|445|139|ftp|vnc|59\d\d|mssql|1433|mysql|3306|"
    r"postgres|5432|ldap|389|snmp|161|winrm|5985|5986|rpc|135)\b", re.I)
WEAK_ALGO = re.compile(r"(^|[^A-Z0-9])(DES|3DES|MD5|SHA1|BLOWFISH|BF-CBC|NULL)($|[^A-Z0-9])", re.I)
WEAK_DH = re.compile(r"^(1|2|5)\(")
MAX_LIST = 15


def _f(sev: str, check: str, finding: str, evidence: Any, fix: str) -> dict[str, Any]:
    return {"severity": sev, "check": check, "finding": finding, "evidence": evidence, "recommendation": fix}


def _short(items: list[Any]) -> list[Any]:
    return items[:MAX_LIST] + ([f"... {len(items) - MAX_LIST} more"] if len(items) > MAX_LIST else [])


def _one(data: dict[str, Any], entity: str) -> dict[str, Any]:
    recs = data.get(entity) or []
    return recs[0] if recs and isinstance(recs[0], dict) else {}


def _object_names(data: dict[str, Any]) -> set[str]:
    out: set[str] = set()
    for ent in ("IPHost", "IPHostGroup", "FQDNHost", "FQDNHostGroup"):
        out |= {r.get("Name", "") for r in data.get(ent) or []}
    return out


def _is_broad_source(hosts: list[str], known: set[str], known_loaded: bool) -> list[str]:
    """Source entries that stand for many addresses: Any, built-in internet groups, or
    country/region objects (names that are not user-defined host objects)."""
    broad = []
    for h in hosts:
        if h == ANY or "internet" in h.lower():
            broad.append(h)
        elif known_loaded and h not in known:
            broad.append(h)  # countries / regions (Czech Republic, Europe, ...)
    return broad


def audit(data: dict[str, Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    known = _object_names(data)
    known_loaded = data.get("IPHost") is not None

    # ---------------------------------------------------------------- admin access
    zones = zone_access(data.get("Zone") or [])
    wan_zones = [z for z in zones if z["type"].upper() == "WAN"]
    for z in wan_zones:
        if z["admin"]:
            out.append(_f("high", "wan_admin_access", f"Admin services {z['admin']} enabled for the whole "
                          f"{z['zone']} zone", z, "Turn off HTTPS/SSH for WAN in Administration > Device "
                          "access; allow specific admin addresses with a local service ACL exception rule."))
        if "UserPortal" in z["other"]:
            out.append(_f("medium", "wan_user_portal", f"User portal reachable from the whole {z['zone']} zone",
                          z, "Turn off the user portal on WAN (Device access) unless it is needed; it is a "
                          "frequent target of attacks."))

    otp = otp_state(_one(data, "OTPSettings")) if data.get("OTPSettings") is not None else None
    vpn_from_wan: set[str] = {s for z in wan_zones for s in z["other"] if s in ("SSLVPN", "VPNPortal")}

    for a in acl_rows(data.get("LocalServiceACL") or []):
        if a["action"].lower() != "accept":
            continue
        broad = _is_broad_source(a["src_hosts"], known, known_loaded)
        admin = sorted(ADMIN_SERVICES & set(a["services"]))
        if a["src_zone"] in ("WAN", ANY):
            if broad:
                vpn_from_wan |= {s for s in a["services"] if s in ("SSLVPN", "VPNPortal")}
            if admin and broad:
                out.append(_f("high", "acl_admin_broad", f"Local service ACL '{a['name']}' allows {admin} "
                              f"from broad sources {broad}", a, "Limit admin access to specific "
                              "management addresses (or use VPN); never to countries or Any."))
            elif admin:
                out.append(_f("info", "acl_admin_exception", f"Admin access {admin} allowed from {a['src_hosts']} "
                              f"(rule '{a['name']}')", a, "Check that these addresses are still yours and "
                              "the list is as short as possible."))

    if otp is not None:
        if not otp.get("web_admin"):
            out.append(_f("high", "otp_web_admin", "OTP (MFA) is not used for the web admin console",
                          {"otp_settings": otp}, "Enable OTP for WebAdmin in Authentication > One-time password "
                          "and for all administrators."))
        else:
            no_otp = [a for a in admins(data.get("User") or [], otp)
                      if not a["otp_web_admin"] and enabled(a["status"])]
            ro = [a["username"] for a in no_otp if "read" in a["profile"].lower()]
            rw = [a["username"] for a in no_otp if "read" not in a["profile"].lower()]
            if rw:
                out.append(_f("high", "admin_without_otp", f"{len(rw)} administrator(s) with write access "
                              f"are not covered by OTP", {"admins": rw, "otp_users": otp.get("users"),
                                                         "otp_groups": otp.get("groups")},
                              "Add them to the OTP users (or enable OTP for all users). Accounts that log in "
                              "through AD still need OTP on the firewall."))
            if ro:
                out.append(_f("low", "readonly_admin_without_otp", f"Read-only administrator(s) without OTP: {ro}",
                              {"admins": ro}, "Fine for API-only accounts (the XML API has no second factor) "
                              "if they are limited to known source addresses; otherwise add OTP."))
        for svc, key, label in (("SSLVPN", "ssl_vpn", "SSL VPN"), ("VPNPortal", "vpn_portal", "VPN portal")):
            if svc in vpn_from_wan and not otp.get(key):
                out.append(_f("high" if svc == "SSLVPN" else "medium", f"otp_{key}",
                              f"{label} is reachable from the internet without OTP",
                              {"reachable_from_wan": True, f"otp_{key}": False},
                              f"Enable OTP for {label} (Authentication > One-time password) for all VPN users; "
                              f"stolen passwords are the usual way into SSL VPNs."))

    adm = _one(data, "AdminSettings")
    if adm:
        ls = adm.get("LoginSecurity") or {}
        if ls and not enabled(ls.get("BlockLogin")):
            out.append(_f("medium", "login_block", "Blocking of repeated failed admin logins is off",
                          ls, "Enable 'Block login' after a few unsuccessful attempts."))
        try:
            if int(ls.get("LogoutSession") or 0) > 30:
                out.append(_f("low", "admin_session_timeout", f"Admin session timeout is {ls['LogoutSession']} min",
                              ls, "Use 10-15 minutes."))
        except ValueError:
            pass
        pc = adm.get("PasswordComplexitySettings") or {}
        if pc and not enabled(pc.get("PasswordComplexityCheck")):
            out.append(_f("medium", "password_complexity", "Password complexity check is off", pc,
                          "Enable it with a minimum length of at least 12."))
        try:
            ml = int(((pc.get("PasswordComplexity") or {}).get("MinimumPasswordLengthValue")) or 0)
            if 0 < ml < 12:
                out.append(_f("low", "password_length", f"Minimum password length is {ml}", pc,
                              "Raise it to 12 or more."))
        except ValueError:
            pass

    # ---------------------------------------------------------------- firewall rules
    rules = data.get("FirewallRule") or []
    no_ips_from_wan, no_log, disabled, broad_rules = [], [], [], []
    for r in rules:
        p = policy(r)
        name = r.get("Name", "")
        if not enabled(r.get("Status")):
            disabled.append(name)
            continue
        if str(p.get("Action", "")).lower() != "accept":
            continue
        sz = names(p.get("SourceZones"), "Zone")
        sn = names(p.get("SourceNetworks"), "Network")
        dn = names(p.get("DestinationNetworks"), "Network")
        sv = names(p.get("Services"), "Service")
        from_wan = "WAN" in sz or sz == [ANY]
        if from_wan and sn == [ANY] and dn == [ANY] and sv == [ANY]:
            out.append(_f("high", "rule_any_from_wan", f"Rule '{name}' accepts any traffic from WAN to any "
                          "destination", {"rule": name, "src_zones": sz}, "Restrict destination, services "
                          "and, if possible, source."))
        elif sn == [ANY] and dn == [ANY] and sv == [ANY]:
            broad_rules.append(name)
        if from_wan and sz != [ANY] and str(p.get("IntrusionPrevention") or "None") == "None":
            no_ips_from_wan.append(name)
        if not enabled(p.get("LogTraffic")):
            no_log.append(name)
    if broad_rules:
        out.append(_f("medium", "rule_any_any", f"{len(broad_rules)} accept rule(s) with any source network, "
                      "any destination network and any service", _short(broad_rules),
                      "Narrow them down; any-any rules between zones defeat segmentation."))
    if no_ips_from_wan:
        out.append(_f("medium", "rule_wan_without_ips", f"{len(no_ips_from_wan)} accept rule(s) from WAN "
                      "without an IPS policy", _short(no_ips_from_wan),
                      "Apply an IPS policy (e.g. WAN TO LAN / WAN TO DMZ) to rules that accept inbound traffic."))
    if no_log:
        out.append(_f("low", "rule_no_logging", f"{len(no_log)} accept rule(s) do not log traffic",
                      _short(no_log), "Enable 'Log firewall traffic' so incidents can be investigated."))
    if disabled:
        out.append(_f("info", "rule_disabled", f"{len(disabled)} disabled firewall rule(s)", _short(disabled),
                      "Delete rules that are no longer needed."))

    # ---------------------------------------------------------------- NAT / published services
    published, risky = [], []
    # A DNAT whose same-named firewall rule drops the traffic is a sinkhole, not a publication.
    dropped = {r.get("Name") for r in rules if enabled(r.get("Status"))
               and str(policy(r).get("Action", "")).lower() in ("drop", "reject")}
    for r in data.get("NATRule") or []:
        if not enabled(r.get("Status")) or "DNAT" not in nat_kind(r) or r.get("Name") in dropped:
            continue
        src = names(r.get("OriginalSourceNetworks"), "Network")
        svc = names(r.get("OriginalServices"), "Service") + [str(r.get("TranslatedService", ""))]
        entry = {"rule": r.get("Name", ""), "from": src,
                 "to": r.get("TranslatedDestination"), "services": svc[:-1]}
        broad = _is_broad_source(src, known, known_loaded)
        if broad:
            published.append(entry)
            if any(RISKY_SERVICE.search(s) for s in svc):
                risky.append(entry)
    if risky:
        out.append(_f("high", "nat_risky_service_public", f"{len(risky)} DNAT rule(s) publish remote-access "
                      "or file/directory services to broad sources", _short(risky),
                      "Do not publish SSH/RDP/SMB/LDAP/databases to the internet; use VPN or restrict the "
                      "source to known addresses."))
    if published:
        out.append(_f("info", "nat_published", f"{len(published)} service(s) published to broad sources "
                      "through DNAT", _short(published), "Review that each is still needed and protected "
                      "(IPS on the matching firewall rule, WAF for web servers)."))

    # ---------------------------------------------------------------- VPN
    profiles = ipsec_profiles(data.get("VPNProfile") or [])
    for c in ipsec_connections(data.get("VPNIPSecConnection") or [], profiles):
        algos = c.get("algorithms") or {}
        weak = sorted({a for ph in algos.values() for k in ("encryption", "authentication")
                       for a in ph.get(k, []) if WEAK_ALGO.search(str(a))}
                      | {g for ph in algos.values() for g in ph.get("dh_groups", []) if WEAK_DH.match(str(g))})
        if weak:
            out.append(_f("medium", "ipsec_weak_crypto", f"IPsec connection '{c['name']}' (policy "
                          f"{c['policy']}) allows weak algorithms {weak}", algos,
                          "Use AES-GCM/AES-256 with SHA-256 or better and DH group 14+ (19/20/21 preferred)."))
        if c["authentication"].lower() == "presharedkey":
            out.append(_f("low", "ipsec_psk", f"IPsec connection '{c['name']}' uses a pre-shared key",
                          {"connection": c["name"], "remote": c["remote_host"]},
                          "Make sure the key is long and random, or switch to certificates."))
    ssl = _one(data, "SSLTunnelAccessSettings")
    if ssl:
        algs = [ssl.get("EncryptionAlgorithm", ""), ssl.get("AuthenticationAlgorithm", "")]
        weak = [a for a in algs if a and WEAK_ALGO.search(a)]
        if weak:
            out.append(_f("medium", "sslvpn_weak_crypto", f"SSL VPN uses weak algorithms {weak}",
                          {k: ssl.get(k) for k in ("EncryptionAlgorithm", "AuthenticationAlgorithm", "Keysize")},
                          "Use AES-256-GCM (or AES-128-GCM) with SHA-256 or better."))

    # ---------------------------------------------------------------- system
    sp = _one(data, "SpoofPrevention")
    if sp and not enabled(sp.get("SpoofPrevention")):
        out.append(_f("medium", "spoof_prevention", "IP spoof prevention is off", sp,
                      "Enable spoof prevention (Intrusion prevention > DoS & spoof protection)."))
    dos = _one(data, "DoSSettings")
    if dos:
        flags = [enabled(d.get("ApplyFlag")) for grp in dos.values() if isinstance(grp, dict)
                 for d in grp.values() if isinstance(d, dict) and "ApplyFlag" in d]
        if flags and not any(flags):
            out.append(_f("low", "dos_protection", "No DoS flood protection is applied (SYN/UDP/TCP/ICMP)",
                          {"applied": 0, "available": len(flags)}, "Apply at least SYN flood protection "
                          "with limits that fit your traffic."))
    atp = _one(data, "ATP")
    if atp:
        if not enabled(atp.get("ThreatProtectionStatus")):
            out.append(_f("medium", "atp", "Advanced threat protection is off", atp, "Enable it with 'Log and drop'."))
        elif "drop" not in str(atp.get("Policy", "")).lower():
            out.append(_f("low", "atp_log_only", f"Advanced threat protection only logs ({atp.get('Policy')})",
                          atp, "Use 'Log and drop'."))
    hf = _one(data, "Hotfix")
    if hf and not enabled(hf.get("AllowAutoInstallOfHotFixes")):
        out.append(_f("medium", "hotfix_auto", "Automatic hotfix installation is off", hf,
                      "Enable it: Sophos ships urgent security fixes as hotfixes."))
    pd = _one(data, "PatternDownload")
    if pd and not enabled(pd.get("AutoUpdate")):
        out.append(_f("medium", "pattern_updates", "Automatic pattern (signature) updates are off", pd,
                      "Enable automatic updates."))
    br = _one(data, "BackupRestore")
    if data.get("BackupRestore") is not None:
        sched = br.get("ScheduleBackup") or {}
        freq = str(sched.get("BackupFrequency", "")).lower()
        if not sched or freq in ("", "never", "none"):
            out.append(_f("medium", "backup_schedule", "No scheduled configuration backup", sched,
                          "Schedule a daily backup to an off-box location."))
        elif str(sched.get("BackupMode", "")).upper() == "FTP":
            out.append(_f("low", "backup_ftp", "Scheduled backups go over plain FTP", {
                "mode": sched.get("BackupMode"), "server": sched.get("FTPServer"),
                "frequency": sched.get("BackupFrequency")},
                "FTP sends the login in clear text; use SCP/SFTP or e-mail if possible, and keep an "
                "encryption password on the backup."))
    if data.get("SNMPCommunity"):
        out.append(_f("medium", "snmp_v1v2", f"{len(data['SNMPCommunity'])} SNMP v1/v2c communit(ies) configured",
                      [c.get("Name", "") for c in data["SNMPCommunity"]],
                      "Use SNMPv3 with authentication and privacy, or remove unused communities."))
    for srv in as_list(_one(data, "AuthenticationServer").get("ActiveDirectory")):
        if not isinstance(srv, dict) or not srv.get("ServerName"):
            continue
        sec = str(srv.get("ConnectionSecurity", ""))
        if sec.lower() in ("", "simple", "plaintext", "none"):
            out.append(_f("medium", "ad_plaintext", f"AD server '{srv['ServerName']}' is queried without TLS",
                          {"server": srv.get("ServerAddress"), "security": sec},
                          "Use SSL/TLS (LDAPS 636) or STARTTLS."))
        elif not enabled(srv.get("ValidCertReq")):
            out.append(_f("low", "ad_cert_not_validated", f"AD server '{srv['ServerName']}' certificate is not "
                          "validated", {"server": srv.get("ServerAddress"), "security": sec},
                          "Enable 'Validate server certificate' so the bind password can't be intercepted."))
    # Per-user PPTP/L2TP flags only matter when the service itself is on.
    pptp_cfg = _one(data, "PPTPConfiguration")
    if enabled((pptp_cfg.get("PPTPSettings") or {}).get("PPTPGeneralSettings")):
        members = [str(m) for m in as_list((pptp_cfg.get("PPTPMembers") or {}).get("UserName"))]
        out.append(_f("medium", "pptp_enabled", "PPTP remote access is enabled",
                      {"members": _short(members)}, "PPTP is broken cryptographically; turn it off and "
                      "use SSL VPN (Sophos Connect) or IPsec."))
    l2tp_cfg = _one(data, "L2TPConfiguration")
    if enabled((l2tp_cfg.get("L2TPSettings") or {}).get("L2TPGeneralSettings")):
        out.append(_f("low", "l2tp_enabled", "L2TP remote access is enabled",
                      {"members": _short([str(m) for m in as_list((l2tp_cfg.get("L2TPMembers") or {})
                                                                  .get("UserName"))])},
                      "Prefer Sophos Connect (SSL VPN / IPsec) with OTP; turn L2TP off if unused."))

    unreadable = sorted(e for e in ENTITIES if data.get(e) is None)
    if unreadable:
        out.append(_f("info", "not_checked", "Some settings could not be read, their checks were skipped",
                      unreadable, "Usually the API doesn't offer them on this firmware or the profile "
                      "doesn't allow reading them."))
    out.sort(key=lambda f: SEVERITY_ORDER.get(f["severity"], 9))
    return out
