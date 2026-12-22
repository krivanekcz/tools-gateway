"""Compact views of SFOS configuration records (as returned by api.parse_response).

The XML API leaves out a field when it means "any" (e.g. no SourceZones = any zone),
so every helper here turns a missing value into ["Any"]. Records come back in their
configured order (verified on SFOS 22: each 'After' points at the previous record).
"""

from __future__ import annotations

from typing import Any, Iterable

ANY = "Any"


def as_list(v: Any) -> list[Any]:
    if v is None or v == "" or v == {}:
        return []
    if isinstance(v, list):
        return [x for x in v if x not in (None, "", {})]
    return [v]


def names(container: Any, key: str) -> list[str]:
    """{'Network': ['a', 'b']} -> ['a', 'b'];  missing -> ['Any']."""
    if not isinstance(container, dict):
        return [ANY]
    vals = [str(x) for x in as_list(container.get(key)) if isinstance(x, str)]
    return vals or [ANY]


def unwrap(records: list[dict[str, Any]], key: str) -> list[dict[str, Any]]:
    """Some entities wrap their list in one record, e.g. VPNIPSecConnection -> Configuration[]."""
    out: list[dict[str, Any]] = []
    for r in records:
        if key in r:
            out.extend(x for x in as_list(r[key]) if isinstance(x, dict))
        else:
            out.append(r)
    return out


def enabled(v: Any) -> bool:
    return str(v).strip().lower() in {"enable", "enabled", "on", "1", "yes", "true", "active"}


def policy(rule: dict[str, Any]) -> dict[str, Any]:
    p = rule.get("NetworkPolicy") or rule.get("UserPolicy") or {}
    return p if isinstance(p, dict) else {}


def _matches(name: str, flt: str | None) -> bool:
    return not flt or flt.lower() in name.lower()


# --------------------------------------------------------------------- firewall rules

def firewall_rule_row(pos: int, r: dict[str, Any]) -> dict[str, Any]:
    p = policy(r)
    row: dict[str, Any] = {
        "pos": pos,
        "name": r.get("Name", ""),
        "status": r.get("Status", ""),
        "type": r.get("PolicyType", ""),
        "action": p.get("Action", ""),
        "src_zones": names(p.get("SourceZones"), "Zone"),
        "src_networks": names(p.get("SourceNetworks"), "Network"),
        "dst_zones": names(p.get("DestinationZones"), "Zone"),
        "dst_networks": names(p.get("DestinationNetworks"), "Network"),
        "services": names(p.get("Services"), "Service"),
        "log": p.get("LogTraffic", ""),
        "ips": p.get("IntrusionPrevention", "") or "None",
    }
    if r.get("PolicyType") == "User":
        row["identity"] = names(p.get("Identity"), "Member")
    extras = {
        "web_filter": p.get("WebFilter"), "app_control": p.get("ApplicationControl"),
        "scan_virus": p.get("ScanVirus"), "decrypt_https": p.get("DecryptHTTPS"),
        "schedule": p.get("Schedule"),
    }
    defaults = {"None", "Disable", "All The Time", "", None}
    row.update({k: v for k, v in extras.items() if v not in defaults})
    if r.get("Description"):
        row["description"] = r["Description"]
    return row


def firewall_rules(records: list[dict[str, Any]], name_filter: str | None = None,
                   include_disabled: bool = True) -> list[dict[str, Any]]:
    rows = [firewall_rule_row(i + 1, r) for i, r in enumerate(records)]
    return [r for r in rows if _matches(r["name"], name_filter)
            and (include_disabled or enabled(r["status"]))]


# --------------------------------------------------------------------- NAT

def nat_kind(r: dict[str, Any]) -> str:
    dnat = r.get("TranslatedDestination", "Original") not in ("Original", "", None)
    snat = r.get("TranslatedSource", "Original") not in ("Original", "", None)
    return {(True, True): "DNAT+SNAT", (True, False): "DNAT", (False, True): "SNAT"}.get((dnat, snat), "no NAT")


def nat_rule_row(pos: int, r: dict[str, Any]) -> dict[str, Any]:
    row = {
        "pos": pos,
        "name": r.get("Name", ""),
        "status": r.get("Status", ""),
        "kind": nat_kind(r),
        "orig_src": names(r.get("OriginalSourceNetworks"), "Network"),
        "orig_dst": names(r.get("OriginalDestinationNetworks"), "Network"),
        "orig_service": names(r.get("OriginalServices"), "Service"),
        "to_src": r.get("TranslatedSource", "Original"),
        "to_dst": r.get("TranslatedDestination", "Original"),
        "to_service": r.get("TranslatedService", "Original"),
    }
    out_if = names(r.get("OutboundInterfaces"), "Interface")
    if out_if != [ANY]:
        row["out_interfaces"] = out_if
    if r.get("Description"):
        row["description"] = r["Description"]
    return row


def nat_rules(records: list[dict[str, Any]], name_filter: str | None = None,
              include_disabled: bool = True) -> list[dict[str, Any]]:
    rows = [nat_rule_row(i + 1, r) for i, r in enumerate(records)]
    return [r for r in rows if _matches(r["name"], name_filter)
            and (include_disabled or enabled(r["status"]))]


# --------------------------------------------------------------------- admin access

ADMIN_SERVICES = {"HTTPS", "SSH"}


def zone_access(zones: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out = []
    for z in zones:
        acc = z.get("ApplianceAccess") or {}
        services = sorted(svc for grp in acc.values() if isinstance(grp, dict)
                          for svc, val in grp.items() if enabled(val))
        out.append({"zone": z.get("Name", ""), "type": z.get("Type", ""),
                    "admin": sorted(ADMIN_SERVICES & set(services)),
                    "other": [s for s in services if s not in ADMIN_SERVICES]})
    return out


def acl_rows(acls: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows = []
    for a in acls:
        hosts = a.get("Hosts") or {}
        rows.append({
            "name": a.get("RuleName") or a.get("Name", ""),
            "action": a.get("Action", ""),
            "src_zone": a.get("SourceZone", ANY) or ANY,
            "src_hosts": names(hosts, "Host"),
            "dst_hosts": names(hosts, "DstHost"),
            "services": names(a.get("Services"), "Service"),
        })
    return rows


def otp_state(otp: dict[str, Any] | None) -> dict[str, Any]:
    if not otp:
        return {}
    users = otp.get("otpUsers") or {}
    return {
        "all_users": enabled(otp.get("allUsers")),
        "users": [str(u) for u in as_list(users.get("user") if isinstance(users, dict) else None)],
        "groups": [str(g) for g in as_list(users.get("group") if isinstance(users, dict) else None)],
        "web_admin": enabled(otp.get("otpWebAdmin")),
        "user_portal": enabled(otp.get("otpUserPortal")),
        "vpn_portal": enabled(otp.get("otpVPNPortal")),
        "ssl_vpn": enabled(otp.get("otpSSLVPN")),
        "ipsec": enabled(otp.get("otpIPsec")),
        "raw_otp": otp.get("otp"),
    }


def otp_covers(state: dict[str, Any], username: str, groups: Iterable[str] = ()) -> bool:
    if not state:
        return False
    if state.get("all_users"):
        return True
    return username in state.get("users", []) or bool(set(groups) & set(state.get("groups", [])))


def admins(users: list[dict[str, Any]], otp: dict[str, Any]) -> list[dict[str, Any]]:
    out = []
    for u in users:
        if u.get("UserType") != "Administrator":
            continue
        name = u.get("Username") or u.get("Name", "")
        out.append({
            "username": name, "profile": u.get("Profile", ""), "status": u.get("Status", ""),
            "group": u.get("Group", ""),
            "local_password": bool(u.get("PasswordHash")),
            "otp_web_admin": bool(otp.get("web_admin")) and otp_covers(otp, name, as_list(u.get("Group"))),
        })
    return out


# --------------------------------------------------------------------- VPN / interfaces

def _algos(phase: Any) -> dict[str, Any]:
    if not isinstance(phase, dict):
        return {}
    enc = [v for k, v in phase.items() if k.startswith("EncryptionAlgorithm") and v]
    auth = [v for k, v in phase.items() if k.startswith("AuthenticationAlgorithm") and v]
    dh = names(phase.get("SupportedDHGroups"), "DHGroup") if phase.get("SupportedDHGroups") else []
    if not dh and phase.get("DHGroup"):
        dh = [str(x) for x in as_list(phase.get("DHGroup"))]
    out = {"encryption": enc, "authentication": auth}
    if dh:
        out["dh_groups"] = dh
    if phase.get("KeyLife"):
        out["key_life"] = phase["KeyLife"]
    return out


def ipsec_profiles(profiles: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    return {p.get("Name", ""): {"phase1": _algos(p.get("Phase1")), "phase2": _algos(p.get("Phase2"))}
            for p in profiles}


def ipsec_connections(conns: list[dict[str, Any]], profiles: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    out = []
    for c in unwrap(conns, "Configuration"):
        out.append({
            "name": c.get("Name", ""), "type": c.get("ConnectionType", ""),
            "status": c.get("Status", ""), "remote_host": c.get("RemoteHost", ""),
            "authentication": c.get("AuthenticationType", ""), "policy": c.get("Policy", ""),
            "local_networks": [str(x) for x in as_list(c.get("LocalSubnet"))] or [ANY],
            "remote_networks": names(c.get("RemoteNetwork"), "Network"),
            "algorithms": profiles.get(c.get("Policy", ""), {}),
        })
    return out


def interfaces(ifaces: list[dict[str, Any]], vlans: list[dict[str, Any]],
               aliases: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows = []
    for kind, recs in (("interface", ifaces), ("vlan", vlans)):
        for r in recs:
            row = {"kind": kind, "name": r.get("Name", ""), "hardware": r.get("Hardware", ""),
                   "zone": r.get("NetworkZone") or r.get("Zone", ""),
                   "ip": "/".join(x for x in (r.get("IPAddress", ""), r.get("Netmask", "")) if x),
                   "status": r.get("Status") or r.get("InterfaceStatus", "")}
            if kind == "vlan":
                row["vlan_id"] = r.get("VLANID", "")
            if r.get("GatewayIP"):
                row["gateway"] = r["GatewayIP"]
            rows.append(row)
    for a in aliases:
        rows.append({"kind": "alias", "name": a.get("Name", ""), "hardware": a.get("Interface", ""),
                     "ip": "/".join(x for x in (a.get("IPAddress", ""), a.get("Netmask", "")) if x)})
    return rows
