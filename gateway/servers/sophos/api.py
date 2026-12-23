"""Sophos Firewall (SFOS) XML API client: configuration, TLS pinning, XML <-> dict.

The XML API takes one POST per request to ``/webconsole/APIController`` with the
request document in the ``reqxml`` form field; credentials travel inside every
request (there is no session). The gateway only ever builds ``<Get>`` requests.

TLS: firewalls usually present a self-signed certificate or one issued for a host
name while being reached by IP. Per firewall, ``tls_verify`` is one of

* ``tofu`` (default): pin the certificate's SHA-256 on first use in
  ``<data>/known_certs.json``; refuse to send credentials if it changes,
* ``ca``: normal CA + host name verification (``server_name`` overrides the name
  checked, e.g. when connecting by IP),
* ``insecure``: no verification (not recommended).

``tls_fingerprint`` pins a known certificate explicitly. The certificate is checked
on the connection that carries the credentials, before anything is sent.
"""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import re
import socket
import ssl
import threading
import urllib.parse
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable
from xml.sax.saxutils import escape

from .snmp import SnmpTarget

API_PATH = "/webconsole/APIController"
ENTITY_RE = re.compile(r"^[A-Za-z][A-Za-z0-9]{1,63}$")
CRITERIA = {"=", "!=", "like"}
TLS_MODES = {"tofu", "ca", "insecure"}

# Tags whose values are secrets (passwords come back encrypted, but even those stay out).
SECRET_TAG = re.compile(
    r"(password|passwd|passphrase|secret|presharedkey|psk|privatekey|^key$|token|community|seed|"
    r"sharedkey|authkey|encryptionkey|apikey)", re.I)
# ...unless the tag describes a setting about secrets rather than a secret itself
# (MinimumPasswordLength, PasswordComplexityCheck, KeyLifeTime, AuthenticationType)...
SAFE_TAG = re.compile(r"(length|complexity|check|lifetime|expir|interval|type|mode|policy|strength|"
                      r"history|age|attempt|algorithm|group|rotation|renew)", re.I)
# ...or the value is just a switch / permission level.
SAFE_VALUES = {"enable", "disable", "enabled", "disabled", "on", "off", "yes", "no", "none", "true",
               "false", "read-only", "read-write", "readonly", "readwrite", "default", "0", "1"}
REDACTED = "***"


def _is_secret(tag: str, value: Any) -> bool:
    tag = tag.lstrip("@")
    return (isinstance(value, str) and bool(value) and bool(SECRET_TAG.search(tag))
            and not SAFE_TAG.search(tag) and value.strip().lower() not in SAFE_VALUES)


class SophosError(RuntimeError):
    pass


@dataclass
class Settings:
    timeout: float = 20
    tls_verify: str = "tofu"

    @classmethod
    def from_dict(cls, d: dict[str, Any] | None) -> "Settings":
        d = d or {}
        s = cls(timeout=float(d.get("timeout", cls.timeout)),
                tls_verify=str(d.get("tls_verify", cls.tls_verify)))
        if s.tls_verify not in TLS_MODES:
            raise ValueError(f"sophos tls_verify must be one of {sorted(TLS_MODES)}, not {s.tls_verify!r}")
        return s


def _secret(where: str, d: dict[str, Any], key: str) -> str | None:
    if d.get(f"{key}_env"):
        val = os.environ.get(d[f"{key}_env"])
        if val is None:
            raise ValueError(f"{where}: env variable {d[f'{key}_env']} is not set")
        return val
    return d.get(key)


def _norm_fp(fp: str) -> str:
    fp = re.sub(r"[^0-9a-fA-F]", "", fp or "").lower()
    if fp and len(fp) != 64:
        raise ValueError("tls_fingerprint must be a SHA-256 fingerprint (64 hex digits)")
    return fp


@dataclass
class Firewall:
    name: str
    host: str
    username: str
    password: str = field(repr=False)
    description: str = ""
    port: int = 4444
    tls_verify: str = "tofu"
    server_name: str | None = None
    tls_fingerprint: str = ""
    api_version: str | None = None
    snmp: SnmpTarget | None = None
    log_viewer: bool = False

    @classmethod
    def from_dict(cls, name: str, d: dict[str, Any], settings: Settings) -> "Firewall":
        where = f"sophos firewall {name}"
        for key in ("host", "username"):
            if not d.get(key):
                raise ValueError(f"{where}: '{key}' is required")
        password = _secret(where, d, "password")
        if not password:
            raise ValueError(f"{where}: password or password_env is required")
        fw = cls(
            name=name,
            host=str(d["host"]),
            username=str(d["username"]),
            password=password,
            description=str(d.get("description", "")),
            port=int(d.get("port", 4444)),
            tls_verify=str(d.get("tls_verify", settings.tls_verify)),
            server_name=d.get("server_name"),
            tls_fingerprint=_norm_fp(str(d.get("tls_fingerprint", ""))),
            api_version=str(d["api_version"]) if d.get("api_version") else None,
            snmp=SnmpTarget.from_dict(where, str(d["host"]), d["snmp"], _secret) if d.get("snmp") else None,
            log_viewer=d.get("log_viewer", False) is True,
        )
        if fw.tls_verify not in TLS_MODES:
            raise ValueError(f"{where}: tls_verify must be one of {sorted(TLS_MODES)}")
        return fw


# --------------------------------------------------------------------- XML

def build_get(fw: Firewall, entity: str, name_filter: str | None = None, criteria: str = "like") -> str:
    if not ENTITY_RE.match(entity):
        raise ValueError(f"invalid entity name {entity!r} (letters and digits only, e.g. FirewallRule)")
    if criteria not in CRITERIA:
        raise ValueError(f"criteria must be one of {sorted(CRITERIA)}")
    flt = ""
    if name_filter:
        flt = (f'<Filter><key name="Name" criteria="{escape(criteria)}">'
               f"{escape(name_filter)}</key></Filter>")
    ver = f' APIVersion="{escape(fw.api_version, {chr(34): "&quot;"})}"' if fw.api_version else ""
    return (f"<Request{ver}><Login><Username>{escape(fw.username)}</Username>"
            f"<Password>{escape(fw.password)}</Password></Login>"
            f"<Get><{entity}>{flt}</{entity}></Get></Request>")


def element_to_data(el: ET.Element) -> Any:
    """XML element -> plain data. Repeated child tags become lists, attributes '@attr'."""
    children = list(el)
    if not children and not el.attrib:
        return (el.text or "").strip()
    out: dict[str, Any] = {f"@{k}": v for k, v in el.attrib.items()}
    grouped: dict[str, list[Any]] = {}
    for child in children:
        grouped.setdefault(child.tag, []).append(element_to_data(child))
    for tag, vals in grouped.items():
        out[tag] = vals[0] if len(vals) == 1 else vals
    text = (el.text or "").strip()
    if text:
        out["#text"] = text
    return out


def redact(data: Any, _key: str = "") -> Any:
    if isinstance(data, dict):
        # Only leaf values are secrets; a block such as PasswordComplexitySettings is not.
        # '#text' is the value of an element with attributes, e.g. <Password hashform="mode1">.
        return {k: (REDACTED if _is_secret(_key if k == "#text" else k, v) else redact(v, k))
                for k, v in data.items()}
    if isinstance(data, list):
        return [REDACTED if _is_secret(_key, v) else redact(v, _key) for v in data]
    return data


def parse_response(fw_name: str, entity: str, text: str) -> list[dict[str, Any]]:
    """Return the entity records, or raise SophosError for login / API errors."""
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        raise SophosError(f"{fw_name}: {entity}: response is not XML ({exc}); the entity may not be "
                          f"readable through the API, or this is not the SFOS admin port") from None

    login = root.find("Login")
    if login is not None:
        status = (login.findtext("status") or login.findtext("Status") or "").strip()
        if status and "success" not in status.lower():
            raise SophosError(f"{fw_name}: login failed: {status}")
    top_status = root.find("Status")
    if top_status is not None and not root.findall(entity):
        code = top_status.get("code", "")
        msg = (top_status.text or "").strip()
        hint = ""
        if "api" in msg.lower() and ("allow" in msg.lower() or "access" in msg.lower()):
            hint = " (check Administration > API access: enabled, and this host's IP allowed)"
        raise SophosError(f"{fw_name}: {msg or 'error'}{f' [code {code}]' if code else ''}{hint}")

    records: list[dict[str, Any]] = []
    for el in root.findall(entity):
        st = el.find("Status")
        if st is not None and len(el) == 1:
            code = st.get("code", "")
            msg = (st.text or "").strip()
            if "zero" in msg.lower() or code == "526":
                continue  # no records
            raise SophosError(f"{fw_name}: {entity}: {msg}{f' [code {code}]' if code else ''}")
        data = element_to_data(el)
        if isinstance(data, dict):
            data.pop("@transactionid", None)
        records.append(redact(data) if isinstance(data, dict) else {"value": data})
    if not records and root.find(entity) is None and login is None:
        raise SophosError(f"{fw_name}: unexpected response without <{entity}> or <Login>")
    return records


# --------------------------------------------------------------------- transport

class CertPins:
    """SHA-256 certificate pins per firewall, persisted as JSON."""

    def __init__(self, path: Path):
        self.path = path
        self._lock = threading.Lock()

    def _load(self) -> dict[str, dict[str, str]]:
        try:
            return json.loads(self.path.read_text())
        except FileNotFoundError:
            return {}

    def check(self, fw: Firewall, fp: str) -> None:
        if fw.tls_fingerprint:
            if fp != fw.tls_fingerprint:
                raise SophosError(f"{fw.name}: TLS certificate {fp} does not match the configured "
                                  f"tls_fingerprint; refusing to send credentials")
            return
        with self._lock:
            pins = self._load()
            key = fw.name
            known = pins.get(key)
            if known is None:
                pins[key] = {"host": f"{fw.host}:{fw.port}", "sha256": fp}
                self.path.parent.mkdir(parents=True, exist_ok=True)
                tmp = self.path.with_suffix(".tmp")
                tmp.write_text(json.dumps(pins, indent=2, sort_keys=True))
                tmp.replace(self.path)
                return
            if known.get("sha256") != fp:
                raise SophosError(
                    f"{fw.name}: TLS certificate changed (pinned {known.get('sha256')}, now {fp}); "
                    f"refusing to send credentials. If the firewall's certificate was renewed on "
                    f"purpose, remove the '{key}' entry from {self.path} (or set tls_fingerprint).")


Transport = Callable[[Firewall, str, float], str]


def open_tls(fw: Firewall, pins: CertPins, timeout: float) -> ssl.SSLSocket:
    """Connect and verify the certificate; only then may credentials be sent."""
    ctx = ssl.create_default_context()
    if fw.tls_verify != "ca" or fw.tls_fingerprint:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE  # checked against the pin below instead
    if fw.tls_verify == "ca" and not fw.tls_fingerprint:
        sni = fw.server_name or fw.host
    else:
        sni = fw.server_name or (None if _is_ip(fw.host) else fw.host)
    raw = socket.create_connection((fw.host, fw.port), timeout=timeout)
    try:
        sock = ctx.wrap_socket(raw, server_hostname=sni)
    except ssl.SSLCertVerificationError as exc:
        raw.close()
        raise SophosError(f"{fw.name}: TLS verification failed ({exc.verify_message}). With "
                          f"tls_verify: ca set server_name to a name in the certificate, or use "
                          f"tls_verify: tofu") from None
    except Exception:
        raw.close()
        raise
    try:
        if fw.tls_fingerprint or fw.tls_verify == "tofu":
            pins.check(fw, hashlib.sha256(sock.getpeercert(binary_form=True) or b"").hexdigest())
    except Exception:
        sock.close()
        raise
    return sock


def make_https_transport(pins: CertPins) -> Transport:
    def send(fw: Firewall, reqxml: str, timeout: float) -> str:
        sock = open_tls(fw, pins, timeout)
        try:
            conn = http.client.HTTPSConnection(fw.host, fw.port, timeout=timeout)
            conn.sock = sock  # already connected and checked: http.client won't reconnect
            body = urllib.parse.urlencode({"reqxml": reqxml})
            conn.request("POST", API_PATH, body=body, headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Accept": "application/xml",
                "Host": f"{fw.server_name or fw.host}:{fw.port}",
            })
            resp = conn.getresponse()
            data = resp.read(20 * 1024 * 1024 + 1)
            if len(data) > 20 * 1024 * 1024:
                raise SophosError(f"{fw.name}: response larger than 20 MiB")
            if resp.status != 200:
                raise SophosError(f"{fw.name}: HTTP {resp.status} {resp.reason}")
            return data.decode("utf-8", errors="replace")
        finally:
            sock.close()

    return send


def _is_ip(host: str) -> bool:
    try:
        socket.inet_pton(socket.AF_INET6 if ":" in host else socket.AF_INET, host)
        return True
    except OSError:
        return False


class SophosClient:
    def __init__(self, fw: Firewall, settings: Settings, transport: Transport):
        self.fw = fw
        self.settings = settings
        self.transport = transport

    def get(self, entity: str, name_filter: str | None = None, criteria: str = "like") -> list[dict[str, Any]]:
        reqxml = build_get(self.fw, entity, name_filter, criteria)
        try:
            text = self.transport(self.fw, reqxml, self.settings.timeout)
        except SophosError:
            raise
        except (OSError, http.client.HTTPException) as exc:
            raise SophosError(f"{self.fw.name}: cannot reach {self.fw.host}:{self.fw.port}: {exc}") from None
        return parse_response(self.fw.name, entity, text)
