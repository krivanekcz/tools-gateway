"""Search firewall logs through the web admin's Log Viewer. Reads only, stores nothing.

SFOS has no documented way to query logs, so this uses the requests the Log Viewer page
makes (found on SFOS 22.0.3); a firmware update may change them. The same endpoint also
takes configuration changes, so requests are built only here: sign in, read logs, sign
out. The firewall user should have a read-only profile as well.

The server filters, newest entry first, in pages; data sits in numbered database files,
which makes it possible to jump to an older time. Every result is checked again here,
because the free-text filter matches word beginnings (10.0.0.1 also finds 10.0.0.10).
"""

from __future__ import annotations

import http.client
import json
import re
import threading
import time
import urllib.parse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Any, Callable, Iterator

from .api import CertPins, Firewall, SophosError, open_tls

CONTEXT = "/webconsole"
MODE_LOGIN, MODE_LOGS = 151, 5001
PAGE = 2000
BUDGET = 40.0           # seconds of searching per tool call
LOGIN_COOLDOWN = 900.0  # after a refused login; SFOS blocks an address after a few of them
MAX_RESPONSE = 40 * 1024 * 1024

# (firewall, method, path, body, headers, timeout) -> (status, [(header, value)], text)
Requester = Callable[[Firewall, str, str, "str | None", dict[str, str], float],
                     "tuple[int, list[tuple[str, str]], str]"]


def make_requester(pins: CertPins) -> Requester:
    def request(fw: Firewall, method: str, path: str, body: str | None, headers: dict[str, str],
                timeout: float) -> tuple[int, list[tuple[str, str]], str]:
        sock = open_tls(fw, pins, timeout)
        try:
            conn = http.client.HTTPSConnection(fw.host, fw.port, timeout=timeout)
            conn.sock = sock
            conn.request(method, path, body=body, headers=headers)
            resp = conn.getresponse()
            data = resp.read(MAX_RESPONSE + 1)
            if len(data) > MAX_RESPONSE:
                raise SophosError(f"{fw.name}: Log Viewer response too large")
            return resp.status, resp.getheaders(), data.decode("utf-8", "replace")
        finally:
            sock.close()
    return request


# ------------------------------------------------------------------ values

SPAN_RE = re.compile(r"^(\d+)\s*([smhd])$")
UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400}
FIELD_RE = re.compile(r"^[A-Za-z_]\w{0,63}$")
# The same in every entry, or internal numbering.
NOISE = {"device_name", "messageid", "userid", "tz_code", "tz_offset", "flags", "policy_type", "bitmask",
         "transaction_id", "ether_type", "event_timestamp", "raw_data", "virt_con_id"}
IP_FIELDS = ("src_ip", "dst_ip", "src_trans_ip", "dst_trans_ip", "leased_ip", "endpoint_ip", "local_ip")
URL_USERINFO_RE = re.compile(r"(\b[a-z][a-z0-9+.-]*://)[^/\s@]+@", re.I)
URL_PARAM_RE = re.compile(
    r"([?&;][^=&?;\s]*(?:pass(?:word|wd)?|pwd|token|secret|api_?key|session(?:id)?|sid|auth|signature|sig|"
    r"code|jwt|credential)[^=&?;\s]*=)[^&;\s\"]+", re.I)


def parse_time(value: str) -> float:
    if m := SPAN_RE.match(value.strip().lower()):
        return time.time() - int(m[1]) * UNITS[m[2]]
    try:
        dt = datetime.fromisoformat(value.strip())
    except ValueError:
        raise ValueError(f"invalid time {value!r}: use e.g. 15m, 24h, 2d or 2026-01-31T14:00+01:00") from None
    return (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).timestamp()


def row_time(row: dict[str, Any]) -> float | None:
    """datetime is the firewall's local time, tz_offset e.g. '+0100'."""
    try:
        return datetime.strptime(f"{row['datetime']} {row.get('tz_offset') or '+0000'}",
                                 "%Y-%m-%d %H:%M:%S %z").timestamp()
    except (KeyError, ValueError):
        return None


def iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).isoformat(timespec="seconds")


def scrub(value: Any) -> Any:
    """Mask credentials inside logged URLs."""
    if not isinstance(value, str):
        return value
    return URL_PARAM_RE.sub(r"\1***", URL_USERINFO_RE.sub(r"\1***@", value))


def entry(row: dict[str, Any]) -> dict[str, Any]:
    return {k: scrub(v) for k, v in row.items()
            if v not in ("", None) and not k.startswith("__") and k not in NOISE}


class Filter:
    """Conditions for the firewall plus the exact check done on this side."""

    def __init__(self) -> None:
        self.server: list[tuple[str, str, str]] = []  # field ("" = free text), operator, value
        self.checks: list[Callable[[dict[str, Any]], bool]] = []

    def equals(self, field: str, value: str) -> "Filter":
        self.server.append((field, "=", value))
        self.checks.append(lambda r: str(r.get(field, "")).lower() == value.lower())
        return self

    def differs(self, field: str, value: str) -> "Filter":
        self.server.append((field, "<>", value))
        self.checks.append(lambda r: str(r.get(field, "")).lower() != value.lower())
        return self

    def starts(self, field: str, value: str) -> "Filter":
        self.server.append((field, "like", value))
        self.checks.append(lambda r: str(r.get(field, "")).lower().startswith(value.lower()))
        return self

    def text(self, value: str) -> "Filter":
        self.server.append(("", "", value))
        self.checks.append(lambda r: any(value.lower() in str(v).lower() for v in r.values()))
        return self

    def ip(self, value: str) -> "Filter":
        self.server.append(("", "", value))
        self.checks.append(lambda r: any(r.get(f) == value for f in IP_FIELDS))
        return self

    def as_json(self) -> dict[str, dict[str, str]]:
        return {str(i): {"fieldkey": f, "fieldLabel": "", "condition": op, "conditionLabel": "", "value": v,
                         "valLabel": v, "filterLabel": "", "filtertype": "1" if f else "4"}
                for i, (f, op, v) in enumerate(self.server)}

    def matches(self, row: dict[str, Any]) -> bool:
        return all(c(row) for c in self.checks)


def build_filter(log_type: str | None = None, component: str | None = None, ip: str | None = None,
                 port: int | None = None, user: str | None = None, rule_id: str | None = None,
                 text: str | None = None, denied_only: bool = False) -> Filter:
    f = Filter()
    if log_type:
        f.equals("log_type", log_type)
    if component:
        f.starts("log_component", component)
    if denied_only:
        f.equals("log_subtype", "Denied")
    if port is not None:
        f.equals("dst_port", str(port))
    if user:
        f.starts("user", user)
    if rule_id:
        f.equals("fw_rule_id", str(rule_id))
    if ip:
        f.ip(ip)
    if text:
        f.text(text)
    return f


# ------------------------------------------------------------------ client

class Session:
    """One signed-in Log Viewer session; use as a context manager so it always signs out."""

    def __init__(self, fw: Firewall, request: Requester, timeout: float):
        self.fw, self.request, self.timeout = fw, request, max(timeout, 30)
        self.cookies: dict[str, str] = {}
        self.csrf = ""

    def _send(self, method: str, path: str, body: str | None = None) -> str:
        origin = f"https://{self.fw.server_name or self.fw.host}:{self.fw.port}"
        headers = {"Host": origin[8:], "Origin": origin, "Referer": f"{origin}{CONTEXT}/webpages/login.jsp",
                   "X-Requested-With": "XMLHttpRequest", "User-Agent": "tools-gateway"}
        if self.cookies:
            headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
        if self.csrf:
            headers["X-CSRF-Token"] = self.csrf
        if body is not None:
            headers["Content-Type"] = "application/x-www-form-urlencoded; charset=UTF-8"
        try:
            status, got, text = self.request(self.fw, method, CONTEXT + path, body, headers, self.timeout)
        except (OSError, http.client.HTTPException) as exc:
            raise SophosError(f"{self.fw.name}: cannot reach the web admin: {exc}") from None
        for name, value in got:
            if name.lower() == "set-cookie":
                key, _, val = value.split(";")[0].partition("=")
                self.cookies[key.strip()] = val
        if status >= 400:
            raise SophosError(f"{self.fw.name}: web admin answered HTTP {status}")
        return text

    def _post(self, mode: int, data: dict[str, Any]) -> dict[str, Any]:
        # The only place that posts. Every other mode of this endpoint is off limits.
        if mode not in (MODE_LOGIN, MODE_LOGS):
            raise ValueError("only sign-in and log reading are allowed")
        text = self._send("POST", "/Controller", f"mode={mode}&json={urllib.parse.quote(json.dumps(data))}")
        try:
            out = json.loads(text)
        except ValueError:
            out = None
        if not isinstance(out, dict):
            raise self.changed("the answer is not JSON")
        return out

    def changed(self, what: str) -> SophosError:
        return SophosError(f"{self.fw.name}: unexpected Log Viewer answer ({what}). Log Viewer has no documented "
                           "API; a firmware update may have changed it")

    def __enter__(self) -> "Session":
        self._send("GET", "/webpages/login.jsp")
        r = self._post(MODE_LOGIN, {"username": self.fw.username, "password": self.fw.password, "languageid": "1"})
        if r.get("status") != 200:
            raise LoginRefused(f"{self.fw.name}: web admin login refused (status {r.get('status')}). Check the user "
                               "and that OTP and captcha are not required for it from this address")
        m = re.search(r"c\$rFt0k3n\s*=\s*['\"]([^'\"]+)", self._send("GET", "/webpages/index.jsp"))
        if not m:
            self._logout()
            raise self.changed("no session token")
        self.csrf = m[1]
        return self

    def _logout(self) -> None:
        try:
            self._send("GET", "/webpages/logout.jsp")
        except SophosError:
            pass  # the session times out by itself

    def __exit__(self, *exc: Any) -> None:
        self._logout()

    def page(self, flt: Filter, limit: int, pos: dict[str, Any] | None = None) -> tuple[list[dict[str, Any]],
                                                                                      dict[str, Any]]:
        req = {"mode": MODE_LOGS, "filter": flt.as_json(), "clientLimit": limit, "clientOffset": 0, "limit": limit,
               "offset": 0, "isLive": pos is None, "dbName": "", "rowid": "", "module": [], **(pos or {})}
        r = self._post(MODE_LOGS, req)
        if r.get("status") != 200 or not isinstance(r.get("syslog"), list):
            raise self.changed(f"status {r.get('status')}")
        try:  # each entry is JSON text inside the JSON answer
            rows = [json.loads(x) if isinstance(x, str) else x for x in r["syslog"]]
        except ValueError:
            raise self.changed("unreadable entry") from None
        if not all(isinstance(x, dict) for x in rows):
            raise self.changed("unknown entry format")
        return rows, {k: r.get(k, "") for k in ("offset", "dbName", "rowid")}

    def locate(self, until: float) -> dict[str, Any] | None:
        """Position of the oldest database that reaches `until`, or None to start at the newest."""
        def newest(n: int) -> tuple[int | None, float | None]:
            rows, pos = self.page(Filter(), 1, {"dbName": f"{n}.db", "offset": 0})
            m = re.match(r"^(\d+)\.db$", str(pos["dbName"]))
            return (int(m[1]) if m else None), (row_time(rows[0]) if rows else None)

        last, _ = newest(999_999_999)  # an unknown number answers with the newest file
        if last is None:
            return None
        lo, hi = max(1, last - 4096), last
        while lo < hi:
            mid = (lo + hi) // 2
            number, ts = newest(mid)
            if number != mid or ts is None or ts < until:  # already deleted, or too old
                lo = mid + 1
            else:
                hi = mid
        # Entries are written slightly out of order, so begin one file later.
        return {"dbName": f"{lo + 1}.db", "offset": 0} if lo < last else None

    def search(self, flt: Filter, since: float, until: float | None, deadline: float,
               state: dict[str, Any], page: int = PAGE) -> Iterator[dict[str, Any]]:
        """Matching entries, newest first. state: complete, reached (oldest time searched)."""
        state.update(complete=False, reached=None)
        pos = self.locate(until) if until and until < time.time() - 600 else None
        while time.monotonic() < deadline:
            rows, nxt = self.page(flt, page, pos)
            times = []
            for row in rows:
                ts = row_time(row)
                if ts is None:
                    continue
                times.append(ts)
                if ts >= since and (until is None or ts <= until) and flt.matches(row):
                    yield row
            if times:
                state["reached"] = min(times)
            # A short page means the oldest database was reached.
            if len(rows) < page or (times and max(times[-20:]) < since):
                state["complete"] = True
                return
            if pos and all(str(nxt[k]) == str(pos.get(k, "")) for k in nxt):
                raise self.changed("paging does not advance")
            pos = nxt


class LoginRefused(SophosError):
    pass


class LogViewer:
    def __init__(self, fw: Firewall, request: Requester, timeout: float = 30):
        self.fw, self.request, self.timeout = fw, request, timeout
        self.lock = threading.Lock()  # one session per firewall at a time
        self.refused: tuple[float, str] | None = None

    def run(self, fn: Callable[[Session], Any]) -> Any:
        with self.lock:
            if self.refused and time.monotonic() < self.refused[0]:
                raise SophosError(f"{self.refused[1]}. Not trying again for a few minutes, so that the firewall "
                                  "does not block this address")
            try:
                with Session(self.fw, self.request, self.timeout) as s:
                    return fn(s)
            except LoginRefused as exc:
                self.refused = (time.monotonic() + LOGIN_COOLDOWN, str(exc))
                raise


# ------------------------------------------------------------------ results

def coverage(state: dict[str, Any], since: float) -> dict[str, Any]:
    if state["complete"]:
        return {"complete": True}
    reached = max(state["reached"] or since, since)
    return {"complete": False, "note": f"time limit reached: entries before {iso(reached)} were not searched. "
                                       "Use a shorter range or more filters."}


def search(lv: LogViewer, flt: Filter, since: float, until: float | None, limit: int) -> dict[str, Any]:
    def run(s: Session) -> dict[str, Any]:
        state: dict[str, Any] = {}
        rows, more = [], False
        # Small pages: most searches are answered by the first one.
        for row in s.search(flt, since, until, time.monotonic() + BUDGET, state, page=500):
            if len(rows) == limit:
                more = True
                break
            rows.append(entry(row))
        return {"shown": len(rows), "more_available": more,
                **({} if more else coverage(state, since)), "entries": rows}
    return lv.run(run)


def _num(v: Any) -> int:
    try:
        return int(v)
    except (TypeError, ValueError):
        return 0


class Table:
    """Counts (and traffic) per combination of fields."""

    def __init__(self, fields: list[str]):
        for f in fields:
            if not FIELD_RE.match(f):
                raise ValueError(f"invalid field name {f!r}")
        self.fields = fields
        self.count: Counter[tuple[str, ...]] = Counter()
        self.bytes: Counter[tuple[str, ...]] = Counter()

    def add(self, row: dict[str, Any]) -> None:
        key = tuple(str(scrub(row.get(f)) or "") for f in self.fields)
        if any(key):
            self.count[key] += 1
            if row.get("con_event") != "Interim":  # repeats the running total of a connection
                self.bytes[key] += _num(row.get("bytes_sent")) + _num(row.get("bytes_received"))

    def rows(self, limit: int | None = None, by_bytes: bool = False) -> list[dict[str, Any]]:
        order = self.bytes if by_bytes else self.count
        return [{**{f: v for f, v in zip(self.fields, key) if v}, "count": self.count[key],
                 **({"bytes": self.bytes[key]} if by_bytes else {})} for key, _ in order.most_common(limit)]


def top(lv: LogViewer, flt: Filter, fields: list[str], since: float, until: float | None, limit: int,
        by_bytes: bool) -> dict[str, Any]:
    table = Table(fields)

    def run(s: Session) -> dict[str, Any]:
        state: dict[str, Any] = {}
        n = 0
        for row in s.search(flt, since, until, time.monotonic() + BUDGET, state):
            table.add(row)
            n += 1
        return {"entries": n, "distinct": len(table.count), **coverage(state, since),
                "top": table.rows(limit, by_bytes)}
    return lv.run(run)


ANALYSIS: dict[str, tuple[Callable[[], Filter], dict[str, list[str]]]] = {
    "denied traffic": (lambda: Filter().equals("log_type", "Firewall").equals("log_subtype", "Denied"),
                       {"denied_by_source": ["src_ip", "src_country"], "denied_by_port": ["dst_port", "protocol"],
                        "denied_by_rule": ["fw_rule_name", "log_component"]}),
    "logins": (lambda: Filter().equals("log_subtype", "Authentication").equals("status", "Failed"),
               {"failed_logins": ["src_ip", "user", "log_component", "reason"]}),
    "web": (lambda: Filter().equals("log_type", "Content Filtering").equals("log_subtype", "Denied"),
            {"web_denied": ["category", "user", "src_ip"]}),
    "ips": (lambda: Filter().equals("log_type", "IDP"), {"ips": ["message", "log_subtype", "src_ip", "dst_ip"]}),
    "malware": (lambda: Filter().equals("log_type", "Anti-Virus").differs("log_subtype", "Clean"),
                {"malware": ["virus", "malware", "src_ip", "user"]}),
    "active threats": (lambda: Filter().equals("log_type", "ATP"),
                       {"active_threats": ["threat", "malware", "src_ip", "log_subtype"]}),
    "admin": (lambda: Filter().equals("log_type", "Event").equals("log_subtype", "Admin"),
              {"admin_events": ["user", "src_ip", "status", "message"]}),
    "system": (lambda: Filter().equals("log_type", "Event").equals("log_subtype", "System")
               .differs("log_component", "DHCP Server"),
               {"system_events": ["log_component", "status", "message"]}),
}


def analyze(lv: LogViewer, since: float, until: float | None, limit: int) -> dict[str, Any]:
    def run(s: Session) -> dict[str, Any]:
        deadline = time.monotonic() + BUDGET

        def part(item: tuple[Callable[[], Filter], dict[str, list[str]]]) -> tuple[dict[str, Table], dict[str, Any]]:
            make, spec = item
            tables, state = {t: Table(f) for t, f in spec.items()}, {}
            for row in s.search(make(), since, until, deadline, state):
                for t in tables.values():
                    t.add(row)
            return tables, state

        # A few at a time: this is somebody's production firewall.
        with ThreadPoolExecutor(3) as pool:
            parts = dict(zip(ANALYSIS, pool.map(part, ANALYSIS.values())))
        tables = {n: t for ts, _ in parts.values() for n, t in ts.items()}
        partial = {n: coverage(st, since)["note"] for n, (_, st) in parts.items() if not st["complete"]}
        out: dict[str, Any] = {"complete": not partial}
        if partial:
            out["incomplete_sections"] = partial
        out["findings"] = findings({n: t.rows() for n, t in tables.items()})
        out.update({n: t.rows(limit) for n, t in tables.items() if t.count})
        return out
    return lv.run(run)


def findings(t: dict[str, list[dict[str, Any]]]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    sources: dict[str, tuple[Counter[str], set[str]]] = {}
    for r in t["failed_logins"]:
        components, users = sources.setdefault(r.get("src_ip", "unknown"), (Counter(), set()))
        components[r.get("log_component", "?")] += r["count"]
        users.add(r.get("user", ""))
    noisy = sorted(sources.items(), key=lambda x: -sum(x[1][0].values()))
    for ip, (components, users) in noisy[:10]:
        n, where = sum(components.values()), ", ".join(c for c, _ in components.most_common(3))
        if len(users) >= 5:
            out.append({"severity": "high", "finding": f"{ip} failed {n} logins with {len(users)} different user "
                                                       f"names (password spraying): {where}"})
        elif n >= 20:
            out.append({"severity": "medium", "finding": f"{ip} failed {n} logins (brute force, or a client with an "
                                                         f"old saved password): {where}"})
    if len(sources) >= 50:
        n = sum(sum(c.values()) for c, _ in sources.values())
        out.append({"severity": "high", "finding": f"{n} failed logins from {len(sources)} different addresses "
                                                   "(distributed password guessing)"})
    for r in t["active_threats"][:10]:
        out.append({"severity": "high", "finding": f"active threat match from {r.get('src_ip', '?')}: "
                                                   f"{r.get('threat') or r.get('malware', '?')} ({r['count']}x)"})
    for r in t["malware"][:5]:
        out.append({"severity": "medium", "finding": f"malware {r.get('virus') or r.get('malware', '?')} for "
                                                     f"{r.get('user') or r.get('src_ip', '?')} ({r['count']}x)"})
    if detect := sorted({r["message"] for r in t["ips"] if r.get("log_subtype") == "Detect" and "message" in r}):
        out.append({"severity": "medium", "finding": "IPS only detected, did not drop: " + "; ".join(detect[:5])})
    return sorted(out, key=lambda f: ("high", "medium").index(f["severity"]))
