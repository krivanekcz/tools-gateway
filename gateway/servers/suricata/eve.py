"""Reading Suricata's EVE JSON logs: alerts and engine statistics."""

from __future__ import annotations

import ipaddress
import json
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

MAX_TEXT = 300
# Application data Suricata attaches to alerts. Payload and packet dumps are left out.
APP_KEYS = ("http", "dns", "tls", "quic", "ssh", "smtp", "email", "smb", "rdp", "ftp", "tftp", "krb5", "snmp", "mqtt")

Event = dict[str, Any]


class SuricataError(RuntimeError):
    pass


@dataclass
class Sensor:
    name: str
    log_dir: Path
    description: str = ""
    log_glob: str = "eve*.json"
    rules_dir: Path | None = None
    etc_dir: Path | None = None
    home_net: list[Any] = field(default_factory=list)
    stats_interval: int = 300

    @classmethod
    def from_dict(cls, name: str, d: dict[str, Any]) -> Sensor:
        if not d.get("log_dir"):
            raise ValueError(f"suricata sensor '{name}': log_dir is required")
        return cls(
            name=name,
            log_dir=Path(d["log_dir"]),
            description=d.get("description", ""),
            log_glob=d.get("log_glob", "eve*.json"),
            rules_dir=Path(d["rules_dir"]) if d.get("rules_dir") else None,
            etc_dir=Path(d["etc_dir"]) if d.get("etc_dir") else None,
            home_net=[ipaddress.ip_network(n, strict=False) for n in d.get("home_net") or []],
            stats_interval=int(d.get("stats_interval", 300)),
        )

    def is_home(self, ip: str | None) -> bool:
        return in_nets(ip, self.home_net)


def in_nets(ip: str | None, nets: list[Any]) -> bool:
    try:
        addr = ipaddress.ip_address(ip or "")
    except ValueError:
        return False
    return any(addr in n for n in nets)


def log_files(s: Sensor) -> list[Path]:
    """Log files, oldest first. By modification time: a day's file name may not match its content."""
    try:
        files = [(p.stat().st_mtime, p) for p in s.log_dir.glob(s.log_glob) if p.is_file()]
    except OSError as e:
        raise SuricataError(f"{s.name}: cannot read {s.log_dir}: {e.strerror}") from None
    if not files:
        raise SuricataError(f"{s.name}: no {s.log_glob} in {s.log_dir} (is the log folder mounted into the gateway?)")
    return [p for _, p in sorted(files)]


def events(s: Sensor, kind: str, since: datetime) -> Iterator[Event]:
    """Events of one type since a point in time, oldest first."""
    marker = f'"event_type":"{kind}"'.encode()
    for path in log_files(s):
        try:
            if path.stat().st_mtime < since.timestamp():
                continue
            with path.open("rb") as fh:
                for line in fh:
                    if marker not in line:
                        continue
                    try:
                        e = json.loads(line)
                        if e["event_type"] == kind and datetime.fromisoformat(e["timestamp"]) >= since:
                            yield e
                    except (ValueError, KeyError, TypeError):
                        continue  # e.g. the line Suricata is writing right now
        except FileNotFoundError:
            continue  # deleted by log rotation meanwhile
        except OSError as e:
            raise SuricataError(f"{s.name}: cannot read {path.name}: {e.strerror}") from None


def log_start(s: Sensor) -> str | None:
    """Time of the oldest event still in the logs."""
    for path in log_files(s):
        try:
            with path.open("rb") as fh:
                return json.loads(fh.readline())["timestamp"]
        except (OSError, ValueError, KeyError):
            continue
    return None


def since(hours: float) -> datetime:
    if not 0 < hours <= 24 * 366:
        raise ValueError("hours must be between 0 and 8784")
    return datetime.now().astimezone() - timedelta(hours=hours)


def make_filter(severity: int | None = None, sid: int | None = None, ip: str = "", port: int | None = None,
                text: str = "") -> Callable[[Event], bool]:
    nets = []
    if ip.strip():
        try:
            nets = [ipaddress.ip_network(ip.strip(), strict=False)]
        except ValueError:
            raise ValueError(f"'{ip}' is not an IP address or network") from None
    needle = text.strip().lower()

    def match(e: Event) -> bool:
        a = e.get("alert") or {}
        return not (
            (severity is not None and a.get("severity", 255) > severity)
            or (sid is not None and a.get("signature_id") != sid)
            or (nets and not (in_nets(e.get("src_ip"), nets) or in_nets(e.get("dest_ip"), nets)))
            or (port is not None and port not in (e.get("src_port"), e.get("dest_port")))
            or (needle and needle not in f"{a.get('signature')} {a.get('category')}".lower())
        )
    return match


def shorten(v: Any) -> Any:
    if isinstance(v, str):
        return v if len(v) <= MAX_TEXT else v[:MAX_TEXT] + "…"
    if isinstance(v, dict):
        return {k: shorten(x) for k, x in list(v.items())[:30]}
    if isinstance(v, list):
        return [shorten(x) for x in v[:10]]
    return v


def endpoint(ip: str | None, port: int | None) -> str | None:
    if not ip or port is None:
        return ip
    return f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"


def external_ip(s: Sensor, e: Event) -> str | None:
    """The address on the other side; needs home_net."""
    src, dst = e.get("src_ip"), e.get("dest_ip")
    if s.is_home(src) != s.is_home(dst):
        return dst if s.is_home(src) else src
    return None


def alert_row(s: Sensor, e: Event) -> dict[str, Any]:
    a, flow = e.get("alert") or {}, e.get("flow") or {}
    row = {
        "time": e.get("timestamp"), "severity": a.get("severity"), "sid": a.get("signature_id"),
        "signature": a.get("signature"), "category": a.get("category"), "action": a.get("action"),
        "proto": e.get("proto"), "app_proto": e.get("app_proto"),
        "source": endpoint(e.get("src_ip"), e.get("src_port")),
        "destination": endpoint(e.get("dest_ip"), e.get("dest_port")),
    }
    if flow:
        # Who opened the connection: an alert can fire on a packet going the other way.
        row["connection"] = {
            "opened_by": ("home" if s.is_home(flow.get("src_ip")) else "outside")
            if external_ip(s, e) else flow.get("src_ip"),
            "packets_to_server": flow.get("pkts_toserver"), "packets_to_client": flow.get("pkts_toclient"),
        }
    row |= {k: shorten(e[k]) for k in APP_KEYS if e.get(k)}
    return {k: v for k, v in row.items() if v not in (None, "")}


def dig(d: Any, *path: str) -> int:
    for p in path:
        d = d.get(p) if isinstance(d, dict) else None
    return d if isinstance(d, (int, float)) else 0


def traffic(stats: list[Event]) -> dict[str, Any]:
    """Capture totals between the first and last statistics event. The counters restart at
    zero with the engine, which shows as a falling uptime."""
    total = {"packets": 0, "dropped": 0, "bytes": 0}
    seconds = restarts = last_packets = 0
    for prev, cur in zip(stats, stats[1:]):
        a, b = prev["stats"], cur["stats"]
        restarted = dig(b, "uptime") < dig(a, "uptime")
        restarts += restarted
        base = {} if restarted else a
        seconds += dig(b, "uptime") - dig(base, "uptime")
        last_packets = dig(b, "capture", "kernel_packets") - dig(base, "capture", "kernel_packets")
        total["packets"] += last_packets
        total["dropped"] += dig(b, "capture", "kernel_drops") - dig(base, "capture", "kernel_drops")
        total["bytes"] += dig(b, "decoder", "bytes") - dig(base, "decoder", "bytes")
    if len(stats) == 1:
        only = stats[0]["stats"]
        last_packets = dig(only, "capture", "kernel_packets")
    return {
        **total,
        "percent_dropped": round(100 * total["dropped"] / total["packets"], 2) if total["packets"] else 0,
        "average_mbit_s": round(total["bytes"] * 8 / seconds / 1e6, 2) if seconds else None,
        "measured_hours": round(seconds / 3600, 2), "restarts": restarts,
        "packets_last_interval": last_packets,
    }
