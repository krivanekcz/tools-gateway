"""LibreELEC system health and Kodi log parsing (data comes over SSH)."""

from __future__ import annotations

import re
from collections import Counter
from typing import Any

from .guard import redact_text

KODI_LOG = "/storage/.kodi/temp/kodi.log"
KODI_OLD_LOG = "/storage/.kodi/temp/kodi.old.log"

HEALTH_COMMANDS = {
    "os_release": "cat /etc/os-release",
    "model": "cat /proc/device-tree/model",
    "uname": "uname -a",
    "uptime": "cat /proc/uptime",
    "loadavg": "cat /proc/loadavg",
    "temp": "vcgencmd measure_temp",
    "throttled": "vcgencmd get_throttled",
    "arm_clock": "vcgencmd measure_clock arm",
    "core_volts": "vcgencmd measure_volts core",
    "meminfo": "cat /proc/meminfo",
    "df": "df -P -k",
    "failed_units": "systemctl --failed --no-legend --plain --no-pager",
    "kodi_active": "systemctl is-active kodi",
    "crashlogs": "ls -1 /storage/.kodi/temp",
    "ip": "ip -o addr show",
    "now": "date -u +%Y%m%d%H%M%S",  # BusyBox ip: no -br
}

THROTTLE_BITS = {
    0: "under-voltage now",
    1: "ARM frequency capped now",
    2: "throttled now",
    3: "soft temperature limit now",
    16: "under-voltage has occurred since boot",
    17: "ARM frequency capping has occurred since boot",
    18: "throttling has occurred since boot",
    19: "soft temperature limit has occurred since boot",
}


def parse_kv(text: str, sep: str = "=") -> dict[str, str]:
    out = {}
    for line in text.splitlines():
        if sep in line:
            k, v = line.split(sep, 1)
            out[k.strip()] = v.strip().strip('"')
    return out


def parse_df(text: str) -> list[dict[str, Any]]:
    rows = []
    for line in text.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 6 or not parts[1].isdigit():
            continue
        size, used, avail = int(parts[1]), int(parts[2]), int(parts[3])
        rows.append({
            "filesystem": parts[0],
            "mount": parts[5],
            "size_mb": size // 1024,
            "used_mb": used // 1024,
            "avail_mb": avail // 1024,
            "use_pct": round(100 * used / size, 1) if size else 0.0,
        })
    return rows


def parse_ip_addr(text: str) -> list[dict[str, str]]:
    """`ip -o addr show` lines -> [{interface, family, address}], loopback skipped."""
    out = []
    for line in text.splitlines():
        m = re.match(r"^\d+:\s+(\S+)\s+(inet6?)\s+(\S+)", line)
        if m and m.group(1) != "lo" and not m.group(3).startswith("fe80:"):
            out.append({"interface": m.group(1), "family": m.group(2), "address": m.group(3)})
    return out


def decode_throttled(text: str) -> dict[str, Any]:
    m = re.search(r"throttled=(0x[0-9a-fA-F]+)", text)
    if not m:
        return {"raw": text.strip(), "flags": []}
    val = int(m.group(1), 16)
    return {"raw": m.group(1), "flags": [desc for bit, desc in THROTTLE_BITS.items() if val & (1 << bit)]}


def _num(pattern: str, text: str) -> float | None:
    m = re.search(pattern, text)
    return float(m.group(1)) if m else None


RECENT_CRASH_DAYS = 30


def _crash_age_days(name: str, now: str) -> float:
    """Age of kodi_crashlog_YYYYMMDDhhmmss.log relative to `date -u +%Y%m%d%H%M%S`."""
    from datetime import datetime

    m = re.search(r"(\d{14})", name)
    try:
        then = datetime.strptime(m.group(1), "%Y%m%d%H%M%S")
        ref = datetime.strptime(now.strip(), "%Y%m%d%H%M%S")
    except (AttributeError, ValueError):
        return 0.0  # unknown: treat as recent
    return (ref - then).total_seconds() / 86400


def health(raw: dict[str, str]) -> dict[str, Any]:
    """Turn the outputs of HEALTH_COMMANDS into a report with findings."""
    os_rel = parse_kv(raw["os_release"])
    mem = {k: int(v.split()[0]) for k, v in parse_kv(raw["meminfo"], ":").items() if v.split()[0].isdigit()}
    uptime_s = _num(r"^([\d.]+)", raw["uptime"]) or 0
    temp = _num(r"temp=([\d.]+)", raw["temp"])
    throttled = decode_throttled(raw["throttled"])
    # "/" is the read-only squashfs system image: always 100% full, so not reported.
    disks = [d for d in parse_df(raw["df"]) if d["mount"] in {"/flash", "/storage"} or d["mount"].startswith("/var/media")]
    failed = [l.split()[0] for l in raw["failed_units"].splitlines() if l.strip()]
    crashlogs = sorted(l for l in raw["crashlogs"].splitlines() if "crashlog" in l)
    load = raw["loadavg"].split()[:3]
    recent_crashes = [c for c in crashlogs if _crash_age_days(c, raw.get("now", "")) <= RECENT_CRASH_DAYS]

    report: dict[str, Any] = {
        "os": os_rel.get("PRETTY_NAME") or os_rel.get("NAME"),
        "libreelec_version": os_rel.get("VERSION"),
        "board": os_rel.get("LIBREELEC_DEVICE") or os_rel.get("LIBREELEC_ARCH"),
        "model": raw["model"].replace("\x00", "").strip(),
        "kernel": raw["uname"].strip(),
        "uptime": f"{int(uptime_s // 86400)}d {int(uptime_s % 86400 // 3600)}h {int(uptime_s % 3600 // 60)}m",
        "load_avg": load,
        "cpu_temp_c": temp,
        "arm_clock_mhz": round((_num(r"=(\d+)", raw["arm_clock"]) or 0) / 1e6) or None,
        "core_volts": _num(r"volt=([\d.]+)", raw["core_volts"]),
        "throttled": throttled,
        "memory_mb": {
            "total": mem.get("MemTotal", 0) // 1024,
            "available": mem.get("MemAvailable", 0) // 1024,
            "swap_used": (mem.get("SwapTotal", 0) - mem.get("SwapFree", 0)) // 1024,
        },
        "disks": disks,
        "kodi_service": raw["kodi_active"].strip(),
        "failed_units": failed,
        "crashlogs": {"count": len(crashlogs), "latest": crashlogs[-1] if crashlogs else None,
                      "recent": recent_crashes},
        "addresses": parse_ip_addr(raw["ip"]),
    }

    findings: list[dict[str, str]] = []

    def add(sev: str, msg: str, fix: str) -> None:
        findings.append({"severity": sev, "finding": msg, "fix": fix})

    if report["kodi_service"] != "active":
        add("high", f"kodi.service is {report['kodi_service']}", "Check kodi_log (previous=true) and the journal for unit kodi.")
    if any("under-voltage" in f for f in throttled["flags"]):
        add("high", "Under-voltage detected", "Use the official 5.1 V / 3 A USB-C supply and a short, thick cable; "
            "power hungry USB disks need a powered hub.")
    if any(("throttl" in f or "capp" in f or "temperature" in f) for f in throttled["flags"]):
        add("medium", "CPU throttling or frequency capping occurred", "Improve cooling (case with heatsink/fan) or check the power supply.")
    if temp is not None and temp >= 80:
        add("high", f"CPU temperature {temp} °C", "The Pi 4 throttles at 80–85 °C; add a heatsink or fan.")
    elif temp is not None and temp >= 70:
        add("low", f"CPU temperature {temp} °C (warm)", "Consider better case ventilation.")
    for d in disks:
        if d["use_pct"] >= 90:
            add("high" if d["mount"] in {"/storage", "/flash"} else "medium",
                f"{d['mount']} is {d['use_pct']}% full",
                "Clean thumbnails (/storage/.kodi/userdata/Thumbnails), old backups or packages.")
    total, avail = report["memory_mb"]["total"], report["memory_mb"]["available"]
    if total and avail / total < 0.1:
        add("medium", f"Low free memory ({avail} of {total} MB available)", "Check running add-ons and services.")
    for u in failed:
        add("medium", f"systemd unit {u} has failed", f"Inspect with kodi_journal unit={u}.")
    if recent_crashes:
        add("medium", f"Kodi crashed {len(recent_crashes)}x in the last {RECENT_CRASH_DAYS} days "
            f"(latest {recent_crashes[-1]})",
            "Read it with kodi_run_command 'tail -n 200 /storage/.kodi/temp/<file>'.")

    order = {"high": 0, "medium": 1, "low": 2}
    report["findings"] = sorted(findings, key=lambda f: order[f["severity"]])
    return report


# ---------------------------------------------------------------- Kodi log

# Kodi 18+:  2024-05-01 12:00:00.123 T:1234    info <general>: message
LOG_RE = re.compile(
    r"^(?P<time>\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d+) T:(?P<thread>\d+)\s+(?P<level>[a-z]+) <(?P<component>[^>]+)>: ?(?P<message>.*)$",
    re.I,
)
LEVELS = ["debug", "info", "notice", "warning", "error", "severe", "fatal"]


def parse_kodi_log(text: str) -> list[dict[str, str]]:
    entries: list[dict[str, str]] = []
    for line in redact_text(text).splitlines():
        m = LOG_RE.match(line)
        if m:
            e = m.groupdict()
            e["level"] = e["level"].lower()
            del e["thread"]
            entries.append(e)
        elif entries and line.strip():
            entries[-1]["message"] += "\n" + line.strip()
    return entries


def _pattern(msg: str) -> str:
    first = msg.split("\n", 1)[0]
    first = re.sub(r"[a-z][a-z0-9+.-]*://[^\s>\"']+", "<url>", first, flags=re.I)
    first = re.sub(r"(?<![\w>])/[^\s>\"']+", "<path>", first)
    first = re.sub(r"\"[^\"]*\"|'[^']*'", "<str>", first)
    first = re.sub(r"0x[0-9a-f]+", "<hex>", first, flags=re.I)
    first = re.sub(r"\d+", "<n>", first)
    return first[:160]


def analyze_kodi_log(entries: list[dict[str, str]]) -> dict[str, Any]:
    problems = [e for e in entries
                if e["level"] in LEVELS and LEVELS.index(e["level"]) >= LEVELS.index("warning")]
    errors = [e for e in problems if e["level"] in {"error", "severe", "fatal"}]
    patterns = Counter((e["level"], e["component"], _pattern(e["message"])) for e in problems)
    started = [e["time"] for e in entries if "Starting Kodi" in e["message"]]
    return {
        "entries": len(entries),
        "first": entries[0]["time"] if entries else None,
        "last": entries[-1]["time"] if entries else None,
        "kodi_starts": started,
        "by_level": dict(Counter(e["level"] for e in entries)),
        "top_problems": [
            {"level": lvl, "component": comp, "pattern": pat, "count": n}
            for (lvl, comp, pat), n in patterns.most_common(15)
        ],
        "recent_errors": errors[-15:],
    }
