"""Looking up rules in the file suricata-update builds, and reading the local configuration."""

from __future__ import annotations

import re
from collections.abc import Iterator
from datetime import datetime
from pathlib import Path
from typing import Any

from .eve import Sensor, SuricataError

RULES_FILE = "suricata.rules"
MAX_FILE = 20_000
# The files an administrator edits. suricata.yaml itself is left out: long, mostly defaults.
CONFIG_FILES = ("local.yaml", "local.rules", "update.yaml", "disable.conf", "enable.conf",
                "modify.conf", "drop.conf", "threshold.config")
SECRET = re.compile(r"(?im)^(\s*[\w-]*(?:secret|password|token|api-?key|oinkcode)[\w-]*\s*[:=]\s*).+$")
RULE = re.compile(r"^(?P<off>#\s*)?(?P<action>alert|drop|reject\w*|pass)\s+(?P<head>[^(]+)\((?P<opts>.*)\)\s*$")
OPTION = re.compile(r"\s*([\w.-]+)\s*(?::((?:\\.|[^;\\])*))?;")


def rules_path(s: Sensor) -> Path:
    if not s.rules_dir:
        raise SuricataError(f"{s.name}: rules_dir is not set in the gateway config")
    return s.rules_dir / RULES_FILE


def updated(s: Sensor) -> datetime | None:
    try:
        return datetime.fromtimestamp(rules_path(s).stat().st_mtime).astimezone()
    except (OSError, SuricataError):
        return None


def lines(s: Sensor) -> Iterator[str]:
    try:
        with rules_path(s).open(encoding="utf-8", errors="replace") as fh:
            yield from fh
    except OSError as e:
        raise SuricataError(f"{s.name}: cannot read {RULES_FILE}: {e.strerror}") from None


def parse(line: str) -> dict[str, Any] | None:
    m = RULE.match(line.strip())
    if not m:
        return None
    opts: dict[str, list[str]] = {}
    for key, value in OPTION.findall(m["opts"]):
        opts.setdefault(key, []).append(value.strip().strip('"'))
    sid = opts.get("sid", [""])[0]
    if not sid.isdigit():
        return None
    return {
        "sid": int(sid), "enabled": not m["off"], "action": m["action"],
        "signature": re.sub(r"\\(.)", r"\1", opts.get("msg", [""])[0]),
        "applies_to": " ".join(m["head"].split()),
        "classtype": opts.get("classtype", [None])[0],
        "references": opts.get("reference", []),
        "metadata": opts.get("metadata", [None])[0],
    }


def find(s: Sensor, sid: int) -> dict[str, Any] | None:
    marker = re.compile(rf"\bsid:\s*{int(sid)}\s*;")
    for line in lines(s):
        if marker.search(line) and (r := parse(line)) and r["sid"] == sid:
            return {**r, "rule": line.strip().lstrip("# ")}
    return None


def search(s: Sensor, text: str, enabled_only: bool, limit: int) -> tuple[int, list[dict[str, Any]]]:
    """Rules containing every word of the text."""
    words = text.lower().split()
    if not words:
        raise ValueError("text is empty")
    count, found = 0, []
    for line in lines(s):
        low = line.lower()
        if all(w in low for w in words) and (r := parse(line)) and (r["enabled"] or not enabled_only):
            count += 1
            if len(found) < limit:
                found.append({k: r[k] for k in ("sid", "enabled", "signature", "applies_to", "classtype")})
    return count, found


def config(s: Sensor) -> dict[str, str]:
    if not s.etc_dir:
        raise SuricataError(f"{s.name}: etc_dir is not set in the gateway config")
    out = {}
    for name in CONFIG_FILES:
        try:
            content = (s.etc_dir / name).read_text(encoding="utf-8", errors="replace")
        except FileNotFoundError:
            continue
        except OSError as e:
            out[name] = f"(not readable by the gateway: {e.strerror})"
            continue
        content = SECRET.sub(r"\1(hidden)", content)
        out[name] = content if len(content) <= MAX_FILE else content[:MAX_FILE] + "\n(cut)"
    if not out:
        raise SuricataError(f"{s.name}: no configuration files in {s.etc_dir} (is the folder mounted?)")
    return out
