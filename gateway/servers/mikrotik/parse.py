"""Parsers for RouterOS console output."""

from __future__ import annotations

import re
from typing import Any

# key=value, value either "quoted with \" escapes" or bare up to whitespace
KV_RE = re.compile(r'([a-zA-Z0-9.-]+)=("(?:[^"\\]|\\.)*"|\S*)')
# Flags sit between the item number and the first key=value (or ";;;" comment).
# A flag token is a run of capitals/"*" ("X", "DB") or one lowercase letter
# (v7: "D c" = dynamic connection), and must end in whitespace, so the start of
# a key like "name=" or comment words after ";;;" are never taken as flags.
ITEM_PREFIX_RE = re.compile(r"^\s*(\d+)\s+((?:(?:[A-Z*]+|[a-z])\s+)*)(?=[a-zA-Z.-]+=|;;;)")


def _unquote(v: str) -> str:
    if len(v) >= 2 and v[0] == '"' and v[-1] == '"':
        return v[1:-1].replace('\\"', '"').replace("\\\\", "\\")
    return v


def parse_terse(text: str) -> list[dict[str, Any]]:
    """Parse `print terse` output: one item per line, flags then key=value pairs.

    Each item gets `_flags` (set of single-letter flags, e.g. {"X"} = disabled).
    """
    items: list[dict[str, Any]] = []
    for line in text.splitlines():
        if "=" not in line:
            continue
        m = ITEM_PREFIX_RE.match(line)
        flags: set[str] = set()
        body = line
        if m:
            flags = set("".join((m.group(2) or "").split()))
            body = line[m.end():]
        item: dict[str, Any] = {k: _unquote(v) for k, v in KV_RE.findall(body)}
        item["_flags"] = flags
        items.append(item)
    return items


def parse_settings(text: str) -> dict[str, str]:
    """Parse `print` output of a settings menu: `   key: value` lines."""
    out: dict[str, str] = {}
    last: str | None = None
    for line in text.splitlines():
        m = re.match(r"^\s*([a-zA-Z0-9.-]+):\s?(.*)$", line)
        if m:
            last = m.group(1)
            out[last] = m.group(2).strip()
        elif last and line.startswith(" " * 6) and line.strip():
            out[last] += " " + line.strip()  # wrapped value
    return out


def is_true(v: str | None) -> bool:
    return (v or "").strip().lower() in {"yes", "true"}


LOG_RE = re.compile(
    r"^\s*(?:\d+\s+)?"
    r"(?P<time>(?:[a-z]{3}/\d\d(?:/\d{4})?\s+|\d{4}-\d\d-\d\d\s+)?\d\d:\d\d:\d\d)\s+"
    r"(?P<topics>[a-z0-9-]+(?:,[a-z0-9-]+)*)\s+"
    r"(?P<message>.*)$"
)


def parse_log(text: str) -> list[dict[str, Any]]:
    """Parse `/log print terse` lines into {time, topics[], message}."""
    entries: list[dict[str, Any]] = []
    for line in text.splitlines():
        if not line.strip():
            continue
        m = LOG_RE.match(line)
        if m:
            entries.append(
                {
                    "time": m.group("time"),
                    "topics": m.group("topics").split(","),
                    "message": m.group("message").strip(),
                }
            )
        elif entries:
            entries[-1]["message"] += " " + line.strip()  # continuation line
        else:
            entries.append({"time": "", "topics": [], "message": line.strip()})
    return entries


VERSION_RE = re.compile(r"(\d+)\.(\d+)(?:\.(\d+))?")


def parse_version(v: str) -> tuple[int, int, int] | None:
    m = VERSION_RE.search(v or "")
    if not m:
        return None
    return int(m.group(1)), int(m.group(2)), int(m.group(3) or 0)


SECRET_KEYS = (
    "password", "passphrase", "secret", "pre-shared-key", "wpa-pre-shared-key",
    "wpa2-pre-shared-key", "private-key", "auth-key", "authentication-password",
    "encryption-password", "community", "key",
)
SECRET_RE = re.compile(
    r"(?<![a-zA-Z0-9-])(" + "|".join(re.escape(k) for k in SECRET_KEYS) + r')=("(?:[^"\\]|\\.)*"|\S+)'
)


def redact(text: str) -> str:
    """Mask secrets that might still appear in an export."""
    return SECRET_RE.sub(lambda m: f"{m.group(1)}=***", text)
