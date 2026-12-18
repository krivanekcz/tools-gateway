"""Allowlist for free-form RouterOS commands.

This is defence in depth: the RouterOS user itself should only have the
read/test/ssh policies. Here we additionally refuse anything that is not a
plain read-only command.
"""

from __future__ import annotations

import re
import shlex

# Verbs that only read state.
READ_VERBS = {"print", "export", "getall"}
# Verbs that must be bounded (one-shot) to not hang.
MONITOR_VERBS = {"monitor", "monitor-traffic"}
DIAG_VERBS = {"ping", "traceroute"}
ALLOWED_VERBS = READ_VERBS | MONITOR_VERBS | DIAG_VERBS

# Characters that enable RouterOS scripting / chaining.
FORBIDDEN_CHARS = set(";[]{}$\n\r`\\")
# Arguments that write files or never terminate.
FORBIDDEN_ARGS = {"file", "follow", "follow-only", "interval", "show-sensitive"}

# Verbs that change state; never allowed anywhere in the menu path.
WRITE_VERBS = {
    "add", "set", "unset", "remove", "edit", "move", "enable", "disable", "comment",
    "reset", "reset-counters", "reset-counters-all", "reboot", "shutdown", "import",
    "run", "execute", "upgrade", "install", "uninstall", "downgrade", "apply-changes",
    "reset-configuration", "check-for-updates", "download", "send", "fetch", "flush",
    "make-static", "release", "renew", "save", "load", "cancel", "clear",
}

PATH_TOKEN = re.compile(r"^[a-z0-9][a-z0-9-]*$")
MAX_DIAG_COUNT = 10


class CommandRejected(ValueError):
    pass


def check(command: str) -> str:
    """Return the normalised command, or raise CommandRejected."""
    cmd = command.strip()
    if not cmd.startswith("/"):
        raise CommandRejected("command must start with '/' (absolute RouterOS path)")
    bad = FORBIDDEN_CHARS.intersection(cmd)
    if bad:
        raise CommandRejected(f"forbidden characters: {''.join(sorted(bad))!r}")
    try:
        raw = shlex.split(cmd[1:])
    except ValueError as e:
        raise CommandRejected(f"cannot parse command: {e}") from None
    # Menu paths may be written '/ip/firewall/filter' or '/ip firewall filter';
    # split slashes only in tokens that are not arguments (no '=').
    tokens: list[str] = []
    for t in raw:
        tokens.extend(p for p in t.split("/") if p) if "=" not in t else tokens.append(t)
    if not tokens:
        raise CommandRejected("empty command")

    verb_idx = next((i for i, t in enumerate(tokens) if t in ALLOWED_VERBS), None)
    if verb_idx is None:
        raise CommandRejected(f"only these commands are allowed: {', '.join(sorted(ALLOWED_VERBS))}")
    for t in tokens[:verb_idx]:
        if not PATH_TOKEN.match(t):
            raise CommandRejected(f"unexpected token before command: {t!r}")
        if t in WRITE_VERBS:
            raise CommandRejected(f"state-changing command not allowed: {t!r}")

    verb = tokens[verb_idx]
    args = tokens[verb_idx + 1 :]
    arg_names = {a.split("=", 1)[0] for a in args}
    hit = FORBIDDEN_ARGS & arg_names
    if hit:
        raise CommandRejected(f"forbidden arguments: {', '.join(sorted(hit))}")

    if verb in MONITOR_VERBS and "once" not in args:
        raise CommandRejected(f"'{verb}' needs the 'once' argument")
    if verb in DIAG_VERBS:
        count = next((a.split("=", 1)[1] for a in args if a.startswith("count=")), None)
        if count is None or not count.isdigit() or not 1 <= int(count) <= MAX_DIAG_COUNT:
            raise CommandRejected(f"'{verb}' needs count=1..{MAX_DIAG_COUNT}")
    return cmd


SAFE_PATH = re.compile(r"^(/[a-z0-9][a-z0-9-]*)+$")


def check_path(path: str) -> str:
    """Validate a menu path like '/ip firewall' or '/ip/firewall'.

    Returns the space-separated form ('/ip firewall'), which both RouterOS v6 and v7 accept.
    """
    p = "/" + "/".join(path.strip().strip("/").replace(" ", "/").split("/"))
    p = re.sub(r"/+", "/", p)
    if not SAFE_PATH.match(p):
        raise CommandRejected(f"invalid menu path: {path!r}")
    return "/" + " ".join(p[1:].split("/"))


HOST_RE = re.compile(r"^[A-Za-z0-9:][A-Za-z0-9.:-]{0,252}$")


def check_host(address: str) -> str:
    if not HOST_RE.match(address):
        raise CommandRejected(f"invalid address: {address!r}")
    return address
