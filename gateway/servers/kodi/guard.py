"""Allowlists for what the gateway may run on a LibreELEC box.

LibreELEC only has a root account, so the SSH side cannot rely on a restricted user
the way the MikroTik side does. Everything sent over SSH is therefore either a fixed
command from this package or a command that passes ``check_command`` below, and it
is sent as one shell-quoted argv so the remote shell never interprets it.
"""

from __future__ import annotations

import posixpath
import re
import shlex
from collections.abc import Callable

MAX_PING_COUNT = 10


class CommandRejected(ValueError):
    pass


# Anything a shell might interpret (and glob characters). Arguments are quoted before sending anyway; this
# keeps the intent obvious and the error messages clear.
FORBIDDEN_CHARS = set(";|&$`<>(){}[]*?!\\\n\r'\"")

# Files that may be read with cat/head/tail. Kodi's userdata (sources.xml,
# passwords.xml, guisettings.xml) can hold credentials, so only the logs are allowed.
READABLE_PREFIXES = ("/proc/", "/sys/", "/storage/.kodi/temp/")
READABLE_FILES = {
    "/etc/os-release",
    "/etc/release",
    "/flash/config.txt",
    "/flash/distroconfig.txt",
    "/flash/cmdline.txt",
}
# Directories that may be listed with ls/du.
LISTABLE_PREFIXES = ("/storage", "/flash", "/var/media", "/media", "/proc", "/sys", "/etc", "/tmp")

VCGENCMD_READ = {
    "measure_temp", "get_throttled", "measure_clock", "measure_volts", "get_mem",
    "version", "get_config", "codec_enabled", "get_camera", "pmic_read_adc", "bootloader_version",
}
SYSTEMCTL_READ = {"status", "list-units", "list-unit-files", "list-timers", "is-active",
                  "is-enabled", "is-failed", "show", "--failed"}
IP_OBJECTS = {"addr", "address", "a", "route", "r", "link", "l", "neigh", "n", "rule", "ru"}
IP_VERBS = {"show", "list", "ls", "get"}
IP_OPTS = {"-br", "-brief", "-o", "-oneline", "-s", "-4", "-6", "-d", "-j", "-c", "-p"}
CONNMAN_READ = {"state", "technologies", "services", "peers"}
JOURNAL_FORBIDDEN = {"--follow", "--flush", "--rotate", "--sync", "--relinquish-var",
                     "--smart-relinquish-var", "--setup-keys", "--update-catalog", "--vacuum-size",
                     "--vacuum-time", "--vacuum-files", "--cursor-file"}
WORD_RE = re.compile(r"^[A-Za-z0-9_.:@/+-]+$")


def _path(arg: str) -> str:
    if not arg.startswith("/"):
        raise CommandRejected(f"paths must be absolute: {arg!r}")
    norm = posixpath.normpath(arg)
    if "/.." in arg or "//" in arg or norm != arg.rstrip("/") and arg != "/":
        raise CommandRejected(f"path must be normalised (no '..' or '//'): {arg!r}")
    return norm


def _readable(arg: str) -> None:
    p = _path(arg)
    if p in READABLE_FILES or p.startswith(READABLE_PREFIXES):
        return
    raise CommandRejected(
        f"{p} is not readable through the gateway (allowed: /proc, /sys, the Kodi logs "
        f"in /storage/.kodi/temp, /etc/os-release and /flash/*.txt)"
    )


def _listable(arg: str) -> None:
    p = _path(arg)
    if p == "/" or any(p == x or p.startswith(x + "/") for x in LISTABLE_PREFIXES):
        return
    raise CommandRejected(f"{p} is not listable through the gateway")


def _short_ok(arg: str, chars: str) -> bool:
    """'-tlnp' style cluster made only of allowed letters."""
    return arg.startswith("-") and not arg.startswith("--") and len(arg) > 1 and all(c in chars for c in arg[1:])


def opts(chars: str = "", long: frozenset[str] = frozenset()) -> Callable[[list[str]], None]:
    """Validator for commands that take only options, from an allowlist."""
    def check(args: list[str]) -> None:
        for a in args:
            if a in long or (chars and _short_ok(a, chars)):
                continue
            raise CommandRejected(f"option {a!r} is not allowed")
    return check


def _files(chars: str, check: Callable[[str], None], needs_path: bool, numeric_after: str = ""):
    """Options from `chars` (those in `numeric_after` take a number), then paths."""
    def validate(args: list[str]) -> None:
        paths = 0
        i = 0
        while i < len(args):
            a = args[i]
            if a.startswith("-"):
                if numeric_after and len(a) >= 2 and a[1] in numeric_after:
                    rest = a[2:]
                    if rest == "" and i + 1 < len(args) and args[i + 1].lstrip("+-").isdigit():
                        i += 2
                        continue
                    if rest.lstrip("+-").isdigit():
                        i += 1
                        continue
                    raise CommandRejected(f"option {a!r} needs a number")
                if not _short_ok(a, chars):
                    raise CommandRejected(f"option {a!r} is not allowed")
            else:
                check(a)
                paths += 1
            i += 1
        if needs_path and not paths:
            raise CommandRejected("a file path is required")
    return validate


def _top(args):
    if args not in (["-b", "-n", "1"], ["-bn1"], ["-b", "-n1"]):
        raise CommandRejected("top must be run as 'top -b -n 1'")


def _vcgencmd(args):
    if not args or args[0] not in VCGENCMD_READ:
        raise CommandRejected(f"vcgencmd: allowed sub-commands: {', '.join(sorted(VCGENCMD_READ))}")
    if len(args) > 2 or (len(args) == 2 and not WORD_RE.match(args[1])):
        raise CommandRejected("vcgencmd: at most one plain argument")


def _systemctl(args):
    if not args or args[0] not in SYSTEMCTL_READ:
        raise CommandRejected(f"systemctl: allowed: {', '.join(sorted(SYSTEMCTL_READ))}")
    for a in args[1:]:
        if not WORD_RE.match(a.split("=", 1)[-1]):
            raise CommandRejected(f"systemctl: {a!r} is not allowed")
    if "--no-pager" not in args:
        args.append("--no-pager")


def _journalctl(args):
    for a in args:
        if a.split("=", 1)[0] in JOURNAL_FORBIDDEN:
            raise CommandRejected(f"journalctl: option {a!r} is not allowed")
        # short clusters: -f (follow) is the only dangerous one
        if a.startswith("-") and not a.startswith("--") and "f" in a[1:]:
            raise CommandRejected("journalctl: -f (follow) is not allowed")
        if not a.startswith("-") and not WORD_RE.match(a.split("=", 1)[-1]):
            raise CommandRejected(f"journalctl: {a!r} is not allowed")
    if "--no-pager" not in args:
        args.append("--no-pager")


def _ip(args):
    i = 0
    while i < len(args) and args[i].startswith("-"):
        if args[i] not in IP_OPTS:
            raise CommandRejected(f"ip: option {args[i]!r} is not allowed")
        i += 1
    if i >= len(args) or args[i] not in IP_OBJECTS:
        raise CommandRejected(f"ip: object must be one of {', '.join(sorted(IP_OBJECTS))}")
    rest = args[i + 1:]
    if rest:
        if rest[0] not in IP_VERBS:
            raise CommandRejected(f"ip: only {', '.join(sorted(IP_VERBS))} are allowed")
        if rest[0] == "get" and args[i] not in {"route", "r"}:
            raise CommandRejected("ip: 'get' only for routes")
        for a in rest[1:]:
            if not WORD_RE.match(a):
                raise CommandRejected(f"ip: {a!r} is not allowed")


def _connmanctl(args):
    if len(args) != 1 or args[0] not in CONNMAN_READ:
        raise CommandRejected(f"connmanctl: allowed: {', '.join(sorted(CONNMAN_READ))}")


def _dmesg(args):
    for a in args:
        if a in {"-T", "-t", "-k", "-x", "-r", "-u", "--ctime", "--notime", "--kernel", "--decode"}:
            continue
        if re.fullmatch(r"(--level=|-l)[a-z,]+", a):
            continue
        raise CommandRejected(f"dmesg: option {a!r} is not allowed (use e.g. -T, --level=err,warn)")


def _ping(args):
    count = None
    host = None
    i = 0
    while i < len(args):
        a = args[i]
        if a in {"-c", "-W", "-w", "-s"}:
            if i + 1 >= len(args) or not args[i + 1].isdigit():
                raise CommandRejected(f"ping: {a} needs a number")
            if a == "-c":
                count = int(args[i + 1])
            i += 2
            continue
        if a in {"-4", "-6", "-q"}:
            i += 1
            continue
        if a.startswith("-") or host is not None:
            raise CommandRejected(f"ping: {a!r} is not allowed")
        host = check_host(a)
        i += 1
    if count is None or not 1 <= count <= MAX_PING_COUNT:
        raise CommandRejected(f"ping needs -c 1..{MAX_PING_COUNT}")
    if host is None:
        raise CommandRejected("ping needs an address")


COMMANDS: dict[str, Callable[[list[str]], None]] = {
    "cat": _files("nAEvTbs", _readable, needs_path=True),
    "head": _files("qv", _readable, needs_path=True, numeric_after="nc"),
    "tail": _files("qv", _readable, needs_path=True, numeric_after="nc"),
    "ls": _files("lahRtSrd1iF", _listable, needs_path=False),
    "du": _files("hsacdkmx", _listable, needs_path=False, numeric_after="d"),
    "df": opts("hkmPTia"),
    "free": opts("mhkbgwt"),
    "uptime": opts("ps"),
    "uname": opts("armnsvo"),
    "date": opts("uRI"),
    "hostname": opts("ifds"),
    "lsusb": opts("tv"),
    "lsblk": opts("fambplS"),
    "ps": opts("wTAef"),
    "mount": opts(),
    "findmnt": opts("Dla"),
    "ss": opts("tulnpas46xe"),
    "netstat": opts("tulnpae46r"),
    "lscpu": opts(),
    "top": _top,
    "vcgencmd": _vcgencmd,
    "systemctl": _systemctl,
    "journalctl": _journalctl,
    "ip": _ip,
    "connmanctl": _connmanctl,
    "dmesg": _dmesg,
    "ping": _ping,
}


def check_command(command: str) -> str:
    """Validate a read-only command; return it as a shell-quoted string."""
    cmd = command.strip()
    bad = FORBIDDEN_CHARS.intersection(cmd)
    if bad:
        raise CommandRejected(f"forbidden characters: {''.join(sorted(bad))!r}")
    argv = cmd.split()
    if not argv:
        raise CommandRejected("empty command")
    prog, args = argv[0], argv[1:]
    try:
        validator = COMMANDS[prog]
    except KeyError:
        raise CommandRejected(
            f"{prog!r} is not allowed. Allowed: {', '.join(sorted(COMMANDS))}"
        ) from None
    validator(args)  # may append safe defaults such as --no-pager
    return shlex.join([prog, *args])


HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.:-]{0,252}$")


def check_host(address: str) -> str:
    if not HOST_RE.match(address):
        raise CommandRejected(f"invalid address: {address!r}")
    return address


# ---------------------------------------------------------------- JSON-RPC

# Methods whose name says they only read. Everything Kodi exposes as *.Get* is
# side-effect free; a few others are listed explicitly.
READ_METHOD_RE = re.compile(r"^[A-Za-z]+\.Get[A-Za-z]*$")
READ_METHODS = {"JSONRPC.Ping", "JSONRPC.Version", "JSONRPC.Introspect", "JSONRPC.Permission"}


def check_read_method(method: str) -> str:
    m = method.strip()
    if m in READ_METHODS or READ_METHOD_RE.match(m):
        return m
    raise CommandRejected(
        f"{m!r} is not a read-only method (allowed: *.Get*, JSONRPC.Ping/Version/Introspect). "
        f"Use the dedicated kodi_* control tools for changes."
    )


# ---------------------------------------------------------------- redaction

URL_CRED_RE = re.compile(r"(?P<scheme>[a-z][a-z0-9+.-]*://)(?P<user>[^/@\s:]+):(?P<pw>[^/@\s]+)@", re.I)
SECRET_KEY_RE = re.compile(r"pass(word|wd)?|secret|token|api_?key|pin", re.I)


def redact_text(text: str) -> str:
    """Hide credentials embedded in URLs (smb://user:pass@host, ...)."""
    return URL_CRED_RE.sub(lambda m: f"{m.group('scheme')}{m.group('user')}:***@", text)


def redact(obj):
    """Recursively redact a JSON-RPC result."""
    if isinstance(obj, str):
        return redact_text(obj)
    if isinstance(obj, list):
        return [redact(v) for v in obj]
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if isinstance(k, str) and SECRET_KEY_RE.search(k) and isinstance(v, str) and v:
                out[k] = "***"
            elif k == "value" and isinstance(v, str) and v and SECRET_KEY_RE.search(str(obj.get("id", ""))):
                # Settings.GetSettings: {"id": "services.webserverpassword", "value": "..."}
                out[k] = "***"
            else:
                out[k] = redact(v)
        return out
    return obj
