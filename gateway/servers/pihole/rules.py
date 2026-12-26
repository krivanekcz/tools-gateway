"""Pure helpers: validate domain rules and explain what Pi-hole does with a domain."""

from __future__ import annotations

import re
from typing import Any

# A deny rule that hits several of these is a mistake: it would break DNS for the whole network.
PROBES = ("example.com", "github.com", "wikipedia.org", "seznam.cz", "cloudflare.net", "kernel.org")
LABEL = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)$")


class RuleRejected(ValueError):
    pass


def check_domain(domain: str) -> str:
    d = domain.strip().rstrip(".").lower()
    try:
        ascii_d = d if d.isascii() else d.encode("idna").decode()
    except UnicodeError:
        ascii_d = ""
    if len(ascii_d) > 253 or "." not in ascii_d or not all(LABEL.match(p) for p in ascii_d.split(".")):
        raise RuleRejected(f"not a full domain name: {domain!r}")
    return ascii_d


def subdomain_regex(domain: str) -> str:
    """The same regex Pi-hole's web interface makes for "add as wildcard"."""
    return r"(\.|^)" + check_domain(domain).replace(".", r"\.") + "$"


def check_deny_regex(pattern: str) -> None:
    """Refuse blocking regexes that match unrelated, ordinary domains."""
    expr, *options = pattern.split(";")  # Pi-hole extensions: ;querytype=A;invert...
    try:
        rx = re.compile(expr, re.IGNORECASE)
    except re.error:
        return  # different dialect or invalid: Pi-hole validates it itself
    invert = "invert" in (o.strip().lower() for o in options)
    hits = [p for p in PROBES if bool(rx.search(p)) != invert]
    if len(hits) >= 2:
        raise RuleRejected(f"this regex is too broad, it would also block {', '.join(hits)}")


def verdict(search: dict[str, Any]) -> tuple[str, str]:
    """(result, reason) by Pi-hole's precedence: allow rules, then exact deny, allow lists,
    block lists, regex deny. Only counts enabled entries; groups are the caller's caveat."""
    rules = [r for r in search.get("domains") or [] if r.get("enabled")]
    lists = [r for r in search.get("gravity") or [] if r.get("enabled")]

    def rule(type_: str, kind: str) -> str | None:
        return next((r["domain"] for r in rules if r.get("type") == type_ and r.get("kind") == kind), None)

    def from_list(type_: str) -> str | None:
        return next((r["address"] for r in lists if r.get("type") == type_), None)

    for hit, result, why in (
        (rule("allow", "exact"), "allowed", "exact allow rule"),
        (rule("allow", "regex"), "allowed", "regex allow rule"),
        (rule("deny", "exact"), "blocked", "exact deny rule"),
        (from_list("allow"), "allowed", "allow list"),
        (from_list("block"), "blocked", "block list"),
        (rule("deny", "regex"), "blocked", "regex deny rule"),
    ):
        if hit:
            return result, f"{why} {hit}"
    return "allowed", "no enabled rule or list matches"
