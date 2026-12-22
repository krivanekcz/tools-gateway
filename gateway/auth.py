"""HTTP authentication middlewares for the gateway.

Two modes:

* ``bearer``: a static shared secret in ``Authorization: Bearer <token>``. Used for the
  local endpoint (Claude Code on the same host).
* ``cloudflare_access``: the gateway sits behind a Cloudflare Tunnel and a Cloudflare
  Access application (with Managed OAuth for MCP clients such as Gemini). Access signs
  every request it lets through with a JWT in the ``Cf-Access-Jwt-Assertion`` header.
  The gateway verifies that JWT itself (signature against the team's public keys,
  audience, issuer, expiry and optionally the e-mail), so anything that reaches the
  container without going through Access (e.g. straight to its Docker IP) is refused.
"""

from __future__ import annotations

import hmac
import logging
from typing import Any, Callable, Iterable

import anyio
import jwt
from starlette.responses import JSONResponse

log = logging.getLogger("gateway.auth")

OPEN_PATHS = frozenset({"/health"})
CF_JWT_HEADER = b"cf-access-jwt-assertion"


async def _deny(scope, receive, send, status: int = 401, error: str = "unauthorized") -> None:
    await JSONResponse({"error": error}, status_code=status)(scope, receive, send)


class BearerAuth:
    """Require `Authorization: Bearer <token>` on every path except the open ones."""

    def __init__(self, app, token: str, open_paths: frozenset[str] = OPEN_PATHS):
        self.app = app
        self.expected = f"Bearer {token}".encode()
        self.open_paths = open_paths

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http" and scope.get("path") not in self.open_paths:
            headers = dict(scope.get("headers") or [])
            supplied = headers.get(b"authorization", b"")
            if not hmac.compare_digest(supplied, self.expected):
                await _deny(scope, receive, send)
                return
        await self.app(scope, receive, send)


def normalize_team_domain(team_domain: str) -> str:
    """`myteam`, `myteam.cloudflareaccess.com` or a full URL -> `https://myteam.cloudflareaccess.com`."""
    td = team_domain.strip().rstrip("/")
    if not td:
        raise ValueError("cloudflare_access: team_domain is empty")
    if not td.startswith("https://"):
        td = td.removeprefix("http://")
        if "." not in td:
            td = f"{td}.cloudflareaccess.com"
        td = f"https://{td}"
    return td


class CloudflareAccessAuth:
    """Require a valid Cloudflare Access JWT on every path except the open ones."""

    def __init__(
        self,
        app,
        team_domain: str,
        audiences: Iterable[str],
        allowed_emails: Iterable[str] = (),
        open_paths: frozenset[str] = OPEN_PATHS,
        key_resolver: Callable[[str], Any] | None = None,
        leeway: int = 30,
    ):
        self.app = app
        self.issuer = normalize_team_domain(team_domain)
        self.audiences = [a.strip() for a in audiences if a and a.strip()]
        if not self.audiences:
            raise ValueError("cloudflare_access: no application audience (AUD tag) configured")
        self.allowed_emails = {e.strip().lower() for e in allowed_emails if e and e.strip()}
        self.open_paths = open_paths
        self.leeway = leeway
        if key_resolver is None:
            # PyJWKClient caches the key set and refetches it when an unknown key id
            # shows up (Cloudflare rotates its signing keys every few weeks).
            client = jwt.PyJWKClient(f"{self.issuer}/cdn-cgi/access/certs", cache_keys=True, lifespan=3600)
            key_resolver = lambda token: client.get_signing_key_from_jwt(token).key  # noqa: E731
        self.key_resolver = key_resolver

    def verify(self, token: str) -> dict[str, Any]:
        """Return the verified claims or raise `jwt.PyJWTError`."""
        key = self.key_resolver(token)
        claims = jwt.decode(
            token,
            key,
            algorithms=["RS256"],
            audience=self.audiences,
            issuer=self.issuer,
            leeway=self.leeway,
            options={"require": ["exp", "iat", "aud", "iss"]},
        )
        if self.allowed_emails:
            email = str(claims.get("email", "")).lower()
            if email not in self.allowed_emails:
                raise jwt.InvalidTokenError(f"e-mail {email or '(none)'} is not allowed")
        return claims

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http" and scope.get("path") not in self.open_paths:
            headers = dict(scope.get("headers") or [])
            token = headers.get(CF_JWT_HEADER, b"").decode("latin-1").strip()
            if not token:
                log.warning("request without Cloudflare Access JWT refused (%s)", scope.get("path"))
                await _deny(scope, receive, send)
                return
            try:
                # Key lookup may do blocking HTTP on a cache miss.
                claims = await anyio.to_thread.run_sync(self.verify, token)
            except Exception as exc:  # jwt errors, key fetch failures
                log.warning("Cloudflare Access JWT refused: %s", exc)
                await _deny(scope, receive, send, 403, "forbidden")
                return
            scope.setdefault("state", {})["access_claims"] = claims
        await self.app(scope, receive, send)


def wrap(app, gw: dict[str, Any], environ: dict[str, str]):
    """Wrap the ASGI app according to the `gateway:` config section."""
    auth = gw.get("auth") or {}
    mode = auth.get("mode", "bearer")

    if mode == "cloudflare_access":
        team = auth.get("team_domain") or environ.get(auth.get("team_domain_env", "CF_ACCESS_TEAM_DOMAIN"), "")
        aud_value = auth.get("audience") or environ.get(auth.get("audience_env", "CF_ACCESS_AUD"), "")
        audiences = [a for a in str(aud_value).replace(",", " ").split()]
        emails = auth.get("allowed_emails") or []
        if isinstance(emails, str):
            emails = [emails]
        emails_env = auth.get("allowed_emails_env", "CF_ACCESS_ALLOWED_EMAILS")
        emails = list(emails) + environ.get(emails_env, "").replace(",", " ").split()
        if not team or not audiences:
            raise SystemExit(
                "auth mode cloudflare_access needs team_domain and audience "
                "(or $CF_ACCESS_TEAM_DOMAIN and $CF_ACCESS_AUD)"
            )
        mw = CloudflareAccessAuth(app, team, audiences, emails)
        log.info(
            "Cloudflare Access auth enabled (issuer %s, %d audience(s), %s)",
            mw.issuer, len(mw.audiences),
            f"{len(mw.allowed_emails)} allowed e-mail(s)" if mw.allowed_emails else "any e-mail Access lets in",
        )
        return mw

    if mode == "none":
        log.warning("auth mode none: HTTP endpoint is unauthenticated")
        return app

    if mode != "bearer":
        raise SystemExit(f"unknown gateway.auth.mode {mode!r} (bearer | cloudflare_access | none)")

    token_env = auth.get("token_env") or gw.get("auth_token_env", "GATEWAY_TOKEN")
    token = environ.get(token_env, "")
    if token:
        log.info("bearer-token auth enabled (from $%s)", token_env)
        return BearerAuth(app, token)
    log.warning("no $%s set: HTTP endpoint is unauthenticated", token_env)
    return app
