"""Pi-hole v6 REST API client, plus server configuration."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote

import anyio
import httpx


class PiholeError(RuntimeError):
    pass


@dataclass
class Settings:
    timeout: float = 15
    gravity_timeout: float = 300  # downloading and rebuilding all lists

    @classmethod
    def from_dict(cls, d: dict[str, Any] | None) -> "Settings":
        d = d or {}
        return cls(timeout=float(d.get("timeout", cls.timeout)),
                   gravity_timeout=float(d.get("gravity_timeout", cls.gravity_timeout)))


@dataclass
class Server:
    name: str
    url: str
    description: str = ""
    password: str | None = field(default=None, repr=False)
    tls_verify: bool = True
    allow_control: bool = False
    allow_modify: bool = False

    @classmethod
    def from_dict(cls, name: str, d: dict[str, Any]) -> "Server":
        url = str(d.get("url") or "").rstrip("/")
        if not url.startswith(("http://", "https://")):
            raise ValueError(f"pihole server {name}: 'url' is required, e.g. http://192.168.1.2:8080")
        password = d.get("password")
        if d.get("password_env"):
            password = os.environ.get(d["password_env"])
            if not password:
                raise ValueError(f"pihole server {name}: env variable {d['password_env']} is not set")
        return cls(
            name=name,
            url=url.removesuffix("/admin").removesuffix("/api"),
            description=str(d.get("description", "")),
            password=password,
            tls_verify=bool(d.get("tls_verify", True)),
            allow_control=bool(d.get("allow_control", False)),
            allow_modify=bool(d.get("allow_modify", False)),
        )


def seg(value: str) -> str:
    """Escape one URL path segment (regexes contain slashes, dots, question marks...)."""
    return quote(value, safe="")


class PiholeClient:
    """One client per server for the gateway's lifetime: Pi-hole has a small, fixed number
    of session seats, so the session is reused and only renewed once it has expired."""

    def __init__(self, server: Server, settings: Settings, transport: httpx.AsyncBaseTransport | None = None):
        self.server = server
        self.settings = settings
        self.transport = transport  # tests inject a MockTransport
        self._sid: str | None = None
        self._lock = anyio.Lock()

    async def _send(self, method: str, path: str, *, timeout: float | None = None, **kw: Any) -> httpx.Response:
        s = self.server
        try:
            async with httpx.AsyncClient(timeout=timeout or self.settings.timeout, verify=s.tls_verify,
                                         transport=self.transport) as client:
                return await client.request(method, f"{s.url}/api/{path}", **kw)
        except httpx.TimeoutException as e:
            raise PiholeError(f"{s.name}: Pi-hole at {s.url} timed out") from e
        except httpx.HTTPError as e:
            raise PiholeError(f"{s.name}: cannot reach Pi-hole at {s.url} ({e.__class__.__name__})") from e

    async def _login(self, stale: str | None) -> None:
        """Get a session, unless another call already replaced the stale one."""
        async with self._lock:
            if self._sid != stale:
                return
            self._sid = None
            resp = await self._send("POST", "auth", json={"password": self.server.password})
            if resp.status_code == 401:
                raise PiholeError(f"{self.server.name}: Pi-hole rejected the password (use an application password)")
            if resp.status_code != 200:
                raise self._error(resp, "sign-in")
            session = self._json(resp).get("session") or {}
            if not session.get("valid"):
                raise PiholeError(f"{self.server.name}: Pi-hole refused the sign-in")
            self._sid = session.get("sid")  # None when Pi-hole has no password

    def _json(self, resp: httpx.Response) -> dict[str, Any]:
        try:
            body = resp.json()
        except ValueError:
            body = None
        if not isinstance(body, dict):
            raise PiholeError(f"{self.server.name}: unexpected answer, is this a Pi-hole v6 address?")
        return body

    def _error(self, resp: httpx.Response, what: str) -> PiholeError:
        try:
            err = resp.json().get("error") or {}
            detail = ": ".join(str(x) for x in (err.get("message"), err.get("hint")) if x)
        except (ValueError, AttributeError):
            detail = ""
        return PiholeError(f"{self.server.name}: {what} failed: {detail or f'HTTP {resp.status_code}'}")

    async def request(self, method: str, path: str, *, params: dict[str, Any] | None = None,
                      json: Any = None, timeout: float | None = None) -> httpx.Response:
        if self.server.password and self._sid is None:
            await self._login(None)
        kw: dict[str, Any] = {"timeout": timeout}
        if params:
            kw["params"] = {k: str(v).lower() if isinstance(v, bool) else v
                            for k, v in params.items() if v is not None}
        if json is not None:
            kw["json"] = json
        for attempt in (1, 2):
            sid = self._sid
            resp = await self._send(method, path, headers={"X-FTL-SID": sid} if sid else {}, **kw)
            if resp.status_code != 401:
                break
            if not self.server.password:
                raise PiholeError(f"{self.server.name}: Pi-hole needs a password (set password_env)")
            if attempt == 1:  # expired, or Pi-hole restarted
                await self._login(sid)
        if resp.status_code >= 400:
            raise self._error(resp, f"{method} {path.split('?')[0]}")
        return resp

    async def get(self, path: str, **params: Any) -> dict[str, Any]:
        return self._json(await self.request("GET", path, params=params))

    async def post(self, path: str, json: Any) -> dict[str, Any]:
        body = self._json(await self.request("POST", path, json=json))
        errors = (body.get("processed") or {}).get("errors")
        if errors:
            raise PiholeError(f"{self.server.name}: " + "; ".join(str(e.get("error", e)) for e in errors))
        return body

    async def update_gravity(self) -> str:
        resp = await self.request("POST", "action/gravity", timeout=self.settings.gravity_timeout)
        return resp.text
