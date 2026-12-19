"""Kodi JSON-RPC over HTTP, plus device configuration."""

from __future__ import annotations

import itertools
import os
from dataclasses import dataclass, field
from typing import Any

import httpx


class KodiError(RuntimeError):
    pass


@dataclass
class Settings:
    host_key_policy: str = "tofu"  # tofu | strict | insecure (SSH)
    connect_timeout: float = 10
    command_timeout: float = 30
    http_timeout: float = 10

    @classmethod
    def from_dict(cls, d: dict[str, Any] | None) -> "Settings":
        d = d or {}
        s = cls(
            host_key_policy=str(d.get("host_key_policy", cls.host_key_policy)),
            connect_timeout=float(d.get("connect_timeout", cls.connect_timeout)),
            command_timeout=float(d.get("command_timeout", cls.command_timeout)),
            http_timeout=float(d.get("http_timeout", cls.http_timeout)),
        )
        if s.host_key_policy not in {"tofu", "strict", "insecure"}:
            raise ValueError(f"host_key_policy must be tofu, strict or insecure, not {s.host_key_policy!r}")
        return s


def _secret(where: str, d: dict[str, Any], key: str) -> str | None:
    if d.get(f"{key}_env"):
        val = os.environ.get(d[f"{key}_env"])
        if val is None:
            raise ValueError(f"{where}: env variable {d[f'{key}_env']} is not set")
        return val
    return d.get(key)


@dataclass
class SSHConfig:
    username: str = "root"
    port: int = 22
    password: str | None = field(default=None, repr=False)
    key_file: str | None = None


@dataclass
class Device:
    name: str
    host: str
    description: str = ""
    http_port: int = 8080
    http_username: str = "kodi"
    http_password: str | None = field(default=None, repr=False)
    allow_control: bool = False
    allow_modify: bool = False
    ssh: SSHConfig | None = None

    @classmethod
    def from_dict(cls, name: str, d: dict[str, Any]) -> "Device":
        if not d.get("host"):
            raise ValueError(f"kodi device {name}: 'host' is required")
        ssh = None
        if d.get("ssh"):
            s = d["ssh"]
            ssh = SSHConfig(
                username=str(s.get("username", "root")),
                port=int(s.get("port", 22)),
                password=_secret(f"kodi device {name} ssh", s, "password"),
                key_file=s.get("key_file"),
            )
            if not ssh.password and not ssh.key_file:
                raise ValueError(f"kodi device {name}: ssh needs password, password_env or key_file")
        return cls(
            name=name,
            host=str(d["host"]),
            description=str(d.get("description", "")),
            http_port=int(d.get("http_port", 8080)),
            http_username=str(d.get("http_username", "kodi")),
            http_password=_secret(f"kodi device {name}", d, "http_password"),
            allow_control=bool(d.get("allow_control", False)),
            allow_modify=bool(d.get("allow_modify", False)),
            ssh=ssh,
        )

    @property
    def url(self) -> str:
        return f"http://{self.host}:{self.http_port}/jsonrpc"


class KodiClient:
    """Minimal async JSON-RPC 2.0 client for one Kodi instance."""

    _ids = itertools.count(1)

    def __init__(self, device: Device, timeout: float, transport: httpx.AsyncBaseTransport | None = None):
        self.device = device
        self.timeout = timeout
        self.transport = transport  # tests inject a MockTransport

    async def call(self, method: str, params: dict[str, Any] | None = None) -> Any:
        payload: dict[str, Any] = {"jsonrpc": "2.0", "id": next(self._ids), "method": method}
        if params:
            payload["params"] = params
        auth = (self.device.http_username, self.device.http_password or "")
        dev = self.device
        try:
            async with httpx.AsyncClient(timeout=self.timeout, transport=self.transport) as client:
                resp = await client.post(dev.url, json=payload, auth=auth)
        except httpx.TimeoutException as e:
            raise KodiError(f"{dev.name}: Kodi at {dev.host}:{dev.http_port} timed out") from e
        except httpx.HTTPError as e:
            raise KodiError(
                f"{dev.name}: cannot reach Kodi at {dev.host}:{dev.http_port} ({e.__class__.__name__}). "
                f"Is Kodi running with 'Allow remote control via HTTP' enabled?"
            ) from e
        if resp.status_code == 401:
            raise KodiError(f"{dev.name}: Kodi rejected the web server username/password")
        if resp.status_code != 200:
            raise KodiError(f"{dev.name}: Kodi returned HTTP {resp.status_code}")
        try:
            body = resp.json()
        except ValueError as e:
            raise KodiError(f"{dev.name}: Kodi returned invalid JSON") from e
        if "error" in body:
            err = body["error"]
            detail = err.get("data", {}).get("stack", {}).get("message") if isinstance(err.get("data"), dict) else None
            msg = err.get("message", "error")
            raise KodiError(f"{dev.name}: {method} failed: {msg}" + (f" ({detail})" if detail else ""))
        return body.get("result")


def fmt_time(t: dict[str, int] | None) -> str | None:
    """Kodi {hours, minutes, seconds} -> 'H:MM:SS'."""
    if not t:
        return None
    return f"{t.get('hours', 0)}:{t.get('minutes', 0):02d}:{t.get('seconds', 0):02d}"


def fmt_seconds(s: int | float | None) -> str | None:
    if not s:
        return None
    s = int(s)
    return f"{s // 3600}:{s % 3600 // 60:02d}:{s % 60:02d}"
