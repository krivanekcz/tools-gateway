"""SSH access to RouterOS devices (v6 and v7)."""

from __future__ import annotations

import os
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import paramiko


class RouterError(RuntimeError):
    pass


@dataclass
class Settings:
    host_key_policy: str = "tofu"  # tofu | strict | insecure
    connect_timeout: float = 10
    command_timeout: float = 30
    # RouterOS login options: c = no colours, t = no terminal detection, 400w = width
    login_suffix: str = "+ct400w"

    @classmethod
    def from_dict(cls, d: dict[str, Any] | None) -> "Settings":
        d = d or {}
        s = cls(
            host_key_policy=str(d.get("host_key_policy", cls.host_key_policy)),
            connect_timeout=float(d.get("connect_timeout", cls.connect_timeout)),
            command_timeout=float(d.get("command_timeout", cls.command_timeout)),
            login_suffix=str(d.get("login_suffix", cls.login_suffix)),
        )
        if s.host_key_policy not in {"tofu", "strict", "insecure"}:
            raise ValueError(f"host_key_policy must be tofu, strict or insecure, not {s.host_key_policy!r}")
        return s


@dataclass
class Router:
    name: str
    host: str
    username: str
    port: int = 22
    description: str = ""
    password: str | None = field(default=None, repr=False)
    key_file: str | None = None
    # e.g. {"pubkeys": ["rsa-sha2-512", "rsa-sha2-256"]} for old RouterOS v6 + RSA keys
    disabled_algorithms: dict[str, list[str]] | None = None

    @classmethod
    def from_dict(cls, name: str, d: dict[str, Any]) -> "Router":
        if not d.get("host") or not d.get("username"):
            raise ValueError(f"router {name}: 'host' and 'username' are required")
        password = d.get("password")
        if d.get("password_env"):
            password = os.environ.get(d["password_env"])
            if password is None:
                raise ValueError(f"router {name}: env variable {d['password_env']} is not set")
        if not password and not d.get("key_file"):
            raise ValueError(f"router {name}: set password, password_env or key_file")
        return cls(
            name=name,
            host=str(d["host"]),
            port=int(d.get("port", 22)),
            username=str(d["username"]),
            description=str(d.get("description", "")),
            password=password,
            key_file=d.get("key_file"),
            disabled_algorithms=d.get("disabled_algorithms"),
        )


class SSHRunner:
    def __init__(self, settings: Settings, known_hosts: Path):
        self.settings = settings
        self.known_hosts = known_hosts

    def _client(self) -> paramiko.SSHClient:
        client = paramiko.SSHClient()
        policy = self.settings.host_key_policy
        if policy == "insecure":
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            return client
        self.known_hosts.touch(exist_ok=True)
        # load_host_keys() also makes paramiko save newly accepted keys back to the file.
        client.load_host_keys(str(self.known_hosts))
        if policy == "tofu":
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        else:
            client.set_missing_host_key_policy(paramiko.RejectPolicy())
        return client

    @contextmanager
    def session(self, router: Router) -> Iterator[Callable[[str], str]]:
        """Open one SSH connection; yield a function that runs a command on it."""
        client = self._client()
        try:
            client.connect(
                hostname=router.host,
                port=router.port,
                username=router.username + self.settings.login_suffix,
                password=router.password,
                key_filename=router.key_file,
                timeout=self.settings.connect_timeout,
                banner_timeout=self.settings.connect_timeout,
                auth_timeout=self.settings.connect_timeout,
                look_for_keys=False,
                allow_agent=False,
                disabled_algorithms=router.disabled_algorithms,
            )
        except paramiko.BadHostKeyException as e:
            client.close()
            raise RouterError(
                f"{router.name}: host key CHANGED for {router.host} - possible MITM. "
                f"If the router was replaced/reset, remove its line from {self.known_hosts}."
            ) from e
        except paramiko.AuthenticationException as e:
            client.close()
            raise RouterError(f"{router.name}: authentication failed for user {router.username}") from e
        except paramiko.SSHException as e:
            client.close()
            if "not found in known_hosts" in str(e):
                raise RouterError(
                    f"{router.name}: unknown host key and host_key_policy is strict"
                ) from e
            raise RouterError(f"{router.name}: SSH error: {e}") from e
        except OSError as e:
            client.close()
            raise RouterError(f"{router.name}: cannot connect to {router.host}:{router.port}: {e}") from e
        try:
            yield lambda cmd: self._exec(client, router, cmd)
        finally:
            client.close()

    def run(self, router: Router, commands: list[str]) -> list[str]:
        """Run commands over one SSH connection; return their outputs in order."""
        with self.session(router) as exec_:
            return [exec_(c) for c in commands]

    def _exec(self, client: paramiko.SSHClient, router: Router, cmd: str) -> str:
        try:
            _, stdout, stderr = client.exec_command(cmd, timeout=self.settings.command_timeout)
            out = stdout.read().decode("utf-8", "replace")
            err = stderr.read().decode("utf-8", "replace")
        except (paramiko.SSHException, TimeoutError, OSError) as e:
            raise RouterError(f"{router.name}: command failed ({cmd}): {e}") from e
        text = (out + err).replace("\r\n", "\n").replace("\r", "\n")
        return text.strip("\n")
