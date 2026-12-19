"""Gateway entry point: load config, register enabled integrations, serve MCP."""

from __future__ import annotations

import argparse
import hmac
import logging
import os
import sys
from pathlib import Path
from typing import Any

import yaml
from mcp.server.fastmcp import FastMCP
from starlette.requests import Request
from starlette.responses import JSONResponse

from gateway import servers

log = logging.getLogger("gateway")

DEFAULT_CONFIG = "/config/gateway.yaml"
DEFAULT_DATA = "/data"


def load_config(path: Path) -> dict[str, Any]:
    if not path.exists():
        sys.exit(f"Config file not found: {path} (copy config/gateway.example.yaml)")
    with path.open() as fh:
        cfg = yaml.safe_load(fh) or {}
    if not isinstance(cfg, dict):
        sys.exit(f"Config file {path} must contain a mapping")
    return cfg


class BearerAuth:
    """Minimal ASGI middleware: require `Authorization: Bearer <token>`."""

    def __init__(self, app, token: str, open_paths: frozenset[str] = frozenset({"/health"})):
        self.app = app
        self.expected = f"Bearer {token}".encode()
        self.open_paths = open_paths

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http" and scope.get("path") not in self.open_paths:
            headers = dict(scope.get("headers") or [])
            supplied = headers.get(b"authorization", b"")
            if not hmac.compare_digest(supplied, self.expected):
                resp = JSONResponse({"error": "unauthorized"}, status_code=401)
                await resp(scope, receive, send)
                return
        await self.app(scope, receive, send)


def build(cfg: dict[str, Any], data_dir: Path, host: str, port: int) -> tuple[FastMCP, list[str]]:
    mcp = FastMCP(
        "tools-gateway",
        instructions=(
            "Gateway hosting several tool integrations. Tool names are prefixed "
            "with the integration they belong to (e.g. mikrotik_*, kodi_*)."
        ),
        host=host,
        port=port,
        # No server-initiated messages are needed: stateless JSON responses keep
        # the HTTP transport simple and survive gateway restarts transparently.
        stateless_http=True,
        json_response=True,
    )

    enabled: list[str] = []
    for name, server_cfg in (cfg.get("servers") or {}).items():
        server_cfg = server_cfg or {}
        if not server_cfg.get("enabled", True):
            log.info("integration %s disabled", name)
            continue
        module = servers.load(name)
        server_data = data_dir / name
        server_data.mkdir(parents=True, exist_ok=True)
        module.register(mcp, server_cfg, server_data)
        enabled.append(name)
        log.info("integration %s registered", name)

    @mcp.custom_route("/health", methods=["GET"])
    async def health(_: Request) -> JSONResponse:
        return JSONResponse({"status": "ok", "integrations": enabled})

    return mcp, enabled


def main() -> None:
    parser = argparse.ArgumentParser(description="tools-gateway MCP server")
    parser.add_argument("--config", default=os.environ.get("GATEWAY_CONFIG", DEFAULT_CONFIG))
    parser.add_argument("--data", default=os.environ.get("GATEWAY_DATA", DEFAULT_DATA))
    parser.add_argument("--transport", choices=["http", "stdio"], default=None)
    args = parser.parse_args()

    # Logs must go to stderr: stdout carries the MCP protocol in stdio mode.
    logging.basicConfig(
        level=os.environ.get("GATEWAY_LOG_LEVEL", "INFO"),
        stream=sys.stderr,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    for noisy in ("mcp.server", "paramiko.transport"):
        logging.getLogger(noisy).setLevel(logging.WARNING)

    cfg = load_config(Path(args.config))
    gw = cfg.get("gateway") or {}
    transport = args.transport or os.environ.get("GATEWAY_TRANSPORT") or gw.get("transport", "http")
    host = gw.get("host", "0.0.0.0")
    port = int(gw.get("port", 8080))

    data_dir = Path(args.data)
    data_dir.mkdir(parents=True, exist_ok=True)

    mcp, enabled = build(cfg, data_dir, host, port)
    if not enabled:
        log.warning("no integrations enabled; the gateway exposes no tools")

    if transport == "stdio":
        mcp.run(transport="stdio")
        return

    import uvicorn

    app = mcp.streamable_http_app()
    token_env = gw.get("auth_token_env", "GATEWAY_TOKEN")
    token = os.environ.get(token_env, "")
    if token:
        app = BearerAuth(app, token)
        log.info("bearer-token auth enabled (from $%s)", token_env)
    else:
        log.warning("no $%s set: HTTP endpoint is unauthenticated", token_env)

    log.info("serving MCP on http://%s:%d/mcp", host, port)
    uvicorn.run(app, host=host, port=port, log_level="warning")


if __name__ == "__main__":
    main()
