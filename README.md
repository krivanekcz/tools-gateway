# tools-gateway

One Docker container that exposes several tool integrations to Claude (or any MCP
client) through a single MCP endpoint. Each integration lives in its own module and
prefixes its tool names (`mikrotik_*`, …), so integrations never collide.

Integrations:

| Name       | What it does                                                         |
|------------|----------------------------------------------------------------------|
| `mikrotik` | Read-only access to MikroTik RouterOS v6/v7 routers over SSH: overview, config export (secrets hidden), logs and log analysis, security audit, ping/traceroute, allowlisted `print` commands. |

## Quick start

```bash
cp config/gateway.example.yaml config/gateway.yaml   # edit routers
cp .env.example .env                                  # set GATEWAY_TOKEN and passwords
docker compose up -d --build
curl -s http://127.0.0.1:8080/health
```

More configurations (SSH keys, two routers, RouterOS v6, stdio, LAN exposure) are in
[`examples/`](examples/README.md).

Register it with Claude Code (user scope, usable from any directory):

```bash
claude mcp add --scope user --transport http tools-gateway http://127.0.0.1:8080/mcp \
  --header "Authorization: Bearer $(grep ^GATEWAY_TOKEN= .env | cut -d= -f2-)"
```

Generate a token with e.g. `openssl rand -hex 32`. If `GATEWAY_TOKEN` is empty the
endpoint is unauthenticated; compose only publishes it on `127.0.0.1` either way.

### stdio instead of HTTP

```bash
claude mcp add --scope user tools-gateway -- docker run -i --rm \
  -v $PWD/config:/config:ro -v tools-gateway-data:/data --env-file $PWD/.env \
  tools-gateway:latest --transport stdio
```

## MikroTik setup

Create a dedicated user on **each router** that can only read (`read`), log in over
SSH (`ssh`) and run ping/traceroute (`test`). It cannot change anything and, lacking
the `sensitive` policy, cannot see passwords or keys.

```
/user group add name=mcp-read policy=ssh,read,test
/user add name=mcp-ro group=mcp-read password="<long random>" address=<docker host IP>/32
```

SSH keys instead of a password: put the private key in `config/` (git-ignored),
upload the public key to the router and import it:

```
/user ssh-keys import user=mcp-ro public-key-file=id_ed25519.pub
```

(Ed25519 keys need RouterOS 7.x; on v6 use an RSA key and, if authentication fails,
set `disabled_algorithms: {pubkeys: [rsa-sha2-512, rsa-sha2-256]}` for that router.)

Host keys are trusted on first use and pinned in the `/data` volume
(`/data/mikrotik/known_hosts`). If a router is reset or replaced, remove its line there.

### Tools

| Tool | Description |
|------|-------------|
| `mikrotik_list_routers` | Configured routers |
| `mikrotik_overview` | Identity, version, resources, interfaces, addresses, routes, DHCP |
| `mikrotik_export_config` | `/export` (whole or a section), secrets hidden + redacted |
| `mikrotik_get_logs` | Log buffer, filter by topic / text |
| `mikrotik_analyze_logs` | Counts, login failures by source, link flaps, top patterns |
| `mikrotik_security_audit` | Heuristic checks with severity and recommended fix |
| `mikrotik_run_command` | One allowlisted read-only command (`print`, `export`, `monitor … once`, …) |
| `mikrotik_ping`, `mikrotik_traceroute` | Diagnostics from the router |

Safety: besides the read-only RouterOS user, the gateway itself refuses commands that
are not read-only, scripting characters (`[ ] ; $ { }`), `file=`, `follow` and
unbounded monitors (see `gateway/servers/mikrotik/guard.py`).

## Adding an integration

1. Create `gateway/servers/<name>/__init__.py` with
   `def register(mcp: FastMCP, config: dict, data_dir: Path) -> None` that registers
   tools named `<name>_*`.
2. Add it to `REGISTRY` in `gateway/servers/__init__.py`.
3. Add a `servers.<name>` section to `config/gateway.yaml` (`enabled: false` turns it off).
4. Add its dependencies to `requirements.txt` and rebuild.

## Development

```bash
docker build -t tools-gateway .
docker run --rm -u 0 -v $PWD/tests:/app/tests:ro --entrypoint sh tools-gateway \
  -c 'pip install -q pytest && python -m pytest -q tests'
```

`tests/fake_router.py` is a tiny fake RouterOS SSH server and `tests/e2e_client.py` an
MCP client, for end-to-end checks without real hardware.
