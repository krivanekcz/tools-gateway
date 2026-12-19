# tools-gateway

One Docker container that exposes several tool integrations to Claude (or any MCP
client) through a single MCP endpoint. Each integration lives in its own module and
prefixes its tool names (`mikrotik_*`, …), so integrations never collide.

Integrations:

| Name       | What it does                                                         |
|------------|----------------------------------------------------------------------|
| `mikrotik` | Read-only access to MikroTik RouterOS v6/v7 routers over SSH: overview, config export (secrets hidden), logs and log analysis, security audit, ping/traceroute, allowlisted `print` commands. |

## Setup

1. [Create a read-only user on each router](#1-create-a-read-only-user-on-each-mikrotik)
2. [Configure the gateway](#2-configure-the-gateway)
3. [Start the gateway](#3-start-the-gateway)
4. [Connect Claude](#4-connect-claude-to-the-gateway)

### 1. Create a read-only user on each MikroTik

The gateway logs in over SSH as a dedicated user whose group only has these policies:

| Policy | Why |
|--------|-----|
| `ssh`  | log in over SSH |
| `read` | run `print` / `export` |
| `test` | run `ping` / `traceroute` |

Every other policy is off: the user cannot change configuration (`write`), reboot,
manage users (`policy`), or see passwords and keys (`sensitive`).

Run this in the terminal of **each router** (WinBox → New Terminal, or SSH as admin):

```
/user group add name=mcp-read policy=ssh,read,test comment="tools-gateway (read-only)"
/user add name=mcp-ro group=mcp-read password="<long random password>" \
    address=<docker host IP>/32 comment="tools-gateway"
```

- Generate a password on your computer with `openssl rand -base64 24`. Use a different
  one per router.
- `address=` limits the logins to one source address. Use the IP the router sees the
  Docker host connect from: the host's own LAN IP (find it with
  `ip route get <router IP>`, the `src` value), or the NATing device's address if
  there is NAT in between. After the first login, `/log print where message~"mcp-ro"`
  shows the real source address.
- Make sure SSH is enabled and reachable from that address:
  `/ip service print where name=ssh` (the `address` column must be empty or include it).

Check that the user can read but not write, from the Docker host:

```bash
ssh mcp-ro@<router IP> '/system identity print'          # works
ssh mcp-ro@<router IP> '/system identity set name=test'  # must fail: not enough permissions
```

To remove the user later: `/user remove mcp-ro` and then `/user group remove mcp-read`.

**SSH keys instead of a password:** put the private key in `config/` (git-ignored),
copy the public key to the router (WinBox → Files, or
`scp config/id_ed25519.pub admin@<router IP>:`) and import it:

```
/user ssh-keys import user=mcp-ro public-key-file=id_ed25519.pub
```

Ed25519 keys need RouterOS 7.x. On v6 use an RSA key; if authentication fails, set
`disabled_algorithms: {pubkeys: [rsa-sha2-512, rsa-sha2-256]}` for that router.

### 2. Configure the gateway

```bash
cp config/gateway.example.yaml config/gateway.yaml   # routers: host, username, password_env
cp .env.example .env                                  # GATEWAY_TOKEN and router passwords
```

Set `GATEWAY_TOKEN` in `.env` to a random value (`openssl rand -hex 32`). Every
request except `/health` must then carry it as a bearer token. Without it the endpoint
is unauthenticated, and any local process or browser page that reaches the port can
read your router data.

Ready-made configs (two routers, SSH keys, RouterOS v6, stdio, LAN exposure) are in
[`examples/`](examples/README.md). Both `config/gateway.yaml` and `.env` are git-ignored.

Router host keys are trusted on first use and pinned in the `tools-gateway-data`
volume (`/data/mikrotik/known_hosts`). If a router is reset or replaced, remove its
line there.

### 3. Start the gateway

```bash
docker compose up -d --build
curl -s http://127.0.0.1:8080/health     # {"status":"ok","integrations":["mikrotik"]}
docker compose logs -f                   # config errors (e.g. a missing password) show here
```

Compose publishes the endpoint on `127.0.0.1:8080` only.

### 4. Connect Claude to the gateway

**Claude Code over HTTP** (the gateway runs under compose). Run from the repo folder,
so the token is read from `.env`:

```bash
claude mcp add --scope user --transport http tools-gateway http://127.0.0.1:8080/mcp \
  --header "Authorization: Bearer $(grep ^GATEWAY_TOKEN= .env | cut -d= -f2-)"
```

`--scope user` makes it available in every project. Use `--scope project` to share it
through a `.mcp.json` in one repository instead (don't commit the token).

**Claude Code over stdio** (no compose; Claude Code starts the container for each session):

```bash
docker build -t tools-gateway:latest .
claude mcp add --scope user tools-gateway -- docker run -i --rm \
  -v $PWD/config:/config:ro -v tools-gateway-data:/data --env-file $PWD/.env \
  tools-gateway:latest --transport stdio
```

**Claude Desktop** (stdio): add to `claude_desktop_config.json`, with absolute paths:

```json
{
  "mcpServers": {
    "tools-gateway": {
      "command": "docker",
      "args": [
        "run", "-i", "--rm",
        "-v", "/path/to/tools-gateway/config:/config:ro",
        "-v", "tools-gateway-data:/data",
        "--env-file", "/path/to/tools-gateway/.env",
        "tools-gateway:latest", "--transport", "stdio"
      ]
    }
  }
}
```

**Check the connection:**

```bash
claude mcp list            # tools-gateway: ... - ✓ Connected
```

Inside a Claude Code session, `/mcp` shows the server and its tools. Then try
*"List my MikroTik routers"* or *"Run a security audit on the main router"*.

To change the token, edit `.env`, run `docker compose up -d`, then
`claude mcp remove tools-gateway --scope user` and add it again.

## MikroTik tools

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
