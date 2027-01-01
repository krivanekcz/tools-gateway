# tools-gateway

One Docker container that exposes several tool integrations to Claude (or any MCP
client) through a single MCP endpoint. Each integration lives in its own module and
prefixes its tool names (`mikrotik_*`, …), so integrations never collide.

Integrations:

| Name       | What it does                                                         |
|------------|----------------------------------------------------------------------|
| `mikrotik` | Read-only access to MikroTik RouterOS v6/v7 routers over SSH: overview, config export (secrets hidden), logs and log analysis, security audit, ping/traceroute, allowlisted `print` commands. |
| `kodi`     | Kodi over JSON-RPC (now playing, library search, add-ons, settings; optionally playback, volume, navigation, notifications, library scans; optionally editing the library database and changing settings) and LibreELEC over SSH (health with throttling/under-voltage decoding, kodi.log analysis, journal, allowlisted read-only commands). |
| `sophos`   | Read-only access to Sophos Firewall (SFOS) over the XML API: rule, NAT, admin-access, VPN and interface summaries, a security audit, any configuration entity with secrets redacted, and a comparison between two firewalls. Optionally log search and analysis, and live status over SNMPv3. |
| `pihole`   | Pi-hole v6 over its REST API: health and statistics, top domains and clients, query log search, why a domain is blocked, rules and block lists, network devices, DNS settings. Optionally pausing blocking, adding/removing domain rules and updating the block lists. |
| `suricata` | Read-only access to Suricata IDS through its log, rule and configuration folders: engine health and findings, alert search and statistics, rule lookup and search, local configuration. |

## Setup

1. [Create a read-only user on each router](#1-create-a-read-only-user-on-each-mikrotik)
   and/or [prepare Kodi / LibreELEC](#1b-prepare-kodi--libreelec)
   and/or [prepare Sophos Firewall](#1c-prepare-sophos-firewall)
   and/or [prepare Pi-hole](#1d-prepare-pi-hole)
   and/or [prepare Suricata](#1e-prepare-suricata)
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

### 1b. Prepare Kodi / LibreELEC

**Kodi JSON-RPC** (required): in Kodi, *Settings → Services → Control*:

- turn on *Allow remote control via HTTP*,
- keep port `8080`, username `kodi`, and set a password
  (`KODI_<DEVICE>_PASSWORD` in `.env`).
- *Allow remote control from applications on other systems* is **not** needed
  (that is the unauthenticated TCP port 9090).

Check it from the Docker host:

```bash
curl -s -u kodi:<password> -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"JSONRPC.Version"}' http://<pi IP>:8080/jsonrpc
```

Two per-device switches, both off by default:

- `allow_control: true`: start playback, pause/seek, change volume, navigate, show
  notifications and scan/clean the library.
- `allow_modify: true`: change the library database (mark watched/unwatched, edit
  metadata such as title, rating, tags or movie set, rescrape items, remove entries;
  media files are never touched) and change Kodi settings. Settings that would cut the
  gateway off or weaken security are refused: the web server and its port and
  credentials, the event server, and unknown add-on sources.

Shutdown, reboot and add-on execution are never exposed.

**LibreELEC SSH** (optional, for the system tools): *LibreELEC settings → Services →
SSH*. LibreELEC only has `root`, so the gateway never runs free-form shell: every
command is fixed or must pass an allowlist (`gateway/servers/kodi/guard.py`), and it
cannot read Kodi's `userdata` (where `sources.xml` / `passwords.xml` keep share
credentials). Change the default root password (`libreelec`) when enabling SSH.
Use a key instead of a password with `key_file:`:

```bash
ssh-keygen -t ed25519 -N '' -C tools-gateway -f config/id_ed25519_libreelec
chmod 644 config/id_ed25519_libreelec      # the container user (uid 10001) must read it
ssh root@<pi IP> 'mkdir -p /storage/.ssh && cat >> /storage/.ssh/authorized_keys' \
  < config/id_ed25519_libreelec.pub
```

Keep the repo inside a home directory that other users cannot enter, since the key
file is world-readable. To revoke, delete the `tools-gateway` line from
`/storage/.ssh/authorized_keys` on the Pi.

Host keys are pinned on first use in `/data/kodi/known_hosts`. After reinstalling
LibreELEC, remove the Pi's line there.

### 1c. Prepare Sophos Firewall

The gateway uses the SFOS XML API with a dedicated administrator whose profile is
read-only. The gateway itself also only ever sends `<Get>` requests.

On **each firewall** (web admin console):

1. *Profiles → Device access → Add*: name `mcp-read`, set every permission area to
   **Read-only** (none to Read-write).
2. *Authentication → Users → Add*: user type **Administrator**, profile `mcp-read`,
   a long random password (`openssl rand -base64 24`), different per firewall. Do not
   enforce OTP on this user: the API login has no second factor.
3. *Administration → API access*: turn on **API access** and add the address the
   firewall sees the Docker host connect from to **Allowed IP hosts**. That's
   usually the Docker host's public IP (`curl -s https://1.1.1.1/cdn-cgi/trace | grep ip=`).
4. The admin console port (default 4444) must be reachable from that address
   (*Administration → Device access*, or a local service ACL exception rule for that
   one source address; never open it to all of WAN).

Check from the Docker host (the user must not be able to write):

```bash
curl -s https://<firewall>:4444/webconsole/APIController --data-urlencode \
  "reqxml=<Request><Login><Username>mcp-ro</Username><Password>PASSWORD</Password></Login><Get><Zone/></Get></Request>"
```

The answer should contain `<status>Authentication Successful</status>` (Sophos spells
it `Authetication`) and `<Zone>` records. Add `-k` if the certificate isn't trusted.

**TLS:** firewalls are often reached by IP with a self-signed certificate, or one for
another name. The default `tls_verify: tofu` pins the certificate on first use in
`/data/sophos/known_certs.json` and refuses to send credentials if it changes; after
a deliberate certificate renewal, remove that firewall's entry. With a CA-signed
certificate you can use `tls_verify: ca` plus `server_name: <name in the certificate>`.

**Logs (optional):** `log_viewer: true` on a firewall in `gateway.yaml`. The gateway then
signs in to the web admin as the same read-only user and searches Log Viewer; nothing
is stored on this side.

- Sophos doesn't document these requests (tested with SFOS 22.0.3). If an update changes
  them, the tools stop with an error saying so.
- The gateway only ever sends sign-in, log reading and sign-out. Each call adds a login
  of that user to the firewall's admin log. After a refused login it waits 15 minutes,
  so the firewall doesn't block the address.
- Results go to the AI provider and into the client's history (Claude Code: `~/.claude`).
  Logs contain personal data: ask narrowly, and think twice before enabling this in
  `config/public.yaml`.

**Live status (optional)** uses SNMPv3 with authentication and encryption; v1/v2c are not
supported.

1. *Administration → SNMP*: enable the agent and add an SNMPv3 user (letters only):
   **Accept queries** on, encryption **AES**, authentication **SHA256** or **SHA512**, two
   different passwords of at least 12 characters.
2. *Administration → Device access → Local service ACL exception rule → Add*: source zone
   WAN, source = the Docker host's public address only, service **SNMP**, accept. Don't
   tick SNMP for the whole WAN zone.
3. Add the `snmp` section in `gateway.yaml` (see `config/gateway.example.yaml`), its two
   passwords in `.env`, and restart.

### 1d. Prepare Pi-hole

Needs Pi-hole **v6** or newer (the REST API is new in v6).

1. In the Pi-hole web interface: *Settings → Web interface / API*, switch from *Basic* to
   *Expert*, *Configure app password*. Copy the password shown (it is shown only once)
   and enable it. Put it in `.env` as `PIHOLE_HOME_PASSWORD`. Setting it signs out
   existing web sessions; your normal password keeps working.
2. Set `url` in `gateway.yaml` to an address the gateway *container* can reach. With
   Pi-hole in Docker on the same host, use the host's LAN IP and the published web port
   (`http://192.168.88.2:8080`); `127.0.0.1` would be the gateway container itself.

An app password can't change Pi-hole's settings (unless `webserver.api.app_sudo` is on; leave
it off), but it isn't read-only either: it can change domain rules and turn blocking off.
The gateway therefore has its own switches, both off by default:

- `allow_control: true`: turn blocking on, or off for a limited time.
- `allow_modify: true`: add and remove allow/deny domain rules, update the block lists.
  Deny regexes that would block unrelated domains (such as `.*`) are refused.

Changing Pi-hole's settings, flushing logs and restarting DNS are never exposed. The query log
shows what everyone on the network looks up, and results go to the AI provider: think
twice before enabling this in `config/public.yaml`.

### 1e. Prepare Suricata

The gateway reads Suricata's files, so Suricata must run on the same host (or its folders be
mounted there).

1. Suricata needs an `eve-log` output with the `alert` and `stats` types (`totals: yes`).
   Health checks (engine running, traffic arriving, dropped packets) come from `stats`.
2. Copy `examples/docker-compose.suricata.yml` to `docker-compose.override.yml` and set the
   paths, the service name and the group that can read them. The folders are mounted read-only.
3. Set the sensor's `description` and `home_net` in the config. The description is shown to
   the AI: mention, for example, that a mirror taken after NAT hides which device it was.

The command socket is not used: it would also allow stopping the engine. Nothing in Suricata can
be changed through the gateway. Alerts contain addresses and sometimes host names and URLs your
network contacted, and results go to the AI provider.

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

The compose file has two independent profiles: `local` (this section) and `public`
(see [Remote access](#remote-access-through-cloudflare-tunnel)). Use either or both;
without a profile nothing starts.

```bash
echo COMPOSE_PROFILES=local >> .env       # `local,public` for both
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

## Remote access through Cloudflare Tunnel

Remote MCP clients such as the Gemini app need a public HTTPS URL and OAuth sign-in;
a static bearer token is not enough. The `public` compose profile runs two containers
and does not need the local instance:

- `tools-gateway-public`: a gateway with its own config (`config/public.yaml`)
  so you choose what is reachable from outside. It publishes no port.
- `cloudflared`: connects *out* to Cloudflare and forwards `https://mcp.<domain>` to
  the public gateway. No port forwarding, no certificates to renew.

In front of the tunnel, a **Cloudflare Access** application with **Managed OAuth**
does the sign-in (you log in with your own account; only addresses in its policy get
in). The gateway then checks the signed `Cf-Access-Jwt-Assertion` header on every
request itself (signature, audience, issuer, expiry, optional e-mail list), so a
request that skips Access, e.g. straight to the container's Docker IP, is refused.
The local instance, if you run it, keeps its bearer token and is not exposed.

Everything below fits Cloudflare's free plans (Access is free for up to 50 users).

1. **Domain on Cloudflare.** The free plan needs the whole zone on Cloudflare's
   nameservers. Cheapest: register any domain in *Domain Registration* (Cloudflare
   sells at cost, renewal costs the same as the first year), or buy one elsewhere and
   point its nameservers to Cloudflare. Compare the *renewal* price, not the
   first-year promo.
2. **Zero Trust team.** Open *Zero Trust* in the dashboard, pick a team name
   (`<team>.cloudflareaccess.com`) and the Free plan. New accounts sign in with your
   Cloudflare account by default; to add *Google* or *One-time PIN*, use
   *Integrations → Identity providers → Add new identity provider*.
3. **Tunnel.** *Networks → Tunnels → Create a tunnel → Cloudflared*, name it
   `tools-gateway`, copy the token (the long string after `--token`) into `.env` as
   `CLOUDFLARE_TUNNEL_TOKEN`. Add a public hostname `mcp.<domain>`, service type
   `HTTP`, URL `tools-gateway-public:8080`.
4. **Access application.** *Access → Applications → Add → Self-hosted*, domain
   `mcp.<domain>`, a policy *Allow* with *Emails* = your address. In the
   application's *Advanced settings* turn on **Managed OAuth** (so MCP clients can
   register and sign in). For Gemini, add its OAuth callbacks under *Allowed redirect
   URIs*, otherwise sign-in fails with "The Google redirect URL was rejected by the
   server". Gemini registers all six at once, so add all of them:
   ```
   https://oauth-redirect.googleusercontent.com/r/*
   https://oauth-redirect.googleusercontent.com/a/*
   https://oauth-redirect-sandbox.googleusercontent.com/r/*
   https://oauth-redirect-sandbox.googleusercontent.com/a/*
   https://oauth-redirect-test.googleusercontent.com/r/*
   https://oauth-redirect-test.googleusercontent.com/a/*
   ``` Copy the application's *Audience (AUD) tag* into `.env` as
   `CF_ACCESS_AUD`, and the team domain as `CF_ACCESS_TEAM_DOMAIN`. Optionally set
   `CF_ACCESS_ALLOWED_EMAILS` to the same address, as a second check in the gateway.
5. **Configure and start.**
   ```bash
   cp config/public.example.yaml config/public.yaml   # enable only what you want public
   echo COMPOSE_PROFILES=public >> .env               # or `local,public` for both
   docker compose up -d --build
   docker compose logs cloudflared | grep -i registered   # tunnel connections up
   docker compose logs tools-gateway-public               # "Cloudflare Access auth enabled"
   ```
   `curl -I https://mcp.<domain>/mcp` must answer with a redirect to
   `<team>.cloudflareaccess.com` or a 401 from Access, never with the gateway itself.
6. **Gemini.** On gemini.google.com: *Settings → Connected Apps → Add a custom app*,
   URL `https://mcp.<domain>/mcp`, leave the client ID/secret empty, then sign in when
   asked. In a chat, mention the app (`@<app name>`) for Gemini to use its tools.
7. **Claude Code.** Add the public URL, then run `/mcp` in a session, pick
   `tools-gateway` and sign in through the browser:
   ```bash
   claude mcp add --scope user --transport http tools-gateway https://mcp.<domain>/mcp
   ```
   If Access rejects the redirect URL, allow localhost redirects in the application's
   Managed OAuth settings.

To add more integrations later, enable them in `config/public.yaml` and run
`docker compose up -d`. To cut remote access off at once: `docker compose stop
cloudflared` (or delete the tunnel in the dashboard). Log entries
`Cloudflare Access JWT refused` mean something reached the public gateway without
a valid Access token.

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

## Kodi / LibreELEC tools

| Tool | Description |
|------|-------------|
| `kodi_list_devices` | Configured devices, whether control and system tools are enabled |
| `kodi_status` | Version, volume, now playing (item, position, audio, subtitles) |
| `kodi_library_search` | Movies, shows, episodes, music: search, recently added, unwatched |
| `kodi_addons` | Installed add-ons with versions |
| `kodi_jsonrpc` | Any read-only JSON-RPC method (`*.Get*`, `JSONRPC.Introspect`) |
| `kodi_play`, `kodi_player_control` | Play library items or files/URLs; pause, stop, next, seek, subtitles, audio *(control)* |
| `kodi_set_volume`, `kodi_navigate`, `kodi_notify` | Volume/mute, remote-control keys and text input, on-screen notifications *(control)* |
| `kodi_library_update` | Scan or clean the video/audio library *(control)* |
| `kodi_get_settings` | Find settings by text or section, with value, default and allowed options |
| `kodi_set_setting` | Change or reset one setting, returns old and new value *(modify)* |
| `kodi_set_watched` | Mark movies, episodes, music videos or whole shows/seasons watched or unwatched *(modify)* |
| `kodi_update_item` | Edit library fields of a movie, show, season, episode, set, song, album or artist *(modify)* |
| `kodi_refresh_item`, `kodi_remove_item` | Rescrape a video item, or remove it from the library *(modify)* |
| `kodi_system_health` | LibreELEC version, temperature, throttling, memory, disks, failed units, crash logs, with findings *(SSH)* |
| `kodi_log`, `kodi_analyze_log` | kodi.log / kodi.old.log entries and summary *(SSH)* |
| `kodi_journal` | systemd journal by unit / priority / time *(SSH)* |
| `kodi_run_command` | One allowlisted read-only command (`vcgencmd`, `df`, `ip`, `systemctl status`, …) *(SSH)* |

Credentials embedded in URLs (`smb://user:pass@…`) and password settings are masked
in every result.

## Sophos Firewall tools

| Tool | Description |
|------|-------------|
| `sophos_list_firewalls` | Configured firewalls, address, TLS check |
| `sophos_entities` | Common XML API entity names, grouped (rules, network, objects, VPN, users, system) |
| `sophos_get` | Records of one entity (`FirewallRule`, `NATRule`, `Interface`, `VPNIPSecConnection`, …), optional name filter, or just the names |
| `sophos_overview` | Counts of the main object types |
| `sophos_firewall_rules` | Rules in evaluation order, one compact row each (zones, networks, services, identity, action, logging, IPS, web filter); missing = Any |
| `sophos_nat_rules` | NAT rules in order: DNAT/SNAT, original → translated source, destination and service |
| `sophos_admin_access` | Who can reach and administer the firewall: services per zone, local service ACL exceptions, admin ports, login security, password policy, administrators and their OTP coverage |
| `sophos_vpn` | IPsec connections with their phase 1/2 algorithms and DH groups, SSL VPN server settings and policies |
| `sophos_interfaces` | Interfaces, VLANs and aliases with zone, IP, link status and gateway |
| `sophos_security_audit` | Heuristic audit with severity, evidence and fix: admin access from WAN, OTP gaps (admins, SSL VPN, VPN portal), login/password policy, any-any rules, rules from WAN without IPS or logging, services published by DNAT, weak IPsec/SSL VPN crypto, spoof/DoS protection, ATP, hotfix/pattern updates, backups, SNMP v1/v2, AD without TLS, PPTP/L2TP |
| `sophos_compare` | One entity type on two firewalls: names on one side only, and records that differ |

The XML API only exposes configuration (plus link status of interfaces). These tools
appear when their option is set for a firewall:

| Tool | Description |
|------|-------------|
| `sophos_analyze_logs` | *(log_viewer)* Overview of a time range with findings: denied traffic, failed logins (brute force, spraying), blocked web access, IPS, malware, active threats, admin and system events |
| `sophos_logs` | *(log_viewer)* Search by time, type, component, IP, port, user, rule, text, denied only |
| `sophos_log_top` | *(log_viewer)* Top values of any 1-3 fields, by count or traffic |
| `sophos_live_status` | *(snmp)* Firmware, uptime, CPU/memory/disk, live users, services, HA, licences with expiry, IPsec tunnels up/down, with findings |
| `sophos_live_traffic` | *(snmp)* Current Mbit/s, link status and errors per interface |

Fields that look like secrets (passwords, pre-shared keys, private keys, tokens) are
returned as `***`, even though SFOS sends passwords encrypted.

## Pi-hole tools

| Tool | Description |
|------|-------------|
| `pihole_list_servers` | Configured Pi-holes, whether control and changes are enabled |
| `pihole_overview` | Blocking state, 24 h statistics, upstreams, block list age, versions and updates, diagnosis messages, findings |
| `pihole_top` | Top (blocked) domains or clients, last 24 h or any period from the long-term database |
| `pihole_queries` | Query log by client, domain (wildcards), status, type, time, blocked only |
| `pihole_check_domain` | Why a domain is blocked or not: matching rules and lists, which one wins, latest queries |
| `pihole_rules` | Allow/deny rules, subscribed lists with size and last update, groups |
| `pihole_clients` | Devices on the network and clients with their own groups |
| `pihole_dns_settings` | Upstreams, local DNS records, conditional forwarding, DNSSEC, cache, rate limit |
| `pihole_set_blocking` | Blocking on, or off for up to 24 h *(control)* |
| `pihole_add_domain`, `pihole_remove_domain` | Allow/deny rule: exact, with subdomains, or regex *(modify)* |
| `pihole_update_lists` | Download the block lists again (`pihole -g`) *(modify)* |

## Suricata tools

| Tool | Description |
|------|-------------|
| `suricata_list_sensors` | Configured sensors and what traffic they see |
| `suricata_overview` | Engine health, captured traffic and drops, rule age, alert summary, findings |
| `suricata_alerts` | Search alerts by severity, rule, address, port, text and time |
| `suricata_top` | Count alerts by signature, category, source, destination, outside address, port, hour or day |
| `suricata_rule` | One rule: what it detects, enabled or not, references, how often it fired |
| `suricata_search_rules` | Find rules by words, e.g. a CVE number or product |
| `suricata_config` | Local settings, local rules, disabled rules, thresholds |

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
