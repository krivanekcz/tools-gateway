# Configuration examples

Copy one to `config/gateway.yaml` (git-ignored) and adjust it. Secrets never go in
the YAML itself: reference them with `password_env:` and put them in `.env`
(see [`.env.example`](.env.example)), or use SSH keys stored in `config/`.

| File | Use case |
|------|----------|
| [`minimal.yaml`](minimal.yaml) | One router, password auth, HTTP on localhost |
| [`two-routers-ssh-keys.yaml`](two-routers-ssh-keys.yaml) | Gateway + AP, ed25519 keys, strict host keys, token auth |
| [`routeros-v6-legacy.yaml`](routeros-v6-legacy.yaml) | Old RouterOS v6: RSA key, custom port, longer timeouts |
| [`stdio.yaml`](stdio.yaml) | No HTTP server; Claude Code starts the container itself |
| [`docker-compose.lan.yml`](docker-compose.lan.yml) | Compose override to publish the gateway on the LAN |
| [`../config/gateway.example.yaml`](../config/gateway.example.yaml) | Fully commented reference of every option |

Check a config before starting the gateway:

```bash
docker run --rm --env-file .env -v $PWD/config:/config:ro --entrypoint python \
  tools-gateway -c "from gateway.main import *; build(load_config(Path('/config/gateway.yaml')), Path('/tmp'), '0', 0); print('ok')"
```
