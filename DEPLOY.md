# Midnight Hex · local Docker deployment

Use Docker Engine with Compose v2 or Docker Desktop in Linux container mode. Run from the repository root on `website-improvements`.

```sh
docker compose up -d --build --wait
docker compose ps
curl -fsS http://127.0.0.1:8080/healthz
```

Open **http://127.0.0.1:8080**. The health endpoint returns `ok`. The server is loopback-only HTTP, not a public HTTPS service. Keep it local unless you configure a separate TLS reverse proxy.

If port 8080 is busy, use `OBSERVATORY_PORT=8090 docker compose up -d --build --wait` and visit port 8090. For a persistent override, set `OBSERVATORY_PORT=8090` in your own `.env` (see `.env.example`). No secrets, API keys, database, persistent volumes or native build tools are needed to run the site.

```sh
docker compose logs --tail=60 web  # startup and error logs
docker compose stop               # stop without removing containers
docker compose start              # restart existing containers
docker compose build --pull       # refresh the stable Alpine base
docker compose up -d --wait       # apply the refreshed build
```

## What gets deployed

The first stage verifies five static assets and makes them read-only. The final stage copies them and the server configuration into Nginx. The build context excludes all other project sources, native executables and private files. Nginx runs as UID 101 with no capabilities, a read-only root filesystem and temporary memory-backed storage. No host folders are mounted. Compose restarts the service unless explicitly stopped. A failing health check flags it as unhealthy, not an automatic restart.

The browser reads the first 64 bytes locally. The site never invokes the assembly program. The header summary does not certify a file as safe.

## Isolated end-to-end check

On x86-64 Linux with Python 3, `/usr/bin/ls`, Docker Compose and Playwright Chromium, run:

```sh
python3 -m venv /tmp/observatory-venv
. /tmp/observatory-venv/bin/activate
python3 -m pip install playwright
python3 -m playwright install --with-deps chromium
sh tests/docker.sh
```

The last command creates a separate Compose project on an ephemeral loopback port. It checks health, security headers, private routes and the browser UI. On exit it removes only that test project's container and network. No volumes are deleted. Set `SHOTS=/tmp/observatory-shots` before the command to save screenshots.
