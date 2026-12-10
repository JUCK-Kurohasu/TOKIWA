> 🌐 [日本語](Installation) · **English** · [中文](Installation-zh) · [Español](Installation-es)

# Installation & operations (Docker Compose)

This is the setup for day-to-day, production-style use. A single Docker image contains the server (API + Web UI + background jobs)
and every other role: Gate, Agent, and simulator. If you only want to try TOKIWA on your machine, [Quick start](Quick-Start-en) is easier.

## Requirements

- Docker Engine **25 or later**, Docker Compose **v2.24 or later**
- x86_64 or arm64 (building on arm64 is not yet verified)
- Memory: from about 512 MB at lab scale

## Installation

```bash
git clone https://github.com/JUCK-Kurohasu/TOKIWA.git tokiwa && cd tokiwa
cp .env.example .env     # Uncomment only the lines you need
make up                  # = docker compose -f deploy/compose.yaml --env-file .env up -d --build --wait
```

1. Create the first administrator at <http://localhost:8788/setup>. The page asks for a **Setup code**: find it in the startup log (`docker compose -f deploy/compose.yaml logs tokiwa`, which prints a URL containing the code) or with
   `docker compose -f deploy/compose.yaml exec tokiwa cat /data/setup-code` (single use; with the CLI:
   `docker compose -f deploy/compose.yaml exec tokiwa tokiwa user create admin --role admin`; you enter the password interactively).
2. To use an LLM, add `ANTHROPIC_API_KEY=...` to `.env` (if it is not set, TOKIWA runs with the mock LLM).
3. By default, TOKIWA is exposed only on `127.0.0.1:8788`. To expose it on your LAN, set `TOKIWA_BIND=0.0.0.0` in `.env`, but
   **do not expose it without TLS**; put a reverse proxy (described below) in front of it.

> ⚠️ **Do not enable a setting with an empty value** (what an empty string means differs per setting). Leave settings you don't use commented out.
> The signing key `TOKIWA_SERVER__SECRET_KEY` is generated automatically on first start when unset (or empty); a key you set needs at least 32 characters.

Check `.env` after editing it (reports typos and variables the server would not get; prints `ok` when clean):

```bash
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD/.env:/tmp/.env:ro" tokiwa:local config check-env /tmp/.env   # after make up (the image exists)
```

### Running with plain docker

```bash
make docker              # docker build -f deploy/Dockerfile -t tokiwa:local .
docker run -d --name tokiwa --init -p 127.0.0.1:8788:8788 -v tokiwa-data:/data tokiwa:local
```

### Default hardening (compose)

Read-only root filesystem (writes go only to `/data` and `/tmp`), all capabilities dropped,
`no-new-privileges`, a non-root user (uid/gid 10001), and log rotation (10 MB × 5).
There is also a process limit (`pids_limit: 512`). PostgreSQL keeps only the capabilities its start-up needs (CHOWN, DAC_OVERRIDE, FOWNER, SETUID, SETGID)
and runs with `no-new-privileges`. No memory or CPU limit is set by default (one that is too low would make TOKIWA crash while under attack).
To set them, size `TOKIWA_MEM_LIMIT` / `TOKIWA_CPUS` (server) and `TOKIWA_GATE_MEM_LIMIT` / `TOKIWA_GATE_CPUS` (Gate) in `.env` for your host (e.g. `2g` / `2`).
The TOKIWA services and the victim in the lab (`lab/compose.yaml`) have the same hardening.

### Passing secrets

The whole `.env` goes to no container. The tokiwa server gets only **the variables it reads** (`TOKIWA_*` settings, `ANTHROPIC_API_KEY`, `*_FILE`, proxy variables...) that you set in `.env`; the PostgreSQL superuser password, the Gate's token and Compose's own variables do not reach it. Put variables outside that list (e.g. an e-mail password under a custom name) into `server.env` at the repository root.
The Gate container, which receives attack traffic, gets only the variables it uses, such as `TOKIWA_GATE__*` (it holds no JWT signing key, LLM API key or database password).

Environment variables are visible in `docker inspect`, so API keys and the like can also be passed as files. `TOKIWA_<SETTING>_FILE=<path>`
(for example `TOKIWA_LLM__ANTHROPIC_API_KEY_FILE`, `TOKIWA_DATABASE__URL_FILE`, or `ANTHROPIC_API_KEY_FILE`) reads the value from a file.
`deploy/compose.secrets.example.yaml` shows how to do this with Compose secrets. Make the files readable by the container user (uid 10001)
and remove the same values from `.env` (the server does not start when both are set). Details: `docs/deploy.md` §5.

```bash
cp deploy/compose.secrets.example.yaml deploy/compose.secrets.yaml
install -d -m 700 secrets && (umask 077 && "${EDITOR:-vi}" secrets/anthropic_api_key)
sudo chown 10001:10001 secrets/anthropic_api_key
docker compose -f deploy/compose.yaml -f deploy/compose.secrets.yaml --env-file .env up -d
```

## Running other roles with the same image

If the first argument to the container is one of `serve gate agent sim eval intel user token version`, it runs as the `tokiwa` command.

```bash
# API token for a sensor (shown only once)
docker compose -f deploy/compose.yaml exec tokiwa tokiwa token create gate-1 --scope ingest --scope gate

# Gate (the gate profile in compose; set TOKIWA_GATE__INGEST_TOKEN and TOKIWA_GATE__UPSTREAM in .env)
docker compose -f deploy/compose.yaml --env-file .env --profile gate up -d

# Host sensor (uses the host's PID / network namespaces so it can see the host's ports and processes)
# Pass the token in an env file with mode 600, /etc/tokiwa/agent.env (one line: TOKIWA_AGENT__INGEST_TOKEN=tkw_...)
docker run -d --name tokiwa-agent --pid host --network host -e TOKIWA_HEALTHCHECK_URL=none \
  --env-file /etc/tokiwa/agent.env -v /var/log/nginx:/var/log/nginx:ro tokiwa:local agent run
```

- **Do not pass API tokens as command-line arguments such as `--token tkw_...`.** Arguments are visible to other users on the same host
  through `ps`, and to Docker administrators through `docker inspect`. Use `--token-file` for the Gate (re-read when it changes) and the
  environment variable `TOKIWA_AGENT__INGEST_TOKEN` for the Agent (`--env-file` or compose's `.env`). The steps are in `docs/deploy.md` §4.
- Roles without HTTP (agent / sim) need `TOKIWA_HEALTHCHECK_URL=none`. The Gate's health check is
  `http://127.0.0.1:8080/__tokiwa/health`.
- The Agent may need root-equivalent privileges to read other users' process information (the image runs as non-root).
  If your goal is host monitoring, installing it directly on the host is the more straightforward option. For details, see [Connecting sensors](Sensors-en).

## Switching to PostgreSQL

**PostgreSQL is recommended for production** (the `postgres` profile of the bundled compose; if you set nothing, you get SQLite). SQLite serializes writes, so under load write conflicts (`database is locked`) occur and **LLM audit records can go missing** (TOKIWA keeps the failed rows in memory and retries them, and counts their cost toward the daily budget, but it can hold only up to a limit, and they are lost if the process dies; see "Missing audit records and budget" in [LLM setup & cost](LLM-en)). SQLite is meant for labs, small deployments and a single process. Set the following in `.env` and run `make up`.

```bash
COMPOSE_PROFILES=postgres
POSTGRES_USER=tokiwa
POSTGRES_PASSWORD=<output of openssl rand -hex 24>
TOKIWA_DB_APP_PASSWORD=<another value>
TOKIWA_DATABASE__URL=postgresql+asyncpg://tokiwa_app:${TOKIWA_DB_APP_PASSWORD}@postgres:5432/tokiwa
```

- The server connects as its own role `tokiwa_app`: owner of the database but not a superuser (created automatically when a new volume is initialised; `POSTGRES_USER` is the administrator and is not passed to the server). For a volume that is already initialised, see `docs/deploy.md` §8.
- Tables are created automatically at startup. PostgreSQL is not exposed to the host (only inside the compose network).
- **There is no data migration tool from SQLite to PostgreSQL yet** (you start with a new DB).

## Placing it behind a reverse proxy

- **Serve it at the root of a domain (or subdomain)**. Serving it under a subpath such as `/tokiwa/` is not supported.
- Set `TOKIWA_SERVER__BASE_URL=https://tokiwa.example.internal` (it is used for links in notifications, among other things).
- For real-time updates (SSE: `/api/v1/stream`), **turn off buffering and set a long timeout**.
  The UI connects with a single-use ticket valid for 60 seconds (`?ticket=`) in the URL, not with its login token (JWT). To be safe, keep this path out of the proxy's access log (`access_log off;` in the example below).
- If the proxy runs on a different host / container, set `FORWARDED_ALLOW_IPS=<proxy IP/CIDR>`.

nginx example:

```nginx
server {
    listen 443 ssl;
    http2 on;
    server_name tokiwa.example.internal;
    client_max_body_size 32m;                  # For ingest batches from sensors (match server.max_ingest_body_bytes)

    location /api/v1/stream {
        access_log off;                        # the URL carries a single-use ticket (?ticket=)
        proxy_pass http://127.0.0.1:8788;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_buffering off;
        proxy_read_timeout 1h;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
    location / {
        proxy_pass http://127.0.0.1:8788;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

Caddy example:

```caddyfile
tokiwa.example.internal {
    reverse_proxy 127.0.0.1:8788 {
        flush_interval -1
    }
}
```

If you add authentication such as SSO at the proxy, note that `/api/v1/ingest/events` and `/api/v1/gate/policy`, which the sensors use,
are authenticated with API tokens. Either exclude these paths, or point the sensors directly at :8788 over the internal network.

## Backup and restore

With a SQLite setup, `tokiwa backup create --out DIR` takes the DB (a consistent copy through the online backup API), `secret.key`, `deception.key`, `gate-policy-signing.key`, `gate-policy-signing-mldsa65.key` and `llm.key` and `audit-subject.key` (the key of the audit hashes of `tokiwa data purge|export`, #236) (if present) and a manifest (revision, SHA-256) in one command, and checks `integrity_check` and the user count. Verify with `tokiwa backup verify DIR` and restore with `tokiwa backup restore DIR` (**after stopping the server**. A DB that has users is not overwritten without `--force`, and even when it is overwritten, the original files are kept as `*.before-restore-*`). For details, see "tokiwa backup" in [CLI](CLI-en) and `docs/deploy.md` §7. **This backup contains the JWT signing key, the Deception key ring, and the password and token hashes in plaintext.** Files are created with mode 600 and directories with 700, but TOKIWA does not encrypt them, so encrypt the backup before it leaves the host. With a PostgreSQL setup the DB is not taken (refused unless you pass `--keys-only`); use `pg_dump`. What follows is the procedure for doing the same by hand.

There are two things to keep: the **DB** and the **signing key `secret.key`** (both in `/data`). If you lose `secret.key`,
logged-in sessions become invalid (API tokens are not affected, because they are stored as hashes in the DB).
Also keep the deception key ring `deception.key` (also in `/data`). If you lose it, the fake credentials and canary values inside decoys change, and values that an attacker already took are no longer detected ([Deception](Deception-en)).

Also keep the Gate policy signing key `gate-policy-signing.key` (also in `/data`; it is created on the first policy delivery). If you lose it, a Gate that has pinned the public key refuses the server until you give it the new public key ([Connecting sensors](Sensors-en), "Policy signing").

SQLite runs in WAL mode, so do not copy the files directly while it is running; use the online backup API instead.

```bash
C="docker compose -f deploy/compose.yaml"
$C exec -T tokiwa python -c "import sqlite3; s=sqlite3.connect('/data/tokiwa.db'); d=sqlite3.connect('/data/backup.db'); s.backup(d); d.close(); s.close()"
mkdir -p backups
$C cp tokiwa:/data/backup.db  "backups/tokiwa-$(date +%F).db"
$C cp tokiwa:/data/secret.key "backups/secret-$(date +%F).key"
$C cp tokiwa:/data/deception.key "backups/deception-$(date +%F).key"
$C cp tokiwa:/data/gate-policy-signing.key "backups/gate-policy-signing-$(date +%F).key"
$C exec -T tokiwa rm /data/backup.db
```

To restore, replace the files while the container is stopped.

```bash
$C stop tokiwa
$C cp backups/tokiwa-YYYY-MM-DD.db  tokiwa:/data/tokiwa.db
$C cp backups/secret-YYYY-MM-DD.key tokiwa:/data/secret.key
$C cp backups/deception-YYYY-MM-DD.key tokiwa:/data/deception.key
$C cp backups/gate-policy-signing-YYYY-MM-DD.key tokiwa:/data/gate-policy-signing.key
$C run --rm --entrypoint sh tokiwa -c 'rm -f /data/tokiwa.db-wal /data/tokiwa.db-shm'
$C start tokiwa
```

For PostgreSQL, use `pg_dump -Fc` / `pg_restore`, and save `secret.key`, `deception.key` and `gate-policy-signing.key` separately.

## Upgrading

```bash
git pull
make up                  # Rebuild and replace (the /data volume is kept)
```

The database carries a schema revision. When a newer schema is needed, the server **does not start** and says so:
`the database schema is at revision 0001, this TOKIWA needs 0002 ... run tokiwa db upgrade`. Then:

```bash
# take a backup first ("Backup and restore" above)
docker compose -f deploy/compose.yaml --env-file .env stop tokiwa
docker compose -f deploy/compose.yaml --env-file .env run --rm --no-deps tokiwa db upgrade
make up
```

- To migrate automatically at startup, set `TOKIWA_DATABASE__AUTO_UPGRADE=true` in `.env`.
- A database from before schema versioning (TOKIWA older than this release) is brought up to date automatically on the first start (no manual steps).
- **Downgrades are not possible**. To go back to an older TOKIWA, restore the backup taken before the migration (an older TOKIWA refuses a database a newer one migrated).

## Helper commands for development and operations (make)

| Command | Description |
|---|---|
| `make dev` | Start the API (:8788, auto-reload) and the UI (:5173) together |
| `make test` / `make lint` / `make build` | Tests / lint / UI build |
| `make up` / `make down` / `make logs` | Start / stop / logs for `deploy/compose.yaml` |
| `make lab` | Start the lab (`lab/compose.yaml`) |
| `make seed` | Load synthetic demo events into the local server (sends to localhost only) |
| `make docker` / `make docker-smoke` | Build the image / smoke test |
