> 🌐 [日本語](Troubleshooting) · **English** · [中文](Troubleshooting-zh) · [Español](Troubleshooting-es)

# Troubleshooting

## Startup and login

**Opening it in a browser gives a 404 / only the API is visible**
The UI has not been built, or where to serve it from is not configured. After `cd frontend && npm run build`,
start the server with `TOKIWA_SERVER__STATIC_DIR=../frontend/dist`. During development, `make dev` (UI on :5173) also works.
In the Docker image, check that you haven't overridden `TOKIWA_SERVER__STATIC_DIR` (default `/app/frontend/dist`).

**The login screen appears instead of the admin setup screen on first start**
The first-time admin setup screen (/setup) is shown only until that server has been set up once (after that, it does not come back even if every user is deleted). Check the state first.

```bash
curl -s http://localhost:8788/api/v1/auth/status
```

- `{"setup_required":false,...}` → the database already has a user (data from an earlier setup is still there).
  Log in with that account, wipe it with "I want to reset everything" below, or create another admin as described above.
- `{"setup_required":true,...}` → reopen `http://localhost:8788/` in the browser. Older versions of the UI stayed on the login screen
  when `/login` was opened directly, even when setup was needed (it now redirects to /setup).
- No connection → the server is not running (`cd backend && uv run tokiwa serve`). Older versions of the UI also showed the login screen
  when the API was unreachable (it now shows "Cannot reach the server").

**The setup screen says "missing or wrong setup code"**
Creating the first admin needs the single-use code that the server writes at startup to its log and to `data/setup-code` (`/data/setup-code` in Docker).
Open the URL in the `TOKIWA is not set up yet ...` log line, or type the file's content into the **Setup code** field. If the file is missing, a setup attempt creates a new one and logs it.
On a host nobody else can reach, you can turn it off with `TOKIWA_AUTH__SETUP_CODE_REQUIRED=false` ([Configuration reference](Configuration-en)).

**No admin is left (startup log says "no user has the admin role")**
With the same configuration as the server, run `uv run tokiwa user create <name> --role admin` (in Docker: `docker compose ... exec tokiwa tokiwa user create ...`).

**Login says "too many failed attempts" (429)**
After 5 failures for the same user name and source IP (`auth.login_max_failures`), or 30 from the same source IP (`auth.login_max_failures_per_ip`), logins are refused until old failures leave the 15-minute window (`auth.login_lockout_minutes`), even with the right password.
Wait, or log in from another machine (source IP). Failures and successes are kept in the audit log (**Settings → System**) as `auth.login.failure` / `auth.login.success` (with the source IP; passwords are never recorded).

**I forgot the admin password**
With the same configuration as the server, run `uv run tokiwa user reset-password <username>` and set a new password (in Docker: `docker compose ... exec tokiwa tokiwa user reset-password <username>`).
Existing logins of that user end. If logins are being refused (429) after failed attempts, that lifts after about 15 minutes.

**I was logged out after a restart**
The signing key (`data/secret.key`) may have been lost. Check that the data directory is persisted.

**A setting I changed has no effect (the default is still used)**
Look for WARNING lines starting with `config:` in the startup log (they name unknown keys, misspelt environment variables and a missing config file).
`tokiwa config show --changed` shows the effective values and where they came from (environment / config file / default) ([Configuration reference](Configuration-en)).
If you mount `tokiwa.yaml` in Docker and it says `config: ...: is a directory`, the path of the file on the host is wrong.

## Sensors and ingest

**Events don't arrive even though traffic goes through the Gate**
1. Check the Gate's logs for 401 / 403 errors on ingest (wrong token, missing scope, revoked token).
   The token needs both the `ingest` and `gate` scopes.
2. Check that `--server` is a URL that reaches the TOKIWA server.
3. Run `curl http://127.0.0.1:8080/__tokiwa/health` on the host running the Gate to see send statistics
   (sent, dropped, and so on).

**A token created with `tokiwa token create` is rejected as "invalid token"**
The command and the server may be looking at different DBs. The default DB path (`./data/tokiwa.db`) is relative, so
run the command in the same directory as the server (`backend/`) with the same environment variables. With Docker, use
`docker compose ... exec tokiwa tokiwa token create ...`.

**Ingest gets 403 "API token is not allowed from this address"**
The token has a source restriction (`--allowed-cidr`) and the request's client address is outside it. Behind a reverse proxy the client the server sees is the proxy: add the proxy's address, or let `FORWARDED_ALLOW_IPS` trust the proxy so the `X-Forwarded-For` client is checked. The last accepted address is `LAST_IP` in `tokiwa token list` (UI: **Settings → API tokens**).

**Alert "Ingest token '…' started sending …" (`sensor.token_anomaly`)**
An ingest token sent an unusual volume, a dataset it never sent before or a new sensor id. A stolen token can write events with any source IP (and get an innocent address blocked), so check the sensor that holds it and rotate it with `tokiwa token rotate` if you cannot explain it. An agent sending its backlog right after a restart also counts as a "volume spike". Binding the token with `--sensor-id` / `--dataset` / `--allowed-cidr` stops such events from being accepted at all.

**Alert "… has not been heard from for N min" (`system.sensor_silent`)**
An `ingest` / `gate` token that has been used before has not been used for longer than `selfmon.silence_minutes` (default 15 minutes). Either the agent or Gate holding that token has stopped, the path to the server is cut, or it was replaced by another token. The token name is in the alert text, and the last source address is in `details.last_used_ip` (and `LAST_IP` of `tokiwa token list`). If you stopped the sensor on purpose, revoke the token or put it in `selfmon.silence_exclude`. Typical false alarms: right after the server was down for a long time (nothing is checked until 3 minutes after startup), a token shared by several sensors (it counts as "alive" while even one runs, so the check misses the others), and an old agent that cannot send heartbeats (not upgraded to a TOKIWA that can; on a quiet site with only logs it looks silent).

**Alert "LLM budget at …" (`system.llm_budget`) or "Triage backlog …" (`system.triage_backlog`)**
The cost over the last 24 hours has passed 50 / 80 / 100 % of `llm.daily_budget_usd` (at 100 % LLM calls are refused and triage falls back to rule-based decisions; detection does not stop), or alerts waiting to be judged are piling up. Check the cost on the LLM screen, `triage.min_severity_for_llm` and any surge in alerts. `system.llm_audit_gap` means that the audit rows of calls could not be written to the DB (so the budget figure is lower than the real one); check `/api/v1/health/ready` and the free space of the DB. These alerts are notified whatever the notification channel's minimum severity (`notify.system_alerts_ignore_min_severity`, default true). The thresholds and so on are in `selfmon.*` ([Configuration reference](Configuration-en)).

**Alert "Deception is off: …" (`system.deception_config`)**
The server's `deception.gate_derive_key` (or `deception.gate_derive_old_keys`) is set but cannot be used (not hex, shorter than 16 bytes). Until it is fixed the Gate gets no decoys and no AI canary. Replace it with a key made by `tokiwa gate derive-key`, or unset it ([Deception](Deception-en)). Once it works the alert re-arms at the next check (every 60 seconds). With `TOKIWA_STRICT_CONFIG=1` the server does not start in this state.

**Prometheus gets 401 / 403 from `/api/v1/metrics`**
It needs a **token with the `metrics` scope** created by an administrator (`tokiwa token create prometheus --scope metrics`, or **Settings → API tokens** in the UI). A login JWT or a token with the `ingest` / `read` scope cannot read it (401 / 403). `metrics_path` is `/api/v1/metrics`, and the token is passed as `Authorization: Bearer`.

**All traffic appears to come from the same IP (the load balancer's IP)**
If the Gate is behind a load balancer, set `--trust-forwarded-for` (`TOKIWA_GATE__TRUST_FORWARDED_FOR=true`). List the LB addresses in `gate.trusted_proxies` (`TOKIWA_GATE__TRUSTED_PROXIES='["10.0.0.0/8"]'`). Otherwise a client that reaches the Gate directly can also claim a source IP.
Use it **only behind a trusted load balancer**. In any other environment, the source IP can be spoofed.

**WebSocket stopped working**
Gate v0.1 does not support WebSocket (it returns 501). Route WebSocket paths so that they bypass the Gate.

**No Sigma rule ever raises an alert**
Look for an ERROR `sigma rule dir ... not found` or `sigma: no valid rule file` in the startup log. The signed-in UI calls `/api/v1/health` every 30 seconds, so look at that response in the browser's developer tools (Network tab); with curl, send the `access_token` from `/api/v1/auth/login` as `Authorization: Bearer`. If `checks.sigma.status` is `degraded`, the rule directory is missing or no valid rule could be read (admins also see the paths that were tried). Set `detection.sigma_rule_dirs` (`TOKIWA_DETECTION__SIGMA_RULE_DIRS`) to an absolute path. Without signing in, `/health` always returns `{"status": "ok"}`, so that monitors and attackers do not see internal state.

## Response

**I approved an action, but nothing is blocked**
- By default, the Gate pulls its policy every 5 seconds. Wait a moment, then check again.
- Check whether the response action's status is `failed`. If it overlaps a protected range (`response.protected_cidrs`) or the server's own IP,
  it fails during the re-validation right before execution.
- Check that the blocked IP matches the source IP the Gate sees (if the Gate is behind a load balancer, see the item above).

**Something is detected but no response is proposed**
When every evidence event is low-trust (`ingest.trust=low`: `gate.*` / `deception.*` from a token without the gate scope), rule, LLM and policy proposals are not created (audit #40: an ordinary ingest token can write any source IP). The audit log records `response.propose_dropped_low_trust`. Give the Gate a token with `--scope ingest --scope gate`. A person can still propose an action; it is never auto-approved.

**Approval-request notifications do not reach Slack or the like**
Even when the channel returns 429, a timeout or 5xx, approval requests are kept in the outbox and resent (for up to `notify.outbox_give_up_hours` = 24 hours). An administrator can check the notifications being resent (`pending`) and the ones given up on (`failed`), with their channel and last error, through the API `GET /api/v1/notify/outbox`. If `last_error` of a `failed` one is `HTTP 404` / `HTTP 401`, fix the channel's URL or token (resending cannot fix it). `destination refused` means the destination restrictions (`notify.allowed_hosts` / `notify.block_private_destinations`) were hit. Proposals awaiting approval appear on the UI's "Response" page even if the notification does not arrive. Approval requests of the same campaign are combined into one message for `notify.proposal_group_seconds`.

**There are too many response actions awaiting approval**
Proposals of the same type for the same target are merged into one, but they are still created per source. Raise the minimum severity sent to the LLM
(`triage.min_severity_for_llm`), or reject proposals that are clearly unnecessary. You can disable detectors that produce many false positives
under **Rules → Detectors**.

## LLM

**The LLM isn't being used (you get mock responses)**
Check the provider and whether it is available in "Current status" under **LLM → Settings**. With `auto`, the provider becomes `mock` if there is no Anthropic API key.
Check that you set `ANTHROPIC_API_KEY` before starting the server, or that you entered a key in the UI, and run the **Connection test**.
If "Current status" says it is running on mock, or the test result shows `mock`, a 0–1 ms latency and $0 cost, the provider is set to `mock`. Switch it to `auto` or `Anthropic` and save.

**The copilot fails with "400 … too many optional parameters"**
This is Anthropic rejecting strict tool definitions (at most 24 optional parameters per request). Current versions automatically send the tools without strict when the limit would be exceeded (tool inputs are still validated server-side). Update if you run an older version.

**LLM triage stopped partway through**
You may have used up the daily budget (`llm.daily_budget_usd`, default $5). For the rest of that day, TOKIWA switches to rule-based verdicts.
Check **LLM → Usage**.

**The LLM refused to respond (refusal)**
Refusals by the model's safety features are treated as normal behavior. That alert falls back to rule-based verdicts.
You can check the status in **LLM → Call log**.

## Vulnerability intelligence

**Syncing fails**
The environment running TOKIWA needs outbound connections to each service (NVD, CISA, FIRST, OSV, JVN, GitHub, and so on).
Without an API key, NVD's rate limits are stricter, and GitHub is also more reliable with a token.
JVN may not be retrievable because of a revamp on the provider side (not yet verified).

## Docker

**`PermissionError: /data/...` or "/data is not writable"**
The container runs as uid 10001. If you use a bind mount, change the ownership of the host directory with
`sudo chown -R 10001:10001 <dir>` (named volumes get the correct ownership automatically).

**The container becomes `unhealthy`**
Check the cause with `docker inspect --format '{{json .State.Health}}' <container>`. For roles without HTTP (agent / sim), set
`TOKIWA_HEALTHCHECK_URL=none`; for the Gate, set it to `http://127.0.0.1:8080/__tokiwa/health`.

**Real-time updates stop behind a reverse proxy**
Turn off buffering for SSE (`/api/v1/stream`) and set a long read timeout (see the nginx example in [Installation & operations](Installation-en)).

## Data

**I want to reset everything (start over)**
⚠️ This deletes all events, alerts, users, API tokens and the signing key. Sensors need new tokens afterwards.

```bash
# Running from source: stop the server first
rm -rf backend/data            # or wherever TOKIWA_SERVER__DATA_DIR / TOKIWA_DATABASE__URL point

# Docker Compose (deploy/compose.yaml): -v also deletes the volumes (tokiwa-data, postgres-data)
docker compose -f deploy/compose.yaml down -v && make up

# Lab (lab/compose.yaml): the lab tokens are recreated too
docker compose -f lab/compose.yaml down -v && docker compose -f lab/compose.yaml up --build -d
```

With an external PostgreSQL, drop and recreate the database. After the restart the UI opens on the setup screen.
Old login data left in the browser becomes invalid because the signing key changes (clear the site data if you like).

**Old data disappeared / I am worried it is about to**
Data past its retention period (`retention.*`) is deleted automatically by default. For 60 minutes after startup (`retention.initial_delay_minutes`) nothing is deleted, and the number of rows scheduled for deletion is written to the startup log as a WARNING. To check beforehand, run `tokiwa retention run --dry-run`; to stop it, set `retention.enabled=false`; to keep data longer, raise `retention.events_days` and the like (0 = unlimited). Evidence such as open incidents, and the audit log, are not deleted. For details, see "13. Sizing and retention" in the [Deployment and operations guide](https://github.com/JUCK-Kurohasu/TOKIWA/blob/main/docs/deploy.md).

**The disk is nearly full / the DB is large**
Check the free space with `GET /api/v1/health/ready` (login required) and `tokiwa retention status`. When free space drops below 5 %, new events are stored without the raw body and headers (tag `storage_degraded`), and below 10 % the purge switches to the shorter retention. SQLite does not shrink its file when you delete, so run `tokiwa retention vacuum --yes` when you can stop it. With PostgreSQL, set `retention.max_db_mb` and give the space back with `VACUUM FULL` / `pg_repack`.

**The Gate / agent log shows HTTP 503 or 429 (`Retry-After`)**
503 appears when the DB cannot be written (disk full, waiting on a lock, a dropped connection), and 429 when you have set `server.ingest_events_per_second` / `ingest_bytes_per_second` and exceeded it. The sender keeps the events, waits for the `Retry-After` time (up to 300 seconds) and resends. If 503 continues, check "The disk is nearly full" above.

**I get errors after upgrading**
v0.1 has no automatic schema migration. Check the release notes and `HANDOFF.md` for schema changes and,
if necessary, restore from a backup.


## Startup stops with "the database schema is at revision …"

The database's schema revision does not match this TOKIWA (audit #162). The message tells which case:

- **`this TOKIWA needs …`** (the database is older): take a backup, run `tokiwa db upgrade`, then start (with Docker: `docker compose -f deploy/compose.yaml --env-file .env run --rm --no-deps tokiwa db upgrade`). To migrate at startup instead, set `TOKIWA_DATABASE__AUTO_UPGRADE=true`.
- **`which this TOKIWA does not know`** (the database is newer): an older TOKIWA is opening a database a newer one migrated. Run the newer version, or restore the backup taken before the migration (no downgrades).
- **`missing parts of the schema`**: tables, columns or indexes are missing — a hand-edited database or a migration bug. Restore a backup and report it in an Issue.

`tokiwa db status` (changes nothing) shows the current revision and pending migrations.

## Startup stops with "database ... has no users"

TOKIWA refuses to start when it is installed (`<data_dir>/installed` exists) but the database is empty (audit #160). Typical causes: a `tokiwa.db`
restored without its `-wal` file, a misspelt `TOKIWA_DATABASE__URL`, or a relative path resolved from another working directory. Check the resolved
`data_dir=` and `database=` paths in the startup log and point TOKIWA at the right database. Set `TOKIWA_ALLOW_EMPTY_DB=1` only to start empty on purpose.

---

If this doesn't solve your problem, let us know in an [Issue](https://github.com/JUCK-Kurohasu/TOKIWA/issues), including the commands you ran, logs (**with secrets redacted**), and your environment.
