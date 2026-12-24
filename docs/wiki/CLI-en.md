> 🌐 [日本語](CLI) · **English** · [中文](CLI-zh) · [Español](CLI-es)

# CLI reference

Everything is done with the `tokiwa` command. When running from source, use `uv run tokiwa ...` in the `backend/` directory;
in the Docker image, use `tokiwa ...` (or pass the subcommand name as the container argument).
Use `--help` to see the latest options for each command.

| Command | Description |
|---|---|
| `tokiwa version` | Show the version |
| `tokiwa serve` | Server (API, UI, ingest, background jobs) |
| `tokiwa user` | User management |
| `tokiwa token` | API tokens for sensors |
| `tokiwa gate` | Reverse-proxy sensor |
| `tokiwa agent` | Host sensor and log forwarding |
| `tokiwa intel` | Vulnerability feeds |
| `tokiwa sim` | Lab traffic simulator |
| `tokiwa eval` | Evaluation harness |
| `tokiwa data` | Delete / export the data of a given IP or session |
| `tokiwa backup` | Back up, verify and restore the SQLite DB and key files |

> ⚠️ Run commands that access the DB directly (`user`, `token`, `intel`, and so on) with the **same configuration** as the server (the same current directory,
> or the same `TOKIWA_DATABASE__URL`). The default DB path `./data/tokiwa.db` is a relative path.

## tokiwa serve

```bash
tokiwa serve [--host HOST] [--port 8788] [--reload] [--no-jobs]
```

| Option | Description |
|---|---|
| `--host` / `--port` | Listen address (defaults to the configured values; port 8788) |
| `--reload` | Restart automatically when the code changes (for development) |
| `--no-jobs` | Do not start periodic jobs (intel sync, expiry processing, and so on) |

The API docs are at `http://<server>:8788/api/docs`, and the health check is at `/api/v1/health`.
The API docs (`/api/docs`, `/api/openapi.json`) are public without authentication. With `TOKIWA_ENV=prod` (the Docker image
default) they are off by default; otherwise (for example the `dev` default of `uv run tokiwa serve`) they are on. Setting
`server.expose_docs` (environment variable `TOKIWA_SERVER__EXPOSE_DOCS`) to `true` / `false` takes precedence. The health check needs no
authentication, but it returns the version only to a signed-in user.

## tokiwa user create

```bash
tokiwa user create <username> [--role admin|analyst|viewer]
```

You are prompted for the password interactively (twice, with input hidden). The default role is `analyst`.
If a user with that name already exists, the command prints an error and exits with code 1. The creation is recorded in the audit log as `user.create` (actor `cli`).
It is also the recovery path when no admin is left (`--role admin`).

## tokiwa user reset-password

```bash
tokiwa user reset-password <username>
```

Prompts for a new password (twice, with input hidden) and sets it. All existing logins of that user end, and the audit log records `user.password_reset` (actor `cli`; the password is never recorded). Use it when the admin password is lost.

## tokiwa token create

```bash
tokiwa token create <name> [--scope ingest] [--scope gate] [--sensor-id ID ...] [--dataset PATTERN ...] \
                    [--allowed-cidr CIDR ...] [--expires-in-days N]
```

The default scope is `ingest` **only**. For a Gate token pass `--scope ingest --scope gate` explicitly (the `gate` scope can read the Gate policy, including decoy paths, canary values and the block list, so give it to Gates only). The token (`tkw_...`) is shown **only once**.
`--sensor-id` / `--dataset` (repeatable) bind the token to sensor ids and datasets ([Connecting sensors](Sensors-en)).
`--expires-in-days N` sets an expiry (default: never). An expired token gets 401.
`--allowed-cidr` (repeatable; `10.0.4.0/24`, `192.0.2.7` ...) restricts the client addresses the token may be used from; requests from elsewhere get 403. The client is the peer the server sees (the proxy, behind a reverse proxy); it is the `X-Forwarded-For` client only when `FORWARDED_ALLOW_IPS` trusts that proxy.

## tokiwa token list / revoke / rotate

```bash
tokiwa token list [--all]                                  # list (never shows secrets; --all includes revoked)
tokiwa token revoke <id|name>                              # revoke now
tokiwa token rotate <id|name> [--grace-hours 24] [--expires-in-days N]   # issue a new token (printed once on stdout)
```

`list` also shows the last accepted client address (`LAST_IP`) and the source restriction (`SOURCES`, `any` when none).

These work on the server host without an admin login (lost password, incident in progress). Each operation is recorded
in the audit log with actor `cli`. `rotate` issues a new token with the same name, scopes and binding and keeps the old
one valid for `--grace-hours` (default 24 hours; 0 revokes it now). The Gate re-reads its token file when it changes, so
writing the new token to the file switches over without a restart. If a name matches several active tokens, pass the id.

## tokiwa config show

```bash
tokiwa config show [--changed] [-s SECTION] [--db] [--json] [--check]
```

Prints the effective settings with their source (secrets shown as `<set>`). Details: [Configuration reference](Configuration-en).

```bash
tokiwa config check-env .env          # typos in .env and variables Compose does not pass to the server (exit 1 if any)
tokiwa config server-env [--write]    # the variables deploy/compose.yaml passes to the server (--write updates the file)
```

`deploy/compose.yaml` does not pass the whole `.env` to the server, only the variables it reads. A name outside that list never reaches the server and does not show up in its startup warnings either, so run `check-env` after editing `.env` ([Installation](Installation-en)).

## tokiwa db status / upgrade

```bash
tokiwa db status [--json]      # schema revision of the database and pending migrations (changes nothing)
tokiwa db upgrade              # run pending migrations (back up first)
```

The database carries a schema revision and the server refuses to start on an older one (back up, then `db upgrade`). A database from before schema versioning is brought up to date automatically at startup. A database migrated by a newer TOKIWA always refuses (no downgrades). `status` exits 0 (current / empty), 1 (pending / unversioned) or 2 (too new / missing parts). `tokiwa db revision -m "..."` is for developers (creates a migration script).

## tokiwa backup create / verify / restore

`tokiwa backup create --out DIR [--keys-only]` writes, into `DIR/tokiwa-backup-<UTC time>/`, the SQLite DB (via the online backup API, so it is consistent even while running; a single file with no `-wal`/`-shm`), `secret.key`, `deception.key`, `gate-policy-signing.key`, `gate-policy-signing-mldsa65.key` (hybrid signature, #244) and `llm.key` and `audit-subject.key` (#236: the key behind the subject hashes in the audit log of `tokiwa data purge|export`; exists after the first purge / export) if present, and `manifest.json` (creation time, version, schema revision, user count, and the SHA-256 of each file). After creating it, it checks `PRAGMA integrity_check` and that the user count is > 0; on failure it leaves no backup behind. `tokiwa backup verify BACKUP_DIR` only checks the manifest hashes, `integrity_check` and the user count, and changes nothing. `tokiwa backup restore BACKUP_DIR [--force] [--keys-only]` verifies first, then restores.

- **Secrets are included in plaintext** (the DB contains the JWT signing key, the Deception key ring, the Gate policy-signing key, and the password and API-token hashes). Files are created with mode 600 and directories with 700, and the CLI does not print their contents, but TOKIWA does not encrypt them. Encrypt the backup before it leaves the host. The manifest hashes are for detecting accidents (such as a truncated copy), not for detecting tampering.
- Restore **only after stopping the server**. It refuses without `--force` (exit code 2) when the target DB has users, or when `-shm`/`-wal` sit next to it (running or crashed). Even with `--force`, the DB and keys being replaced are kept as `*.before-restore-<time>`. Key files are fixed to mode 600. If the restored DB is an older revision, run `tokiwa db status` / `db upgrade`.
- With a PostgreSQL setup, no DB is taken, and `create` refuses unless you pass `--keys-only` (so a keys-only backup is not mistaken for a full one). Use `pg_dump` / `pg_restore` for the DB (`docs/deploy.md` §7). Restoring a SQLite backup into a PostgreSQL setup is also refused (`--keys-only` restores only the keys).
- Exit codes: 0 success / 1 error (such as a failed verification) / 2 refused (`--force` required, PostgreSQL, or the server seems to be running).

## tokiwa data purge / export / audit-lookup

```bash
tokiwa data purge  [--ip IP | --cidr 203.0.113.0/24] [--session ID] [--before 2026-11-01] [--yes]   # default: counts only (dry run)
tokiwa data export [--ip IP | --cidr CIDR] [--session ID] [--before ...] [--out subject.jsonl]
tokiwa data audit-lookup --ip IP | --cidr CIDR | --session ID     # was this subject purged / exported before?
```

Deletes or exports everything stored about a source IP (or a `--cidr` network), an actor session or a time range (data-subject access or deletion requests, customer data ingested by mistake). Selectors combine with AND (`--ip` and `--cidr` are alternatives). Covered (widened in #236):

- `events`, `actor_sessions`, `deception_trips`: rows are deleted.
- `alerts`: the row stays (incidents refer to it). When the source IP is the subject, `source_ip` becomes NULL and `details` is cleared. Matching `entities` entries are removed; the subject inside title, description, the LLM verdict (triage) and tags is replaced by `[purged]`.
- `incidents`: matching `source_ips` entries are removed; the subject inside title, summary, the LLM analysis and tags is replaced by `[purged]` (the row stays).
- Copilot conversations and messages: the subject inside the message text, tool results (`blocks`) and the conversation title is replaced by `[purged]`.
- Access log (`access_log`): the subject inside `filters` (values typed into a filter) and `target` is replaced. The log stores no viewer client address (only the user name), so there is nothing else of the subject in it.
- `llm_calls`: only the prompt and response text is cleared (cost records stay). Bodies also expire on their own after `retention.llm_calls_body_days` (default 7); the "short retention of bodies" item of #236 was already implemented.

Free text is matched by parsing each IP-looking token with `ipaddress`: IPv4-mapped and expanded IPv6 spellings are the same address, and `10.0.0.1` does not match `10.0.0.10` (a port as in `1.2.3.4:8080` is handled). A session id is an exact whole-token match. **Not found**: an IP written in another notation (hex, integer, octal, URL-encoded), an IPv6 zone id (the `%eth0` of `fe80::1%eth0` stays), anything inside base64 or compressed data. A `--before`-only run has no subject to look for, so these text tables are left alone (retention ages them out). A dry run prints counts per table and per field and changes nothing. `export` lists the same rows (for the text tables only the fields that contain the subject) as JSONL (one `{"table": ..., "row": {...}}` per line); an `--out` file gets mode 600.

**The audit log does not keep the subject in plaintext** (#236). `data.purge` / `data.export` entries (dry runs included; actor `cli`) hold only the kind of subject, the first 32 hex digits of `HMAC-SHA256(key, "<kind>:<canonical value>")`, and the counts. The key is `audit-subject.key` in the data directory (created with mode 600 on first use; separate from `secret.key`, so rotating the JWT key does not affect it; included in `tokiwa backup`). `tokiwa data audit-lookup` computes the same hash and lists the matching runs (time, action, counts). A CIDR is hashed as the exact string, so a run made with `--cidr` is not found by `--ip`. Without the key (lost, not restored from a backup) the entries can no longer be matched. Entries written in plaintext before #236 are not rewritten (the audit log is an integrity record); age them out with `retention.audit_days`. The `--out` path is not recorded either.

**Not covered**: events where the subject appears only as the destination (`dest_ip`) or in another event's body, `response_actions` (the record of blocks and who approved them), queued notifications (`notify_outbox`), the audit log, and backups. Display-time IP pseudonymisation is not implemented (to be decided in the P10 policy ADR).

## tokiwa retention run / status / vacuum

For checking and manually running the automatic deletion by retention period (`retention.*` in the [Configuration reference](Configuration-en)). `tokiwa retention run --dry-run` only shows how many rows would be deleted and changes nothing (`--pressure` also shows the result with the shorter retention used when disk space is tight). Without `--dry-run` it deletes right now, without the wait after startup (open incidents, proposed or active responses, evidence of Deception trips, and the audit log are not deleted; it is recorded in the audit log with actor `retention`). `tokiwa retention status` shows the free space and the result of the last run; `tokiwa retention vacuum --yes` returns SQLite space to the OS (it needs free space as large as the DB, and locks writes while it runs; without `--yes` it only checks). The first deletion of the periodic job is deferred so that it does not hit right after an update.

## tokiwa gate policy-key

Prints the server's policy signing **public key** (the value to pin on a Gate; run it on the server host / container; it creates the key if there is none). `--json` prints JSON.

```bash
tokiwa gate policy-key [--json] [--mldsa]
```

With `--mldsa` it also creates the ML-DSA-65 key for the hybrid signature (`gate-policy-signing-mldsa65.key`, mode 600) and prints `mldsa65:<fingerprint>` (without it, an existing key is printed and a missing one is not created).
Pin both on a Gate: `ed25519:<key>,mldsa65:<fingerprint>`. Where ML-DSA is unavailable it exits with an error (the Ed25519 key is printed first). The ML-DSA key must be backed up separately. See [Sensors](Sensors-en).

## tokiwa gate derive-key

`tokiwa gate derive-key` prints a new random key (64 hex digits) for `deception.gate_derive_key`. With `--fingerprint` it prints the fingerprint of the key configured in that process (the first 8 digits of an HMAC of the key; the key itself is not shown), so you can compare the server and each Gate (if they differ, the Gate does not serve decoys; [Deception](Deception-en)).

The same command makes the key for `gate.credential_ref_key` (telling the users behind one IP apart by their credential). Use **separate keys** for the two settings (the Gate refuses the same value) and give this one to the Gates only. `--fingerprint` looks at `deception.gate_derive_key` only; the fingerprint of `gate.credential_ref_key` is shown in `/__tokiwa/health` of each Gate.

## tokiwa gate spool status / purge

For checking and removing the Gate's disk spool (where events wait while the server is down; **plaintext**, events after masking). Run it as the same user as the Gate
(with Docker: `docker compose --profile gate exec gate tokiwa gate spool status`).

```bash
tokiwa gate spool status [--sensor-id ID] [--spool-dir DIR] [--json]
tokiwa gate spool purge  [--scope others|own|all] [--sensor-id ID] [--spool-dir DIR] [--yes]
```

- `status` is read-only and shows the number of segments, events waiting (lines), bytes, the oldest timestamp, permissions, owner, free disk space, and other `gate-spool-*` directories in the same place (other `sensor_id`s, leftovers of earlier runs). It **never prints event contents**.
- `purge` **deletes nothing until you add `--yes`**; it only lists what would go (dry run). The default `--scope others` covers leftovers only, `own` this Gate's own spool (stop the Gate first), `all` both.
  Only files named `spool-<10 digits>.jsonl` are removed, and the directory stays if anything else is in it. Deleted events never reached the server, so they cannot be restored.
- Location, permissions and decommissioning: `docs/gate.md` section 4 (encryption at rest is not implemented).

## tokiwa gate run

```bash
tokiwa gate run --upstream http://127.0.0.1:3000 [--listen 0.0.0.0:8080] [--server http://127.0.0.1:8788] \
  [--token-file PATH] [--trust-forwarded-for] ...
```

| Option | Default | Description |
|---|---|---|
| `--upstream` | Configured value | URL to forward requests to |
| `--listen` | `0.0.0.0:8080` | Listen `host:port` |
| `--server` | Configured value | TOKIWA server URL |
| `--token` / `--token-file` | — | API token (the environment variable `TOKIWA_GATE__INGEST_TOKEN` or a file is recommended; the file is re-read when it changes and after a 401) |
| `--sensor-id` | `gate-1` | Sensor ID recorded in events |
| `--capture-body-bytes` | 4096 | Number of leading body bytes to capture |
| `--trust-forwarded-for` | off | Take the source from `X-Forwarded-For` (only behind a trusted LB; list its addresses in `gate.trusted_proxies`) |
| `--policy-refresh` | 5 | Policy pull interval (seconds) |
| `--batch-size` / `--flush-interval` | 100 / 1.0 | Batching for sending |
| `--upstream-timeout` | 30 | Upstream read/write timeout (seconds) |
| `--max-queue` | 10000 | Cap on events waiting to be sent in memory. Beyond half of it they are moved to disk; beyond the cap the oldest are dropped first |
| `--spool-max-mb` / `--spool-dir` | 256 / `<data_dir>/gate-spool-<sensor-id>` | Cap (MiB; 0 = memory only) and location of the disk spool for events waiting to be sent |
| `--inflight-report-seconds` | 15 | Seconds after which a request whose response has not finished is reported once, before it ends (0 disables) |
| `--preserve-host` / `--rewrite-host` | preserve | Send the Host header as is, or rewrite it to the upstream's host |
| `--access-log` | off | uvicorn access log |
| `--log-level` | Configured value | Log level |

## tokiwa agent

```bash
tokiwa agent run  [--server-url URL] [--nginx PATH ...] [--caddy PATH ...] [--suricata PATH ...] [--zeek-dir PATH ...]
tokiwa agent once [--print] [--max-events 1000] ...
```

| Option | Description |
|---|---|
| `--server-url` | TOKIWA server URL |
| `--token` | API token (the environment variable `TOKIWA_AGENT__INGEST_TOKEN` is recommended) |
| `--sensor-id` | Sensor ID (defaults to the hostname) |
| `--interval` | Host sensor interval (seconds) |
| `--host-sensor / --no-host-sensor` | Collect listening ports and connections |
| `--connections / --no-connections` | Report new TCP connections |
| `--nginx` / `--caddy` / `--suricata` / `--zeek-dir` | Logs to ingest (can be specified multiple times) |
| `--from-beginning / --from-end` | Where to start reading logs (default: end) |
| `once --print` | Collect once and print the JSON without sending it (for checking that it works) |

## tokiwa intel

```bash
tokiwa intel sync [-s kev] [-s nvd]   # Run one sync (default: all enabled sources)
tokiwa intel status                   # Sync status per source
tokiwa intel show CVE-2021-44228 [--json]   # Show one merged entry (CVE / GHSA / JVNDB ID)
```

## tokiwa sim

```bash
tokiwa sim profiles
tokiwa sim run      [--profile mixed] [--target http://localhost:8080] [--sessions N] [--seed 1] \
                    [--time-scale 1.0] [--spread 60] [--max-requests 2000] [--max-rps 50] \
                    [--spoof-xff] [--record FILE.jsonl] [--loop] [--i-own-this-target]
tokiwa sim generate --out FILE.jsonl [--profile mixed] [--sessions N] [--seed 1] [--start ISO8601] [--spread 1800] [--no-canary] \
                    [--benign-ratio 0.9] [--credential-refs]
tokiwa sim ingest   [--server http://localhost:8788] [--token-file PATH] [--profile mixed] [--batch-size 200]
```

| Subcommand | Description |
|---|---|
| `profiles` | List the profiles |
| `run` | Actually send traffic to a lab target (the Gate) |
| `generate` | Generate a labeled dataset without using the network (the same seed gives an identical file) |
| `ingest` | Send synthetic events directly to the ingest API (no Gate needed) |

Specify `--profile` like `ai_agent`, `ai_agent,scanner`, `ai_agent=2,benign_browser=5`, `mixed`, or `ci` (the CI evaluation dataset: 30 sessions per AI holdout profile).
Setting `--time-scale` below 1 makes the run finish faster, but it changes the request rhythm and also affects the features used for the AI verdict.
`--benign-ratio r` (`generate`) keeps the attack sessions as they are and adds benign sessions so that benign makes up the share `r` of the whole (a value between 0 and 1; `0.99` means 99% benign, so 10 attack sessions come with 990 benign). The added benign sessions come from separate addresses in `100.64.0.0/10`.
`--credential-refs` (`generate`) adds the credential reference label, as a Gate with `gate.credential_ref_key` does. Replay two datasets with the same `seed`, with and without it, to see what telling the users behind one IP apart changes.

## tokiwa eval

```bash
tokiwa eval run --dataset FILE.jsonl [--llm mock|live] [--budget-usd N] [--out DIR] \
                [--compare PREV] [--fail-on-regression] [--allow-mismatch] [--speed 0] [--json]
tokiwa eval compare <current> <previous> [--fail-on-regression] [--allow-mismatch]
tokiwa eval import-artex <source> --out FILE.jsonl [--host HOST] [--session LABEL] [--source-ip IP] \
                         [--since T] [--until T] [--split-gap-minutes N]
tokiwa eval info FILE.jsonl
tokiwa eval sweep --param KNOB [--value V ...] | --all  [--set KNOB=V ...] [--sessions 30] [--seed 7] [--out DIR]
tokiwa eval check-tolerances RUN_DIR [--print-measured]
tokiwa eval multiseed [--profile ci] [--seeds 7,8,9|7-11] [--benign-ratio R] [--jobs N] [--out DIR]
tokiwa eval sweep-ratio [--ratio R ...] [--attack-mix name=count,...] [--seed 7] [--out DIR]
tokiwa eval ablate --dataset FILE.jsonl [--variant NAME ...] [--list] [--jobs N] [--out DIR]
```

| Option | Description |
|---|---|
| `--llm` | `mock` (free, offline, default) or `live` (the configured provider; **incurs cost**) |
| `--budget-usd` | **Required** with `--llm live`. Cost cap for this run |
| `--max-sessions` | Upper limit on the number of sessions to replay (thinned out stratified by profile; 0 = unlimited). Default: unlimited with mock, 60 with `--llm live` |
| `multiseed` | Run the same mix with several seeds and write the mean ± SD (sample SD) of the main metrics, plus the pooled x / n with a 95% interval, to `seeds.md` (with the number of seeds) |
| `sweep-ratio` | Keep the attack sessions fixed and raise the benign share to 0.5 / 0.9 / 0.95 …, then report precision and recall (`ratio-sweep.md`) |
| `ablate` | Remove the UA- and header-derived features one at a time, replay, and report each one's contribution to the AI verdict (`ablation.md`). `--list` shows the variants |
| `--out` | Output directory (default `eval/runs/<UTC time>`) |
| `--compare` / `--fail-on-regression` | Compare with a previous run / exit with code 1 if results got worse. If the two runs differ in their conditions (dataset sha256, LLM provider, enabled detectors, number of Sigma rules loaded, thresholds, batching), they are "not comparable" and the exit code is 3 |
| `--allow-mismatch` | Compare and judge regressions even when the conditions differ (the differences are shown as a warning) |
| `--speed` | 0 = as fast as possible, 1 = real time, 10 = 10× speed |
| `--enable-detector` / `--disable-detector` | Force a detector on / off |
| `--keep-work` | Keep the temporary DB used for the evaluation |
| `import-artex --since` / `--until` | Import only ARTEX records in this time window (unix seconds or ISO 8601; UTC if no offset) |
| `import-artex --split-gap-minutes` | Per host, start a new session (with its own source IP) wherever the recording pauses for N minutes or more. No splitting by default |
| `--drain-timeout` | Seconds to wait for queued triage after the replay (default 600 mock / 900 live) |
| `sweep` | Sensitivity of AI attribution to one behaviour of `ai_agent` at a time (`parallelism`, `think_median`, `browser_ua`, `spec_rate`, `nl_rate`, `nl_vocab`, `canary_rate`, `mutate`, `discovery`, `idor`; `--set` adds fixed knobs to every point). See [Lab and Evaluation](Lab-and-Evaluation-en) |
| `check-tolerances` | Compare a run of the CI dataset (`--profile ci`) with the per-profile tolerances and the campaign medium+ detection floors (exit 1 on a violation) |
