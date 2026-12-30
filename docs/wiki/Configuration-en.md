> 🌐 [日本語](Configuration) · **English** · [中文](Configuration-zh) · [Español](Configuration-es)

# Configuration reference

## How to pass settings, and precedence

Items higher in the list take precedence.

1. **Environment variables** `TOKIWA_*` (nesting levels are joined with `__`; for example, `TOKIWA_LLM__DAILY_BUDGET_USD=10` → `llm.daily_budget_usd`)
2. **YAML file**: the path given in `TOKIWA_CONFIG` (default: `tokiwa.yaml` in the current directory, optional. A file named in `TOKIWA_CONFIG` that is missing or a directory is logged as a WARNING at startup. `TOKIWA_CONFIG=` (empty) reads no YAML file)
3. **Defaults** (`backend/src/tokiwa/config.py`)

In addition, the following two can be **overridden at runtime from the Web UI**, and those values are stored in the DB.

- LLM settings (**LLM → Settings**): provider, models, budget, output language, API key, and so on
- Enabling / disabling detectors (**Rules → Detectors**)

**A value saved in the UI takes precedence over the environment and YAML for that field** (the DB value wins). It survives restarts
and database restores. At startup the names of LLM fields that differ from the static configuration are logged as a WARNING
(values are not logged). Under LLM → Settings, "Overrides saved here" shows which fields come from the DB, and
**Reset all overrides** (`DELETE /api/v1/llm/config`, admin only, audited) goes back to the static configuration. To pin the LLM
settings from the environment / YAML (e.g. to force `TOKIWA_LLM__PROVIDER=mock` so that nothing is ever sent to an external LLM), set
`TOKIWA_LLM__ALLOW_UI_OVERRIDE=false` (`llm.allow_ui_override`, default true). DB overrides are then ignored and changes from the UI
(`PUT /api/v1/llm/config`) return 409. This setting itself cannot be changed from the UI.

With Docker Compose (`deploy/compose.yaml`), only **the variables the server reads** go from `.env` to the server container (not the whole `.env`: the server does not get the PostgreSQL superuser password or the Gate's token). Put anything else it should get into `server.env`. `tokiwa config check-env .env` reports typos and variables the server would not get ([Installation](Installation-en)). When you run `tokiwa serve` directly on your machine,
`.env` is not loaded automatically.

### Things to watch when writing settings

- **Write lists and dictionaries as JSON**: `TOKIWA_DETECTION__DISABLED_DETECTORS='["web.scanner_ua"]'`
- **Do not set a value to empty** (what an empty string means differs per setting). An empty `TOKIWA_SERVER__SECRET_KEY=` is treated as unset, so the generated key in `data_dir/secret.key` is used. A key you set must have at least 32 characters; a shorter one stops the server from starting.
- We recommend passing secrets (API keys, passwords) in environment variables rather than in YAML.

### Checking the configuration (typos, effective values)

A misspelt setting is ignored and that setting keeps its default. So that you notice, the following are logged as a **WARNING** at
startup (names and paths only, never values):

- Unknown keys in the YAML file (`llm.providr` → `did you mean llm.provider?`; keys are case-sensitive)
- `TOKIWA_*` environment variables that name no setting (`TOKIWA_LLM__PROVIDR`, or `TOKIWA_LLM_PROVIDER` with one underscore instead of two)
- A file named in `TOKIWA_CONFIG` that does not exist or is a directory (a Docker bind mount creates a directory when the source file is missing)

With `TOKIWA_STRICT_CONFIG=1` the server refuses to start when any of these is found. With `TOKIWA_ENV=prod` (the Docker image default), problems with the config file itself (unknown YAML keys, a `TOKIWA_CONFIG` file that is missing or is a directory) alone refuse startup by default (`TOKIWA_STRICT_CONFIG=0` brings that back to a warning only). Problems with `TOKIWA_*` environment variables stay warnings, because CI and Kubernetes Services also add such variables automatically. With `dev` / `test` the default is a warning only. Variables used by
Compose, the healthcheck and the lab scripts rather than by the settings (`TOKIWA_BIND`, `TOKIWA_HEALTHCHECK_URL`, ...) and e-mail
password variables are not reported. The `tokiwa serve` startup log also has one INFO line with the config file that was read,
`data_dir`, the database (password masked) and the LLM provider.

`tokiwa config show` prints the effective values and where each came from (`env` / `file` / `default`, and `ui` for values saved in
the UI with `--db`). Secrets are shown as `<set>`; passwords and queries in URLs and the path of webhook URLs are hidden.

```bash
tokiwa config show                       # every setting and its source
tokiwa config show --changed -s llm      # only llm.* values changed from the default
tokiwa config show --db                  # include LLM overrides saved in the UI (ui)
tokiwa config show --check               # exit code 1 if problems are found (pre-deploy check)
docker compose -f deploy/compose.yaml exec tokiwa tokiwa config show
```

### YAML example

```yaml
# tokiwa.yaml
server:
  base_url: https://tokiwa.example.internal
llm:
  daily_budget_usd: 10
  output_language: ja
triage:
  min_severity_for_llm: high
response:
  protected_cidrs: ["127.0.0.0/8", "::1/128", "10.0.0.0/24"]
  default_ttl_minutes: 30
deception:
  labyrinth_enabled: true
```

## Main settings

### General, server, DB

| Key | Default | Description |
|---|---|---|
| `env` | `dev` | `dev` / `prod` / `test` (environment variable `TOKIWA_ENV`; the Docker image uses `prod`). With `prod`, the API docs are off by default and problems with the config file refuse startup |
| `log_level` | `INFO` | Log level |
| `server.host` / `server.port` | `0.0.0.0` / `8788` | Listen address |
| `server.base_url` | `http://localhost:8788` | URL that users open (used for links in notifications and so on) |
| `server.cors_origins` | `["http://localhost:5173"]` | Only when the UI is served from a different origin. No cookies are used, so the credentials mode is off (the JWT goes in the Authorization header; #232) |
| `server.static_dir` | None | Built UI (`frontend/dist`). When set, it is served at `/` |
| `server.data_dir` | `./data` | Where data is stored (signing key, and so on) |
| `server.secret_key` | Auto-generated | Signing key for logins (JWT), at least 32 characters. If unset or empty, it is generated and saved to `data_dir/secret.key` (mode 0600). It is not used to encrypt LLM API keys entered in the UI (they have their own `data_dir/llm.key` since 2026-12-09), so rotating it does not require entering them again |
| `server.token_ttl_minutes` | 720 | Login lifetime |
| `auth.setup_code_required` | `true` | First-run setup (creating the first admin) requires the single-use code printed in the startup log and saved to `data_dir/setup-code` |
| `server.max_body_bytes` | 1048576 (1 MiB) | Request body limit; larger bodies get 413. Applies to every API except ingest |
| `server.security_headers` | `true` | Add CSP, `X-Frame-Options: DENY`, `nosniff` and `Referrer-Policy: no-referrer` to every response. Set `false` only if a proxy sets its own policy or a customised UI does not fit the CSP |
| `server.expose_docs` | automatic | Whether to serve the API docs (`/api/docs`, `/api/openapi.json`) without authentication. If unset, they are not served when `env=prod` and are served otherwise. Writing `true` / `false` takes precedence |
| `server.max_ingest_body_bytes` | 33554432 (32 MiB) | Body limit for `/api/v1/ingest/`. A batch above it gets 413 and the Gate / agent **drops** that batch; raise it together with a larger `batch_size` |
| `server.ingest_events_per_second` / `server.ingest_bytes_per_second` | 0 / 0 (unlimited) | Ingest cap **per token** (events/second, bytes/second; token bucket, per worker). Above it: 429 + `Retry-After`. Off by default (because agents / Gates recovering from an outage send their buffer all at once). Even if one batch exceeds the burst, it is accepted into deficit and the sender is made to wait out the repayment time (#231) |
| `server.ingest_burst_seconds` | 10 | Size of the bucket above (rate × seconds) |
| `server.ingest_retry_after_seconds` | 30 | `Retry-After` (seconds) of the 503 that ingest returns when the DB cannot be written. The Gate reads the `Retry-After` of a 429 / 503 (up to 300 seconds) and waits (#171) |
| `auth.login_max_failures` | 5 | After this many failed logins for the same user name + source IP, further attempts are refused for a while (429). 0 disables |
| `auth.login_max_failures_per_ip` | 30 | Limit on failures from one source IP across all user names (password spraying). 0 disables |
| `auth.login_lockout_minutes` | 15 | Window (minutes) for both limits above; the lock lifts when old failures leave the window |
| `auth.password_hash_concurrency` | 4 | Password hashes (scrypt) computed at the same time |
| `database.url` | `sqlite+aiosqlite:///./data/tokiwa.db` | For PostgreSQL: `postgresql+asyncpg://user:pass@host/db` |
| `database.auto_upgrade` | false | Run pending schema migrations at startup (by default the server stops and waits for `tokiwa db upgrade`, so you take a backup first). A database from before schema versioning is upgraded automatically regardless |

### LLM (`llm.*`)

See [LLM setup & cost](LLM-en). Main items: `provider`, `anthropic_api_key` (or the environment variable `ANTHROPIC_API_KEY`),
`openai_base_url` / `openai_api_key`, `model_fast` / `model_deep`, `daily_budget_usd`, `output_language`, `redaction.*`.

### Detection (`detection.*`)

| Key | Default | Description |
|---|---|---|
| `disabled_detectors` | `[]` | IDs of detectors to disable |
| `sigma_rule_dirs` | resolved from the package location (`<repo>/rules/sigma` in a source checkout, `/app/rules/sigma` in the Docker image) | Where Sigma rules are stored. Does not depend on the working directory. A directory that does not exist is logged as an ERROR at startup. Relative paths are looked up in the working directory, then in `backend/` |
| `dedup_window_seconds` | 300 | Time window for merging identical alerts (a sliding window from the last hit) |
| `dedup_max_merge_seconds` | 86400 | Once this many seconds (one day by default) have passed since the first sighting, the same fingerprint becomes a new alert (0 = no limit). The new alert is re-triaged (one LLM call for medium and above) and notified again. Thinning the daily re-notification of an attack that keeps going is the notification side's job (a known effect) |
| `web.fingerprint_split` | none | Set to `severity` / `signature` to split web signature alerts by the severity of the heaviest hit / by signature (reconnaissance and attack become separate alerts; there will be more alerts) |
| `llm_app_paths` | `/api/chat`, `/v1/chat/completions`, `/chat` | HTTP paths monitored for prompt injection |
| `session_idle_timeout_seconds` | 1800 | After this long without access, activity is treated as a new session |
| `campaigns_enabled` / `campaign_prefix_v4` / `campaign_prefix_v6` | true / 24 / 64 | Group traffic from the same prefix to the same host by the same kind of client into one campaign (ADR-0008). Used for web alert dedupe, incident correlation and proposal aggregation, never for AI scoring |
| `asn_csv_files` / `asn_attribution` | unset / empty | ASN display (issue #250). The paths of the IP-to-ASN CSV files you placed (IP2Location LITE ASN format) and the credit line the UI shows next to the data. TOKIWA neither bundles nor downloads ASN data; the data's licence is your responsibility. If a file cannot be read, startup continues, an ERROR is logged and the ASN stays empty. The ASN is display only: never used for correlation, merging incidents or as a basis for a response |
| `prefix_rotation_enabled` / `prefix_rotation_window_seconds` / `prefix_rotation_min_addresses` | true / 600 / 16 | When this many or more different addresses of the same IPv6 /64 appear within the window, it is treated as address rotation (a sign of automation) and the detection `net.prefix_rotation` fires (low, medium at 4x when enforced; the default is observation mode, info, see the next row). It can false-positive on a /64 that holds many hosts (corporate LAN, shared hosting), so raise the threshold or add it to an allowlist. The event's `source.ip_prefix` (IPv4 /24, IPv6 /64) is set on the server side and any value from the sender is discarded |
| `prefix_rotation_observe_only` | true | Observation mode. The thresholds are not measured, so by default every `net.prefix_rotation` alert is info (opens no incident; no proposal and no LLM triage; the alert itself is kept). `details.severity_if_enforced` records low / medium as it would have been, and the tag `observe_only` is added. Set `false` (low / medium) once the numbers are known to fit |
| `ai_agent_threshold` | 0.7 | AI score threshold for classifying a session as an AI agent |
| `max_future_skew_seconds` | 120 | How far a sensor clock may run ahead. Events dated further in the future get the receive time instead, the tag `clock_skew` and the label `ingest.original_timestamp` (the original time); the audit entry `ingest.clock_skew` is written at most once per token every 10 minutes. Past timestamps (late or re-sent events) are kept |
| `sensor_clock_window_seconds` | 600 | The window over which the maximum of each sensor-and-dataset clock skew (event time − receive time) is taken. Used by `GET /api/v1/sensors/status` and the detection `sensor.clock_skew`. In memory, per worker, and empty after a restart |
| `sensor_clock_alert_enabled` | true | Whether to use the clock-skew detection `sensor.clock_skew` |
| `sensor_clock_alert_after_seconds` | 300 | Seconds from when the skew keeps exceeding `max_future_skew_seconds` until the alert is raised (the server's clock) |
| `sensor_clock_alert_behind` | true | Whether to also raise the behind direction (the clock is behind or delivery is delayed; the server cannot tell which) at low severity. The ahead direction is certain, so it is always raised |
| `token_monitor_enabled` / `token_monitor_window_seconds` | true / 300 | Per-ingest-token behaviour monitor (audit #40). Counts events, datasets and sensor ids per window and raises `sensor.token_anomaly` when a token behaves unlike itself (no source IP, so no response is proposed) |
| `token_monitor_warmup_windows` | 12 | Windows to observe before judging (learning only until then). State is in memory and relearnt after a restart |
| `token_monitor_spike_factor` / `token_monitor_min_events` | 10 / 1000 | A window with at least this many times the average and at least this many events is a "volume spike" (medium). An agent catching up after an outage also triggers it, so check the agent first. A first-time dataset (high for `gate.*` / `deception.*` from a token without the gate scope) and a first-time sensor id are reported as medium |
| `max_live_sessions` | 4096 | Maximum number of sessions kept in memory. When full, one-request low-score sessions are evicted first and sessions with AI, canary or decoy evidence last. Heavy eviction logs a WARNING (a flood of one-request clients can reset session features); raise the limit if it appears under normal load |
| `fp_suppress_hours` | 168 | When an alert is marked as a false positive, recurrences of the same finding (same rule, matched content, path and source IP) are suppressed for this long: they are added to the original alert's count, with no new alert, LLM triage or notification. A new signature or a higher severity still alerts as usual. 0 disables the automatic suppression. List and lift suppressions with the API `GET/POST /api/v1/alert-suppressions` |
| `allowlist_max_hours` | 720 | Longest allowlist declaring the source CIDR of an authorised vulnerability scan or load test (created by an admin through the API; a duration is required). Alerts under an allowlist are only recorded at info severity and are not triaged, notified, turned into incidents or response proposals |
| `web.*` | — | Thresholds for web rate-based detections (bursts of errors, login failures, floods, and so on) |
| `web.max_inspect_chars` / `web.inspect_tail_chars` / `web.max_params` / `web.max_headers` / `web.max_json_leaves` / `web.max_json_depth` / `web.max_multipart_parts` | 8192 / 4096 / 64 / 64 / 128 / 16 / 32 | Inspection limits of the web signature detections. Parameters, headers, JSON values and multipart parts past a count limit are not dropped but inspected together. A single value is inspected as its first `max_inspect_chars` characters plus its last `inspect_tail_chars` characters (all of it if it fits within the sum), and what lies between is not inspected (this prevents pushing the payload out by prepending ordinary text; `inspect_tail_chars=0` inspects the head only). Reaching a limit is recorded in the alert's `details.inspection_truncated` and the tag `inspection-truncated`; if what lies between looks like padding (one repeated character, empty dummy items), `web.inspection_evasion` (low) fires. CPU use grows with the inspected length (about 1 ms / KiB). Keep the Gate's `gate.capture_field_chars` / `gate.capture_tail_chars` at or above these values |
| `web.inspect_custom_headers` / `web.extra_framing_headers` | true / `[]` | Application-specific headers (X-Tenant-Id and the like) are also checked for SQLi, XSS, path traversal and command injection. Framing headers (Accept, Sec-*, If-*, trace context and so on) are skipped; add names to `extra_framing_headers` (a trailing `*` matches a prefix) to skip more. false restores the previous behaviour (only User-Agent, Referer, X-Forwarded-* and similar) |
| `web.max_decode_rounds` | 8 | Maximum number of URL / HTML / JS decoding passes per value (against nested encodings; decoding stops as soon as the value no longer changes) |
| `web.header_count_low` / `web.header_count_medium` | 40 / 64 | A request with more header lines than this raises `web.header_anomaly` at low / medium (padding a request with headers to push the ones detection needs out of the capture). Browsers send about 10 to 25 lines and each CDN or load balancer adds a few. Raise it if legitimate requests trigger it; 0 turns that level off |
| `web.api_signal_window_seconds` | 600 | How long (seconds) the weak API-attack detection (privilege-related field names) counts "the same client just showed another API attack shape" |
| `web.nosql_operators` / `web.nosql_credential_fields` / `web.nosql_generic_severity` | 25 operators / 18 password- and token-type names / low | Detection of NoSQL operator injection (`$ne`, `$regex`, `$where`, and so on). The operators recognised, the field names treated as credentials, and the severity when an operator appears alone (low / medium). Operators are also used in ordinary REST syntax, so alone they are low; combined with a credential field or a login-type path they become high / medium |
| `web.mass_assignment_fields` / `web.mass_assignment_severity` | 15 names such as role, isAdmin, permissions / low | Detection when the body or parameters of a POST / PUT / PATCH carry a "field that rewrites the caller's own privileges" (mass assignment). Only the field name is checked, so legitimate admin-screen operations can also trigger it; the default is low, and it rises to medium only when the same request shows another API attack sign (such as a NoSQL operator or prototype pollution) or the same client showed one just before. Remove the names your own API uses from the list |
| `web.graphql_max_batch` / `web.graphql_max_aliases` | 20 / 15 | Thresholds for GraphQL array batching (operations packed into one request) and for aliases given to the same field within one operation. Above them `web.graphql_abuse` fires (high if the operations include a login or similar, otherwise medium). It detects packing login attempts into one request to avoid rate limits. The defaults are estimates, not measurements, so adjust them to the batch sizes your own clients actually use |
| `web.redirect_params` / `web.redirect_trusted_hosts` | 24 names such as next, redirect_to, returnUrl, continue / `[]` | Parameter names examined for open redirect detection (`?next=//evil.example/` and the like) and hosts allowed as redirect targets. The same host as the request's Host is always allowed. If Host is rewritten by a reverse proxy, or SSO sends users back to another domain by design, add that domain to `redirect_trusted_hosts`. A bare `url=` is not covered by default (external URLs routinely appear in share dialogs and similar) |
| `web.host_allowed` | `[]` | Host names this application serves (exact match or a parent domain; e.g. `example.com` also covers `login.example.com`). When set, `web.host_header_poisoning` (password-reset poisoning and the like) fires if `Host` or `X-Forwarded-Host` has a value outside it. Even when empty, it fires when a request that reached the Gate directly (not through a trusted proxy) claims a name different from Host in `X-Forwarded-Host`. If the proxy in front is not listed in `gate.trusted_proxies`, every request through that proxy counts, so either configure it as a trusted proxy or list your own host names here |
| `web.bola_window_seconds` / `web.bola_min_ids` / `web.bola_min_ids_mixed` / `web.bola_denied_statuses` | 300 / 30 / 12 / [403, 404] | Detection of sequential ID enumeration (hitting `/api/orders/1000` to `1059` in order, probing access to other people's objects = BOLA / IDOR). When the same client (campaign → session → IP, in that order) tries different IDs in the same URL shape within the window (seconds) — `min_ids` or more in sequence, or `min_ids_mixed` or more with 403/404 mixed with successes — `web.bola` fires (medium; high if 403 is frequent. However, high applies only when logged in = with a Cookie or Authorization header; access the Gate saw with neither has the severity of `web.bola_unauthenticated_severity` (default low); events derived from access logs are at most medium). Users behind the same NAT count as one client. The defaults are estimates, not measurements |
| `web.bola_unauthenticated_severity` | `low` | Severity of ID enumeration by a caller that sent no credential header at all (Gate events only; never high). `info` = organisations whose enumerable routes are mostly public catalogues (opens no incident), `low` = default, `medium` = organisations with APIs that return personal data without a login (sequential invoice URLs and other unauthenticated IDOR) |
| `web.bola_exclude_path_regex` / `web.bola_max_tracked` | `""` / 4096 | URLs `web.bola` does not count (a regular expression, case-insensitive; exclude places that are normally hit in sequence, such as crawls of a public catalog), and the maximum number of (client, URL shape) pairs kept in memory |
| `web.upload_dangerous_extensions` | 27 such as the php family, phtml, phar, the jsp family, the asp/aspx family, cfm, shtml | Extensions (no dot, lowercase) treated as "executable by the server" in file uploads (multipart file names). `shell.php`, `a.jpg.phtml`, `a.php.jpg`, `.htaccess` and the like raise `web.dangerous_upload` (high). If a developer-facing file manager legitimately places files such as `Default.aspx`, remove that extension |

### Triage and correlation (`triage.*`)

| Key | Default | Description |
|---|---|---|
| `auto_triage` | true | Triage alerts with the LLM automatically |
| `min_severity_for_llm` | `medium` | Minimum severity sent to the LLM |
| `escalate_confidence_below` | 0.6 | If the fast model's confidence is below this, escalate to the deep model |
| `escalate_severity` | `high` | At or above this severity, escalate to the deep model |
| `max_concurrent` | 4 | Number of concurrent triage runs |
| `incident_window_minutes` | 60 | Time window for grouping alerts into the same incident |
| `max_evidence_events` | 25 | Maximum number of evidence events passed to the LLM |
| `evidence_block_chars` / `evidence_event_max_chars` | 40000 / 4000 | Character budget for all evidence events passed to the LLM, and the cap per event. The budget is split fairly by count, so one event swollen by header names or the like does not cut off the path / query / body of the others. An event that does not fit is left out of the prompt and also of the evidence IDs the LLM can cite. It shrinks automatically when the gateway's input limit is small |
| `campaign_min_ips` | 4 | When the evidence shows this many addresses of one campaign, a block etc. is proposed once for the prefix (never auto-approved) |
| `sweep_max_per_run` / `sweep_interval_seconds` | 20 / 60 | How many alerts left without a verdict (restart, a stop mid-triage) are picked up per run, most severe first, and how often (0 = off). The backlog is `triage_backlog` in `/api/v1/system/info` |
| `block_requires_corroboration` / `corroboration_window_hours` | true / 24 | A `block_ip` proposal (from the LLM or from the rule verdict) needs corroboration: a deception / AI-canary trip, an actor verdict of `automated_scanner` or `ai_agent`, or attack alerts on **two or more distinct routes** (route key). Without it the proposal becomes a `rate_limit` and its reason says "no corroboration" (an analyst can still create a block by hand). The number of alerts or rules is not corroboration. Routes are counted from the alerts of the source (or of the campaign's addresses) in the last `corroboration_window_hours` hours and of the incident. `false` restores "one critical alert is enough for `block_ip`" |
| `no_proposal_cidrs` | `[]` | Source ranges (list of CIDRs / IPs) that are detected and recorded but **never get a response proposal**. Empty by default: an internal source can be real lateral movement, so RFC 1918 is not excluded unless you list it. Analysts can still propose by hand |

### Response (`response.*`)

| Key | Default | Description |
|---|---|---|
| `auto_approve_enabled` / `auto_approve_actions` | false / `[]` | Auto-approval (both settings are required) |
| `auto_approve_llm_proposals` | false | When `true`, LLM proposals (`proposed_by=llm`) can also be auto-approved. By default they wait for a person |
| `auto_approve_cooldown_minutes` | 1440 | After a human rejects or reverts an action, the same type + target is not auto-approved for this many minutes (0 disables) |
| `default_ttl_minutes` / `max_ttl_minutes` | 60 / 10080 | Default and maximum TTL |
| `protected_cidrs` | `127.0.0.0/8`, `::1/128` | Ranges that are never targeted |
| `shared_cidrs` | `100.64.0.0/10`, RFC 1918, `fc00::/7` | Ranges many users may share (carrier-grade NAT, corporate NAT, proxies). Actions on an overlapping target are never auto-approved and carry a warning (a human can still approve). CDN / cloud egress ranges are not bundled: add the provider's current published ranges if needed |
| `gate_silence_minutes` / `enforcement_grace_seconds` | 10 / 60 | A Gate that stopped fetching the policy raises `sensor.gate_silent`; a Gate still answering a blocked source with 2xx/3xx this many seconds after the block raises `response.block_not_enforced` (0 = off) |
| `protect_server_addresses` | true | Protect the server's own IPs |
| `block_private_targets` | false | Forbid targeting private addresses (protects management networks) |
| `default_rate_limit_rpm` / `default_tarpit_delay_ms` | 60 / 2000 | Defaults for rate limiting and tarpit |
| `nftables_enabled` | false | Blocking with nftables |
| `webhook_urls` / `webhook_allowed_hosts` / `webhook_block_private` | `{}` / `[]` / true | Destinations for webhooks sent as a response action, and SSRF protection |

### Deception (`deception.*`) and intelligence (`intel.*`)

See [Deception (Mirage)](Deception-en) and [Vulnerability intelligence](Threat-Intel-en).

| Key | Default | Description |
|---|---|---|
| `deception.gate_derive_key` | unset | When set, honey-token and canary values are removed from the Gate policy and the Gate derives them (audit #233). Hex, at least 16 bytes. Give the same value to **both the server and every Gate**, by environment variable or `TOKIWA_DECEPTION__GATE_DERIVE_KEY_FILE`. While unset, the startup log and `/api/v1/health` warn |
| `deception.gate_derive_old_keys` | unset | Old keys (comma- or space-separated). Server side only. Keeps detecting values handed out before a rotation |
| `deception.canary_styles` | `["instruction", "discovery"]` | Kinds of hidden text to use. `instruction` = addressed to AI agents (following it is almost certain proof of an AI), `discovery` = a development note that asks for nothing (its use is high, not proof of an AI on its own). Environment variable: `TOKIWA_DECEPTION__CANARY_STYLES` (a JSON list). See [Deception](Deception-en) |
| `deception.canary_per_response` | true | Change the kind, wording and value of the hidden text injected into HTML with every response, so that a used value leads back to the response it was read in. false for one fixed text and value (for example when page changes are monitored). Values handed out before are detected either way. See [Deception](Deception-en) |
| `deception.html_injection_exclude_paths` | `[]` | Path prefixes that never get the hidden text (`/docs/` = a directory, `/feed` = a string prefix; start with `/`; no `*`, `?`, `#` or whitespace; `/` alone is refused). Matched against the request path as the Gate normalises it; a matching page is neither rewritten nor buffered. "Exclude search crawlers only" does not exist on purpose (a User-Agent is only a claim). Environment variable `TOKIWA_DECEPTION__HTML_INJECTION_EXCLUDE_PATHS` (JSON list) |
| `deception.link_preview_passive` | true | Grade a decoy / honeytoken / labyrinth trip whose only evidence is the URL (path, query) as "passive" (medium, not taken as an AI) when it was fetched without `Sec-Fetch-*` by a User-Agent that names a link-preview bot. The User-Agent is a claim, so a client can lower a critical trip to medium. false = old behaviour (critical) |

### Gate (`gate.*`) and Agent (`agent.*`)

| Key | Default | Description |
|---|---|---|
| `gate.upstream` | `http://127.0.0.1:3000` | Where to forward requests |
| `gate.listen_host` / `gate.listen_port` | `0.0.0.0` / 8080 | Listen address |
| `gate.server_url` | `http://127.0.0.1:8788` | TOKIWA server |
| `gate.server_ca_file` / `gate.verify_tls` | None / true | PEM of the CA that issued the server certificate (trusted instead of the public CAs; the Gate does not read `SSL_CERT_FILE`) / whether to verify the certificate (false is for testing only) |
| `gate.server_client_cert` / `gate.server_client_key` | None | Client certificate and key for mutual TLS (the key can be omitted if it is in the same PEM) |
| `gate.policy_public_key` / `gate.policy_public_key_file` | None | Pins the server's policy signing key (`ed25519:...`; comma-separated for several, one key per line in the file). When set, policies without a signature or signed with a different key are rejected. Extract it with `tokiwa gate policy-key`. Adding `mldsa65:<fingerprint>` requires **both** an Ed25519 and an ML-DSA-65 signature (hybrid) |
| `gate.allow_insecure_server` | false | Silences the startup warning for plaintext `http://` to a non-loopback address (or `verify_tls=false`) (with `TOKIWA_STRICT_CONFIG=1` startup is normally refused). Only when the path is private (compose network, VPN) |
| `gate.ingest_token` | None | API token (scope: ingest + gate) |
| `gate.token_file` | None | File holding the API token. Re-read when it changes and after a 401 (no restart on rotation). Takes precedence over `ingest_token` when readable |
| `gate.capture_body_bytes` | 4096 | Number of leading body bytes to capture |
| `gate.capture_field_chars` / `gate.capture_tail_chars` | 8192 / 4096 | Number of leading / trailing characters kept for paths, queries and header values (and the body). What lies between is omitted, and the amount omitted is recorded in the tag `gate:truncated` and the label `gate.truncated`. Keep them equal to the server's inspection range (`detection.web.max_inspect_chars` / `inspect_tail_chars`). Separate from `llm.redaction.max_field_chars` |
| `gate.capture_omit_fields` | `[]` | **Names of fields whose value is not stored** (e.g. `["name","tel","address"]`). Name the fields of your application that hold names, phone numbers, addresses and the like, as they are called in forms, queries, JSON and multipart. Events keep only the name and the shape of the value (`[REDACTED:field:le16:digit-symbol]`); the request forwarded upstream is unchanged. Case, `_` and `-` are ignored, and `address` includes the fields below it. Spellings such as `user[tel]` or `na*` are an error at startup. Values in the shape of an attack are kept for detection. For the limits see [Data handling](Data-Handling-en) |
| `gate.credential_ref_key` | unset | When set, the Gate adds a **keyed reference** to the credential of a request (session cookie, `Authorization`, API key) to the event, and the server can judge the users behind one IP separately (the value itself is not sent). For sites where many people use the same script behind one NAT. Hex, at least 16 bytes: make **a key of its own** with `tokiwa gate derive-key` and pass it by environment variable or `TOKIWA_GATE__CREDENTIAL_REF_KEY_FILE`. Give **every Gate** in front of the same site the same key and do **not give it to the server** (the value of `deception.gate_derive_key` is refused). A reference is a pseudonym that links the requests of one person; see also [Data handling](Data-Handling-en) |
| `gate.credential_ref_cookies` | `[]` | More names of session cookies to use for it (e.g. `["my_session"]`). `PHPSESSID`, `JSESSIONID`, `sessionid`, `connect.sid` and others are built in. Do not name a cookie whose value changes with every response |
| `gate.trust_forwarded_for` | false | Trust `X-Forwarded-For` |
| `gate.max_request_headers` | 100 | Requests with more header lines than this get 431 instead of being forwarded (0 disables) |
| `gate.max_request_header_bytes` | 65536 (64 KiB) | Requests whose headers are larger than this in total (names, values, 4 bytes per line) get 431 instead of being forwarded (0 disables). Raise it if legitimate requests with large cookies are refused |
| `gate.forward_client_headers` | `[]` | Headers normally removed (`X-Real-IP`, `Forwarded`, `CF-Connecting-IP`, `X-Original-URL`, ...) to pass to the upstream unchanged (only ones a trusted proxy in front sets) |
| `gate.protected_paths` | `[]` | Real files on the upstream that must never be served (a real `/.env`, `/.git/` ...). An exact path or a prefix ending in `*` (`["/.env", "/.git/*"]`). The Gate answers 404 itself for a matching request and its spelling variants (a blocked or rate-limited client gets the same 403 / 429 as on other paths) and never forwards it upstream. Independent of the server policy. A catch-all such as `/` or `/*` is warned about and ignored (startup is refused with `TOKIWA_STRICT_CONFIG=1`) |
| `gate.not_found_status` / `not_found_body_file` / `not_found_content_type` / `not_found_headers` | `404` / unset / unset / `{}` | The operator chooses the answer for protected paths (`protected_paths`) and the deceive generic 404 (to match the upstream's own 404). Status 200 or 400-499 (no 3xx); body file at most 64 KiB; headers anything except `Set-Cookie`, hop-by-hop, `Content-Length`, `Content-Type`, `Content-Encoding`, `Date` and the `Cache-Control` family. An unusable value or a missing / empty / oversized file **refuses start-up**. All unset = the built-in 404 as before. Gate-local (not part of the server policy). The response-time difference remains (unmeasured) |
| `gate.cdn_no_store` | false | For when a CDN sits in front of the Gate. On responses where the Gate itself adds `Cache-Control: no-store` (the 403 for blocks, the 404 for deceive, decoys, the 502 on upstream failures, and so on) it also adds `CDN-Cache-Control: no-store` and `Surrogate-Control: no-store` (for CDN setups that override `Cache-Control`). Not added when the decoy has its own `Cache-Control`. Without a CDN these headers reach the user and give a clue that the response came from the Gate, so the default is false |
| `gate.tarpit_max_concurrent` / `gate.tarpit_max_per_client` | 256 / 8 | Max requests held by the tarpit at once (in total / per IP). Requests beyond get 429. 0 = no cap |
| `gate.trusted_proxies` | `[]` | Peers whose `X-Forwarded-For` is read (IPs / CIDRs of the LB / CDN in front). Empty keeps the old behaviour (every peer trusted) with a warning |
| `gate.body_idle_timeout_seconds` / `gate.body_total_timeout_seconds` | 15 / 120 | Max idle gap / total time for a request body. Beyond it: 408. 0 = no limit |
| `gate.max_requests_per_client` | 64 | Requests in flight per source IP. Beyond it: 429. 0 = no limit. Behind a LB, needs `trust_forwarded_for` + `trusted_proxies` (otherwise every visitor shares one address) |
| `gate.inflight_report_seconds` / `gate.inflight_report_max_per_minute` | 15 / 30 | Seconds after which a request whose response has not finished is reported once, before it ends, as `gate.health` (tag `gate:in_progress`), and the cap per minute (0 seconds disables; 0 for the cap = unlimited). `inflight` in `/__tokiwa/health` shows the number in flight and the age in seconds of the oldest |
| `gate.spool_max_mb` / `gate.spool_dir` | 256 / None (`<server.data_dir>/gate-spool-<sensor_id>`) | Upper limit (MiB; 0 = memory only) and location of the disk space that holds events waiting to be sent once they exceed half of the memory queue (`--max-queue`) while the server is down. They are sent oldest first after recovery |
| `gate.persist_policy` / `gate.policy_cache_file` / `gate.policy_cache_max_age_hours` | true / none (`<server.data_dir>/gate-policy-<sensor_id>.json`) / 168 | Save the fetched policy and enforce it at startup when the server is unreachable |
| `gate.server_degraded_after_minutes` | 2 | When the server has gone this many minutes without confirming the policy, the Gate's health (the operator-facing body) becomes `degraded` (HTTP stays 200). 0 disables |
| `agent.server_url` | `http://127.0.0.1:8788` | TOKIWA server |
| `agent.ingest_token` | None | API token (scope: ingest) |
| `agent.interval_seconds` | 10 | Host sensor collection interval |
| `agent.nginx_json_logs` / `caddy_json_logs` / `suricata_eve_logs` / `zeek_log_dirs` | `[]` | Logs to ingest |
| `agent.verify_tls` | true | Verify the server's TLS certificate |
| `agent.send_cmdline` | false | Send process command lines (secrets are masked before sending, but the masking is heuristic). By default only name, executable and user are sent. The bundled detectors and Sigma rules do not use command lines. Set true if you use your own Sigma rules (`process.cmdline`), matching of honeytokens in command lines, or the investigation screen |
| `agent.max_connections_per_cycle` | 1000 | New connections sent per cycle (the overflow goes to the next cycle) |
| `agent.log_timezone` | none | Time zone of log timestamps without an offset (`Asia/Tokyo`, `+09:00`, `UTC`). Unset: read as UTC with a warning |
| `agent.health_report_seconds` | 300 | Minimum interval for reporting unreadable lines / timestamps (`agent.health` event) |
| `agent.persist_positions` / `agent.positions_file` | true / none (`<server.data_dir>/agent-positions-<sensor_id>.json`) | Save how far each log was read after a successful send and continue from there after a restart (no lines lost while stopped). It also saves the file size and the hash of the first 4 KiB (a file in the old format is still read as is) |
| `agent.retry_after_max_seconds` | 120 | Upper limit of how long to wait for the `Retry-After` (seconds or an HTTP-date) that the server attaches to a 429 / 503. Without the header, exponential backoff as before |
| `agent.poison_after_failures` | 3 | After how many cycles in a row the same batch fails with a 5xx (other than 502/503/504) it is split in two to look for the one responsible. The "poison event" found is **discarded** (it is not set aside on disk), and only its ID, type, dataset and size are reported in `agent.health`. 0 = do not split |
| `agent.log_stats_seconds` | 60 | Interval at which per-log-source line counts, error counts, missed bytes and lag are sent as `agent.health` (`health.type=stats`). 0 = do not send |
| `agent.heartbeat_seconds` | 60 | When this many seconds pass with nothing to send (nothing accepted by the server), a body-less `POST /api/v1/ingest/heartbeat` is sent to tell the server it is alive (so that `system.sensor_silent` can tell a "quiet" sensor from a "stopped" one). Not sent while sending is stalled (failures, during `Retry-After`). 0 = do not send. An old server answers 404, and it checks again hourly |
| `agent.log_catchup_max_polls` | 20 | When a log has unread data, the maximum number of times to keep reading without waiting for `log_poll_seconds` (it waits while sending is backed up). 0 = always wait |
| `agent.log_lag_alert_bytes` | 67108864 (64 MiB) | When the log lag (file size − read position) is reported at or above this value, the detection `sensor.log_lag` is raised (server side). 0 = disabled |

### Data retention and capacity (`retention.*`)

Data past its retention period is **deleted automatically by default** (#80). `0` means unlimited. A detailed explanation, sizing and notes on the first run are in "13. Sizing and retention" of the [Deployment and operations guide](https://github.com/JUCK-Kurohasu/TOKIWA/blob/main/docs/deploy.md) (the defaults are initial estimates; adjust them to your operation).

| Key | Default | Description |
|---|---|---|
| `retention.enabled` | true | Switch for the whole periodic purge |
| `retention.events_days` | 30 | Days to keep events (those whose `timestamp` and `ingested_at` are both old are deleted) |
| `retention.events_body_days` | 0 | Empty the raw body, headers and `raw` of events older than this many days (0 = disabled; the row stays) |
| `retention.actor_sessions_days` | 30 | Actor sessions |
| `retention.llm_calls_body_days` / `retention.llm_calls_days` | 7 / 90 | Days after which the bodies of `llm_calls` are emptied / the row itself is deleted |
| `retention.alerts_days` / `retention.incidents_days` | 180 / 180 | Alerts / closed incidents |
| `retention.audit_days` | 0 | Audit log. **Not deleted by default**. Not shortened even when space is tight |
| `retention.deception_trips_days` / `retention.access_log_days` | 0 / 0 | Trip history / read access log (not deleted by default) |
| `retention.interval_minutes` | 60 | Interval of the purge |
| `retention.initial_delay_minutes` | 60 | Wait after process startup until the first purge. During this time it only logs the number of rows scheduled for deletion |
| `retention.batch_size` / `retention.pause_ms` / `retention.max_run_seconds` | 1000 / 50 / 600 | Rows deleted at a time / wait between batches / time limit of one run |
| `retention.pressure_free_percent` | 10 | When free space falls below this, switch to the short retention of `retention.pressure_*` (bodies are trimmed first) |
| `retention.pressure_events_days` / `retention.pressure_events_body_days` / `retention.pressure_actor_sessions_days` | 7 / 1 / 7 | Events, event bodies and sessions when space is tight |
| `retention.pressure_llm_calls_body_days` / `retention.pressure_llm_calls_days` | 1 / 30 | `llm_calls` when space is tight |
| `retention.max_db_mb` | 0 (disabled) | Upper limit of the DB size (MiB). With PostgreSQL the app cannot see free disk space, so set this or `disk_path` |
| `retention.disk_path` | none | Path whose free space is measured (default: the directory of the SQLite file) |
| `retention.degraded_free_percent` | 5 | When free space falls below this, **degraded mode**: new events are stored without the raw body, headers and `raw`, and get the tag `storage_degraded` (detection and alerts continue; 0 = disabled) |
| `retention.ready_ingest_window_seconds` / `retention.ready_ingest_min_requests` / `retention.ready_ingest_failure_ratio` | 300 / 5 / 0.2 | The time window, minimum number of requests and threshold with which `GET /api/v1/health/ready` looks at the ingest failure rate |

Evidence for open incidents, proposed or active responses, and Deception trips is not deleted under any setting.

### Self-monitoring (`selfmon.*`)

Problems of TOKIWA itself (a silent sensor, the LLM budget, a triage backlog) become internal alerts `system.*` (#79). A detailed explanation, the limits and the Prometheus settings are in "14. Metrics to watch and self-monitoring" of the [Deployment and operations guide](https://github.com/JUCK-Kurohasu/TOKIWA/blob/main/docs/deploy.md). The defaults are initial estimates (there is no real operating data yet). `system.*` alerts are notified to every enabled channel whatever the channel's minimum severity (`notify.system_alerts_ignore_min_severity`).

| Key | Default | Description |
|---|---|---|
| `selfmon.enabled` | true | Switch for the whole self-monitoring job (every `selfmon.check_interval_seconds`, starting 3 minutes after startup) |
| `selfmon.check_interval_seconds` | 60 | Interval of the job (minimum 10) |
| `selfmon.silence_minutes` | 15 | `system.sensor_silent` (medium) if an `ingest` / `gate` token that has been used at least once is not used for this long. 0 = disabled |
| `selfmon.silence_horizon_hours` | 24 | A token silent for longer than this is regarded as removed and is not reported (0 = unlimited) |
| `selfmon.silence_exclude` | none | Tokens whose silence is not reported (a list of name fnmatch patterns or IDs) |
| `selfmon.budget_thresholds` | [0.5, 0.8, 1.0] | Ratios of the last 24 hours' cost to `llm.daily_budget_usd`. One `system.llm_budget` (50 % info, 80 % medium, 100 % high) when one is crossed upward. Empty = disabled |
| `selfmon.budget_rearm_margin` | 0.05 | A threshold that has been reported is not re-armed until the ratio falls below "threshold − this value" (so it does not fire repeatedly when the ratio goes back and forth) |
| `selfmon.backlog_alert_count` / `selfmon.backlog_alert_age_minutes` | 100 / 30 | `system.triage_backlog` (medium) when the alerts awaiting judgment reach this number, or the oldest reaches this many minutes. 0 disables that condition |
| `selfmon.backlog_rearm_ratio` | 0.5 | Not re-armed until both fall below this multiple of their thresholds |

### Notifications (`notify.*`) and Copilot (`copilot.*`)

| Key | Default | Description |
|---|---|---|
| `notify.default_webhook_url` | None | Default webhook that works without registering it in the UI |
| `notify.default_min_severity` | `high` | Minimum severity for the default webhook |
| `notify.system_alerts_ignore_min_severity` | true | Notify self-monitoring alerts (`system.*`, no source IP) to every enabled channel whatever the channel's minimum severity (a silent sensor raises no alerts of its own). false: they follow the channel's minimum severity like other alerts |
| `notify.public_ui_url` | None | UI link target included in notifications |
| `notify.language` | `both` | Notification language |
| `notify.dedup_minutes` | 10 | Period during which identical notifications are suppressed |
| `notify.max_per_minute` / `notify.max_concurrent_sends` | 20 / 4 | Per channel, alert / incident messages per minute (the rest is sent as one digest a minute later; approval requests are exempt; 0 = no limit) and concurrent sends |
| `notify.include_summary` | false | Include text written by the LLM (incident summaries, action reasons) in notifications, labelled as unverified and without URLs (#229) |
| `notify.include_source_ip` | true | Include source IPs and IP / CIDR action targets in notifications (false shows `(hidden)`) |
| `notify.allowed_hosts` / `notify.block_private_destinations` | `[]` / true | Destination restrictions (SSRF protection) |
| `notify.smtp_password_envs` | `[]` | Extra environment variable names allowed as an email `password_env` (`TOKIWA_NOTIFY_SMTP_*` / `TOKIWA_SMTP_PASSWORD*` are allowed by default) |
| `notify.smtp_allowed_hosts` / `notify.smtp_block_private` | `[]` / false | SMTP destination restrictions (refusing private addresses is off by default because internal relays are common) |
| `notify.smtp_allow_plaintext_auth` | false | Allow SMTP authentication without TLS |
| `notify.outbox_enabled` | true | Keep approval requests that did not arrive in the DB and resend them (false = only a warning log as before) |
| `notify.outbox_give_up_hours` | 24 | Time until it gives up resending and marks the row `failed` |
| `notify.outbox_initial_backoff_seconds` / `notify.outbox_max_backoff_seconds` | 30 / 3600 | Initial resend interval (doubled each time after that, with ±20 % jitter) and its upper limit |
| `notify.outbox_retention_days` | 30 | Days until sent, given-up and cancelled rows are deleted |
| `notify.proposal_group_seconds` | 60 | For this many seconds after the first one, approval requests of the same campaign (or incident if there is none) are sent together in one message (0 = no grouping; the default is provisional) |
| `copilot.enabled` | true | Copilot |
| `copilot.tier` | `deep` | Model tier to use |
| `copilot.max_tool_iterations` | 8 | Maximum number of tool uses per question |
| `copilot.min_role` | `analyst` | Minimum role to create conversations and send messages (`viewer` / `analyst` / `admin`). One question can make up to 8 deep-tier calls against the shared daily budget, so viewers are excluded by default |
| `copilot.messages_per_minute` | 6 | Per-user cap on messages per minute (0 = unlimited). Above it the API answers 429 |
| `copilot.messages_per_day` | 0 | Per-user cap on messages per day (from 00:00 UTC; 0 = unlimited). Counted from the stored messages, so it holds across workers and restarts. Above it the API answers 429 |
| `copilot.link_allowed_domains` | `.nvd.nist.gov` `.cve.org` `.cve.mitre.org` `.attack.mitre.org` `.cwe.mitre.org` `.capec.mitre.org` `.cisa.gov` `.jvn.jp` `.osv.dev` `.first.org` | Domains whose https links in answers can be clicked. `example.com` is that host only; `.example.com` is that domain and all its subdomains (same format as `notify.allowed_hosts`). An admin can override it at runtime from the Copilot screen (the override wins; "Reset to default" returns to this value) |
| `copilot.block_tool_result_urls` | true | A link to a URL that appeared in a tool result (telemetry) of the same conversation cannot be clicked, even on an allowed domain |

Every setting is defined in `backend/src/tokiwa/config.py`. For a Docker example, see `.env.example` in the repository root.
