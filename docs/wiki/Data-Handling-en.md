> 🌐 [日本語](Data-Handling) · **English** · [中文](Data-Handling-zh) · [Español](Data-Handling-es)

# Data handling

This page summarizes **what TOKIWA receives, what it stores, what it sends outside, how long it keeps it, and who can see it**.
It is based on the v0.1.0 code and default settings. Anything that could not be confirmed from the code is marked "unverified".

> ⚠️ **Key points (with the default settings)**
> - The Gate stores up to the first 4,096 bytes of request bodies. Secrets, email addresses and card numbers are redacted, but
>   **names, addresses, dates of birth, login IDs and the like are not** (Japanese phone numbers and My Numbers are, when their format matches).
> - Once an LLM API key is configured, alerts and incidents of `medium` or higher are **sent automatically to the external LLM
>   provider**, together with excerpts of their evidence events.
> - **Automatic deletion is enabled by default** (events 30 days, LLM bodies 7 days, and so on; the audit log is not deleted. Beware of the first deletion right after an update).
> - Every role, including `viewer`, can read raw events, request bodies included.
>
> Legal decisions about handling personal data are up to the organization that deploys TOKIWA. This page collects the facts to inform those decisions.

## Collection and storage

### Redaction happens on the sensor side

- The Gate and the Agent redact events **in their own process, before** sending them to the server. They use the
  `llm.redaction.*` settings passed to that process (see [LLM setup & cost](LLM-en) for the keys).
- The server **stores received events as they are** (it does not redact again at ingest). Changing `llm.redaction.*` on the
  server does not change what is stored from the Gate / Agent.
- Events you send yourself to the ingest API (`POST /api/v1/ingest/events`) are also stored without redaction. Redact them on the sending side.
- Each field is cut at `llm.redaction.max_field_chars` (default 2,048 characters) (log-format sensors and the input passed to the LLM). The Gate is separate: after redaction it keeps, for paths, queries and header values, the first `gate.capture_field_chars` (default 8,192) plus the last `gate.capture_tail_chars` (default 4,096) characters, and for bodies the first `gate.capture_body_bytes` (default 4,096) plus the last `gate.capture_tail_chars` bytes (the amount omitted in between is recorded in the tag `gate:truncated` and the label `gate.truncated`).

### What each sensor collects

| Sensor (dataset) | Stored | Redacted | Not stored |
|---|---|---|---|
| **Gate** (`gate.http`) | Source / destination IP and port, method, Host, path, query, request headers (up to 64 names; those used for detection are kept wherever they appear) and their order, User-Agent, Referer, Content-Type, **the first `gate.capture_body_bytes` (default 4,096) bytes of text bodies and, for long bodies, the last `gate.capture_tail_chars` (default 4,096) bytes**, body size, status, response size and Content-Type, duration, a keyed reference to the credential (only with `gate.credential_ref_key`), part of the value in the hidden text injected into the page (ten random characters, to trace in which response a value was read; see [Deception](Deception-en)) | Values of the headers in `llm.redaction.sensitive_headers` (`Authorization`, `Cookie`, ...), values of the fields named in `gate.capture_omit_fields` (none by default) and the "Redacted" items below | Response bodies, response headers (other than Content-Type), binary bodies (only the size is recorded), headers beyond 64 names (only the tag `gate:headers_truncated` and the header count remain), header values that do not fit into 64 K characters per request (the longest are left out first; only their length remains) |
| **Gate decoy serving** (`gate.deception`) | One more record with the same HTTP content as above (including values typed into a decoy login form) | Same as above | Same as above (these requests are not forwarded to the protected app) |
| **nginx / Caddy** (`nginx.access` / `caddy.access`) | Source IP and port, method, Host, path, query, headers present in the log, status, size, duration, the original log line (`raw`, after redaction, up to 4 KB) | Header values (as above), values of keys such as `password`, `token`, `cookie`, authenticated user names (nginx `remote_user`, Caddy `user_id`), and the "Redacted" items below | Request bodies (access logs do not contain them) |
| **Zeek** (`zeek.conn` / `zeek.http` / `zeek.notice`) | Connections (IP, port, bytes, state), HTTP (path, query, UA, Referer, status), notices, the original line (`raw`, up to 4 KB) | Values of keys such as `password` and `username`, and the "Redacted" items below | Logs other than these three |
| **Suricata** (`suricata.eve`) | `alert` / `http` / `flow` / `dns` records (IP and port, HTTP path, query and headers, DNS query names and answers), the original EVE record (`raw`, up to 4 KB) | Header values, redaction by key name, and the "Redacted" items below | Other types such as `tls`, `fileinfo`, `stats`. If EVE is configured to output payloads, they can end up in `raw` within the 4 KB limit |
| **Host sensor** (`host.ports` / `host.connections`) | Host name, host IPs (up to 32), OS, listening sockets, new TCP connections (IPs and ports of both ends), and for their processes: name, executable, OS user name, and the command line (up to 512 characters) only when `agent.send_cmdline=true` | Secrets in command lines (`password=...`, arguments named like a secret such as `--password X` / `--api-key X`, options of common tools such as `mysql -pX`, `redis-cli -a X`, `curl -u user:X`, environment assignments such as `*_KEY=X`) | By default (`agent.send_cmdline=false`) the command line is not sent at all (with true it is sent after masking; passwords passed as positional arguments are masked only for the programs listed on [Sensors](Sensors-en), such as `htpasswd -b` and `sqlplus user/X@db`; others may not be redacted) |
| **Ingest API** (direct) | Everything in the events you send | **Nothing** (the server does not redact) | — |
| **Deception trip records** | The asset that was touched, source IP, event ID, path, method, UA, the trap value (a fake value generated by TOKIWA) and the names of the fields it appeared in | — | — (trip records remain even after the asset is deleted) |

### What is and is not redacted

Redacted values are replaced with `[REDACTED:<type>]`.

| Redacted | Not redacted (examples) |
|---|---|
| Private keys, JWTs, API key / token formats of major services (Anthropic, OpenAI, AWS, GitHub, Slack, Google, and TOKIWA's own `tkw_...`), `Bearer` / `Basic` credentials | Names, addresses, dates of birth, non-Japanese phone numbers, toll-free / navi-dial numbers (0120 etc.) |
| Values of 3 or more characters following `password=`, `token=`, `secret=`, `api_key=`, `auth=`, `session=` and similar (likewise `passphrase`, `otp`, `cvv`, `cvc`, `pin` (only as the whole name), `credential(s)`, `sessid`, `PHPSESSID`, `JSESSIONID`, `connect.sid`, `ASP.NET_SessionId`. A quoted value is masked whole including spaces, and a value cut by truncation before its closing quote is masked to the end. `code` and `sig` are generic names and are not covered; `X-Amz-Credential=` carries a key ID and is not covered. names with a delimited word in front, such as `access_token=`, `client_secret=` and `db_password=`, are also covered; names that start in the middle of a word with no delimiter, such as `xtoken=`, and `Your password: must ...` in running text are not) | Login IDs (values of `username=` and similar), passwords of 2 characters or fewer |
| Credentials embedded in URLs (`https://user:pass@...`) | Tokens placed inside a path (`/reset/<token>`), API keys of unknown formats (Stripe etc.) |
| Card numbers that pass the Luhn check (dot-separated such as `4111.1111.1111.1111` too) | IPv6 addresses (`mask_ips` only covers IPv4) |
| Email addresses (`mask_emails`, default ON; also when written with `%40`, a full-width `＠`, full-width letters or an IDN domain) | The source / destination IP fields of events (not covered even with `mask_ips` ON) |
| IPv4 addresses inside strings (`mask_ips`, default OFF) | |
| Japanese phone numbers (fixed, mobile 060/070/080/090, IP phone 050, with or without hyphens, `+81` forms; `mask_phones`, default ON). The `+81` form is also found where a form or a URL writes it as `%2B81…`. Numbers inside a path (`/users/0312345678`) and ids with a leading 0 are not covered | |
| My Number (12 digits whose check digit matches; `mask_my_number`, default ON; about 1 in 11 other 12-digit ids is caught too) | |
| A private key whose `END` line was cut off (masked from `BEGIN` to the end of the string) | |
| Any of the above written with the escaping of a form or a URL (`%XX`, `+` for a space), of a JSON string or of an access log (`\xHH`), or in full-width characters, up to four layers deep (for example a password in JSON inside a form field); `match_encoded`, default ON | Values inside other encodings (Base64, for example). Of a value that only shows once the escaping is undone, the part that overlaps an attack payload (kept for detection) |
| At the Gate, values of the fields named in `gate.capture_omit_fields` (none by default; this is how to stop personal data without a fixed form, such as names and addresses) | Even in a named field: values in the shape of an attack, values inside a path, the text of XML elements, CSV |

### Where data is copied inside the server

The same personal data is copied into several tables during detection and triage. When handling a deletion or disclosure request, you need to check all of the following.

| Table | Items that can contain personal data |
|---|---|
| `events` | The whole event (the content in the table above, including `raw`) |
| `alerts` | Source IP, title, `entities` (path, Host, parameter name), the matched fragment in `details` (up to 200 characters for web detections), triage result |
| `incidents` | List of source IPs, the summary written by the LLM (up to 4,000 characters), triage result |
| `actor_sessions` | Source IP, User-Agent, behavioral features |
| `llm_calls` | The input passed to the LLM (redacted, up to 100,000 characters) and the response. Recorded even when the provider is `mock` |
| `copilot_messages` | Copilot conversations and tool results (including the first 300 characters of event bodies, etc.) |
| `deception_trips` | The trip records described above |
| `response_actions` | Target IP of response actions and the reason (including text written by the LLM) |
| `audit_log` | User name of the operator, target, details |
| `users` | TOKIWA user names, password hashes, last login time |
| `notification_channels` | Recipient email addresses, SMTP user name, webhook URLs |
| `settings_kv` | The LLM API key entered in the UI (plain text) |

### Collecting less

```bash
# Pass to the Gate process
export TOKIWA_GATE__CAPTURE_BODY_BYTES=0   # do not store bodies (only the size is recorded); same as --capture-body-bytes 0
export TOKIWA_GATE__CAPTURE_OMIT_FIELDS='["name","tel","address"]'   # do not store the values of the fields with these names
# Add headers whose values are masked entirely (list the 7 defaults again as well)
export TOKIWA_LLM__REDACTION__SENSITIVE_HEADERS='["authorization","cookie","set-cookie","proxy-authorization","x-api-key","x-auth-token","x-csrf-token","x-forwarded-user"]'

# Pass to the Agent process
export TOKIWA_AGENT__CONNECTIONS=false     # do not send new TCP connections
export TOKIWA_AGENT__HOST_SENSOR=false     # do not send listening ports and process information
```

- **`gate.capture_omit_fields`** takes the names of the fields that hold personal data in the forms, queries, JSON and multipart bodies of your application. What is stored is the
  name, a length bucket and the kinds of characters, as in `name=[REDACTED:field:le8:latin]` (the request forwarded to the application is unchanged).
  - **How to write them**: one part of a name. `tel` covers `user[tel]`, `user.tel` and `{"user":{"tel":...}}` in JSON; `address` also covers everything below it.
    Case, `_` and `-` are ignored. A spelling that could never match, such as `user[tel]` or `na*`, is an error at startup.
  - **Values in the shape of an attack are kept** (SQLi, XSS, ...). Detection reads what the server stores, so a field that is always empty would be a place for attackers to hide.
    Conversely, an attack whose shape TOKIWA does not know cannot be detected inside a named field. Name only the fields you really need to.
  - **If you name fields of an LLM application such as `message`**: a prompt injection is reported by its class, without the value. The detection changes from `llm_app.prompt_injection`
    to `web.masked_payload` (medium).
  - **Not covered**: values inside a path (`/users/yamada`), the text of XML elements, CSV, arguments written directly into a GraphQL query,
    lists in which the name is itself a value (`{"name":"tel","value":"..."}`), events of other sensors and of the ingest API, and events stored before you named the field.
- **`gate.credential_ref_key`** (unset by default) adds one item to what is stored. The value of a credential stays redacted as before, but a keyed reference to it
  (such as `cookie:<16 hex digits>`) is kept in the event. The value cannot be recovered from it, but it is a **pseudonym that links the requests of one person**:
  treat it as personal data, with the same retention and access rights as the events.
  - Only the Gates hold the key. Somebody who reads the server's database cannot try weak passwords one by one without it. Do not keep the key on the server, in a repository or in backups.
  - After a change of the key, new references no longer match the old ones (the references in past events remain).
- If you add `deception.canary_header` (default `X-Debug-Auth`) to `sensitive_headers`, AI canaries can no longer be detected.
- Do not put Cookie, Authorization or request bodies into the nginx `log_format` (see the note in `lab/nginx/tokiwa-json.conf`).
- Turning `mask_ips` ON can affect detection and response proposals, so try it in a test environment first (the extent of the impact is unverified).
- With the Gate's `--access-log` (default OFF), uvicorn's standard access log (client address and request line) is written to standard output. This log does not go through TOKIWA's redaction.

## Sending data outside

### Destinations

| Destination | When | What is sent | How to stop it |
|---|---|---|---|
| LLM provider: automatic triage | When an alert at or above `triage.min_severity_for_llm` (default `medium`) is created; when an incident is created, and when its severity, attack stage, etc. change | Alert / incident content (title, description, source IPs, entities), excerpts of up to `triage.max_evidence_events` (default 25) evidence events, AI session features, related vulnerabilities | `triage.auto_triage=false`, or do not use an external provider (see below) |
| LLM: manual triage | When an `analyst` or above runs it from the UI or the API (it runs regardless of `auto_triage` and the minimum severity) | Same as above | Do not use an external provider |
| LLM: Copilot | When a user asks a question | The question, conversation history, results of the read-only tools (event path, query, UA, first 300 characters of the body, alerts, incidents, assets, etc.) | `copilot.enabled=false` |
| LLM: vulnerability advisories | When a vulnerability matching an asset is found, and on a schedule | Vulnerability information; name, kind, criticality and software of the matched assets | `intel.enabled=false` |
| LLM: web research | Every `intel.research_interval_hours` (default 12) hours, only when the provider is not `mock` | Research topics, the asset software list (vendor, product, version). The search runs on the provider side | `intel.research_enabled=false` |
| Notification channels (Webhook / Slack / Discord / email) | Alert and incident creation, incident severity increases, response proposals | See "What notifications contain" below | Disable or delete the channel, unset `notify.default_webhook_url`, `notify.notify_action_proposals=false` |
| `webhook` / `notify` response actions | Only when that action is approved | Action ID, type, target IP, TTL, incident / alert IDs | Do not approve them; do not configure `response.webhook_urls` |
| Vulnerability feeds | Every `intel.sync_interval_minutes` (default 360) minutes | **Queries only**: a time window (NVD, JVN, GHSA), CVE IDs (EPSS), ecosystem, package name and version of asset software (OSV). No telemetry is sent | `intel.enabled=false`, or `intel.sources.<name>=false` |

### What evidence is sent to the LLM

For triage, only the following items are extracted from each evidence event. The original log line (`raw`) is not sent.

- ID, time, kind, source / destination IP and port, host name, session ID, tags
- HTTP: method, Host, path, query, status, sizes, Content-Type, some headers (13 kinds, such as User-Agent, Referer, Origin,
  the Accept family and `X-Forwarded-For`) and the header order (each name up to 64 characters, up to 30 of them), **the first 512 characters of the body**.
  An event that exceeds the per-event character budget (`triage.evidence_block_chars` / `evidence_event_max_chars`) is sent with its headers, body and so on shortened
- Non-HTTP: the event content except `raw`, labels, etc. (including host sensor command lines)

Right before sending, the server redacts again with its own `llm.redaction.*` and wraps the data in an "untrusted data" envelope (a tag with a random suffix per call).
How long the provider keeps the data and under what terms it may use it depend on each provider's terms (TOKIWA cannot control this; the details are unverified).

### Not sending to an external LLM

```bash
# Pass to the server
export TOKIWA_LLM__PROVIDER=mock               # send nothing outside (LLM verdicts come from the mock and the rules)
export TOKIWA_TRIAGE__AUTO_TRIAGE=false        # do not triage automatically at all (also fewer llm_calls records)
export TOKIWA_COPILOT__ENABLED=false           # turn off the Copilot
```

- **By default the UI setting takes precedence over environment variables**. If a provider has been saved under **LLM → Settings**,
  it is used even if you set `mock` in an environment variable. To pin "do not send outside", also pass
  `TOKIWA_LLM__ALLOW_UI_OVERRIDE=false` (it can only be set by environment variable or config file): saving from the UI is refused
  and overrides already in the DB are ignored (their names are logged as a warning at startup). "Current status" in
  **LLM → Settings** shows the provider actually in use and any overridden items. Redaction (`llm.redaction.*`) cannot be changed from the UI.
- With `mock`, triage still runs and its input is stored in `llm_calls` (nothing is sent outside). The input of calls that were not
  sent because the budget was exceeded is also recorded.
- With an OpenAI-compatible server run inside your organization (`llm.provider=openai_compat`), you can keep the destination inside your organization ([LLM setup & cost](LLM-en)).
- With `mask_ips=true` on the server, the LLM is expected to be unable to name a target IP, so no blocking or similar proposals would be
  created from the LLM (an inference from the code; the behavior is unverified).

### What notifications contain

| Notification | Content |
|---|---|
| Alert | Title (up to 200 characters), description (up to 600 characters), source IP, category, rule ID, AI score |
| Incident | Title, source IPs (5 in the text, up to 20 in the webhook `data`), actor type, AI score, number of alerts, attack stage, **summary (up to 600 characters; only with `notify.include_summary=true`)** |
| Approval request for a response action | Action type, target IP, TTL, proposer, **reason (up to 500 characters; only with `notify.include_summary=true`)** |

- Event bodies, queries and headers are not included. However, alert titles and descriptions can contain fragments of attacker-controlled strings, such as paths and parameter names.
- Incident summaries and action reasons can be text written by the LLM during triage. Because the LLM may write personal items from the evidence, they are not included by default (`notify.include_summary=true` includes them; how often this happens with a real LLM is unverified).
  When included, they are labelled "AI summary (unverified)" (when an LLM answered; "Generated summary (unverified)" for a rule verdict) / "Reason (AI, unverified)", and URLs in them (`https://...`, `www....`) are replaced with `[URL removed]` for every destination, webhooks included (#229).
- With `notify.include_source_ip=false`, source IPs and IP / CIDR action targets are shown as `(hidden)` (and removed from the webhook `data`).
- In Slack, Discord and email, URLs in the text are made non-clickable (`hxxps://`) and Discord formatting (links, emphasis) is disabled.

## Retention

- **Automatic deletion is enabled by default** (`retention.*`, [Configuration reference](Configuration-en)). Default values (initial estimates; adjust them to your environment):
  events 30 days, actor sessions 30 days, LLM call records 7 days for the bodies (input and response) and 90 days for the row itself, alerts and
  closed incidents 180 days. **The audit log, the Deception trip history and the read access log are not deleted by default** (0 = unlimited).
  Open incidents, proposed or active responses, and the events and alerts that are the evidence for Deception trips are not deleted even past their period.
- **Right after an update, old data is deleted**: for the first 60 minutes after startup nothing is deleted, and the number of rows scheduled for deletion is logged. To check beforehand, run `tokiwa retention run --dry-run`.
- When free disk space runs low, bodies are trimmed first with a shorter retention, and when it drops further, new events are stored without the raw body and headers (tag `storage_degraded`; [#171](https://github.com/JUCK-Kurohasu/TOKIWA/issues/171)).
- Deleted data can remain for a while in backups, in free pages inside the SQLite file, and in PostgreSQL dead tuples (to return space to the OS, use `tokiwa retention vacuum` and the like).
- Data for a given IP address, AI session or everything before a given time can be deleted with the CLI `tokiwa data purge` (see "Handling requests from data subjects" below).
- The UI and API can delete only users, API tokens, rules, assets, deception assets, copilot conversations, port
  baselines and notification channels.
- Deleting a copilot conversation leaves the LLM call records (`llm_calls`) made in it. Deleting a deception asset leaves its trip records.
- While they cannot reach the server, the Gate and Agent queue events **in memory** (Gate up to 10,000 by default, Agent up to 50,000; nothing is written to disk).
- Data lives in the DB at `database.url` (default `./data/tokiwa.db`). New SQLite files and data directories that TOKIWA creates are
  owner-only (0600 / 0700), as is the login signing key `secret.key`; existing files and directories are left as they are. DB backups contain the same data.

## Who can see it

### By role (API permissions)

The role table in the [Web UI guide](Web-UI-en) describes which operations each role can perform. Which data each role can read is
decided by the API permissions below (items the UI does not show can still be fetched through the API).

| Data | `viewer` | `analyst` | `admin` |
|---|:-:|:-:|:-:|
| Raw events (body, query, header values, `raw`, host process command lines) | masked¹ | ✅ | ✅ |
| Event source, destination, method, host, path, status, User-Agent | ✅ | ✅ | ✅ |
| AI sessions (source IP, User-Agent; events inside follow the first row) | ✅ | ✅ | ✅ |
| Alerts (including the matched text in `details`; evidence events follow the first row), incidents (summary, triage result) | ✅ | ✅ | ✅ |
| Deception trip records (token value masked for viewers), response actions (target IP, reason) | ✅ | ✅ | ✅ |
| LLM call list (purpose, cost, status; no prompt or response text²) | ✅ | ✅ | ✅ |
| Using the copilot (its tools can search events and more) | —³ | ✅ | ✅ |
| LLM call prompt and response text | — | — | ✅ |
| Other users' copilot conversations, read access log (`GET /api/v1/audit/access`) | — | — | ✅ |
| Audit log, user list, notification channel settings | — | — | ✅ |

- ¹ For `viewer`, the query, body, header values (other than User-Agent, Host, Content-Type, Accept, Content-Length), the query part of
  the Referrer, `raw`, log lines from sensors other than the Gate, command lines and LLM-app prompts are replaced with
  `[redacted: analyst role required]`. Paths stay visible (take care if your application puts personal data in paths).
- ² For a refused chat, the list's `error` field holds the first 500 characters of the model output.
- ³ The default is `copilot.min_role: analyst`; set it to `viewer` to let viewers use it. Each user can send up to `copilot.messages_per_minute` messages per minute (default 6); `copilot.messages_per_day` adds a daily cap (default 0 = unlimited). Users who may not use it do not see Copilot in the sidebar.
- The live stream (`GET /api/v1/stream`) sends every signed-in user the content of alerts (including `details`), incidents and response actions,
  and deception trips (source IP). Events are sent only as counts; LLM prompts and responses are not sent.
- **Read access log**: lists and details of events, AI sessions, alerts and incidents, lists of deception trips, LLM call details and copilot tool runs are recorded in `access_log`
  (who, which view, which filter, how many rows; repeated reads by the same user with the same filter are folded into one row per 5 minutes).
  Admins can see it under **Settings → Read access**. It is not deleted by default (`retention.access_log_days` = 0; if set, the oldest rows are deleted).
  On a clean shutdown the count of the last window is also written out, but a forced kill can lose what was added in the last window.
  Login success and failure, logout and first-run setup go to the audit log.

### Who can see it outside TOKIWA

- Anyone who can read the DB file and its backups (OS users, backup administrators)
- The LLM provider (for what was sent)
- Notification destinations (Slack, Discord, mail servers, webhook receivers) and the members of those channels
- Administrators of the hosts running the Gate / Agent (while events are in memory before being sent)

## Handling requests from data subjects

Data for a given IP address, AI session or time range can be exported and deleted with the CLI on the server host (there is no UI or API for it).

- **Find**: events can be filtered by source IP (`GET /api/v1/events?source_ip=...`) or by a substring of the path or User-Agent (`q=`).
  No API searches inside bodies or queries.
- **Export**: `tokiwa data export --ip 203.0.113.7 --out subject.jsonl` (`--cidr` / `--session` / `--before` also narrow it; the output file is 0600).
- **Delete**: `tokiwa data purge --ip 203.0.113.7` only shows how many rows would change, per table and per field (dry run). Add `--yes` to apply.
  - Events, AI sessions and deception trip records are deleted row by row.
  - Alerts and incidents keep their row. Structured fields lose the subject (matching `source_ips` / `entities` entries are removed, an alert's `source_ip` and `details` are cleared); in free text (titles, summaries, the LLM's analysis text) the subject is replaced by `[purged]`.
  - Copilot conversations and messages (including tool results) and the filters in the access log are replaced the same way.
  - `llm_calls` keep the cost record; only the prompt and response text is cleared (rows whose text contains the IP, and rows of related alerts; bodies also expire after 7 days by default).
  - IPs inside free text are parsed and compared, so IPv4-mapped and expanded IPv6 spellings are found (`10.0.0.1` is not confused with `10.0.0.10`). Other notations such as hex or integers are not found.
  - Export and purge (including dry runs) are written to the audit log as `data.export` / `data.purge`, but **the IP or session id is not written in plaintext** (a keyed hash). `tokiwa data audit-lookup --ip 203.0.113.7` answers "was this IP purged or exported before". Entries written in plaintext before #236 are not rewritten; age them out with `retention.audit_days`.
- **What this does not remove**: there is no search or deletion by identifiers other than IP and session (such as login IDs). Events where the IP appears only
  as the destination, the record of response actions (`response_actions`), queued notifications, the audit log, DB backups and anything users saved elsewhere are out of scope.
  Check the DB directly if needed (see "Where data is copied inside the server" above), and stop the server and take a backup before editing the DB by hand.
  Display-time IP pseudonymisation is not implemented (to be decided in the P10 policy ADR).
- **What was sent outside**: content sent to the LLM provider or notification destinations cannot be recalled from TOKIWA.

## Points for operators to check

Which laws and rules apply, and what they require, must be determined by the organization that deploys TOKIWA, with experts where needed.
The following is a list of general points and is not exhaustive.

- **Purpose of use**: Do you need to specify, notify or publish that data about users of the protected app (form input, IP addresses, etc.) is used for security monitoring?
- **Minimal collection**: Is storing bodies (`gate.capture_body_bytes`) necessary? Which fields need not be stored (`gate.capture_omit_fields`)? Are there unnecessary items in log formats or headers?
- **Providing data to others**: Does sending to the LLM provider or notification services count as outsourcing, provision to a third party, or a transfer abroad? What are the recipients' retention periods and conditions for secondary use?
- **Retention period**: How many days to keep data. Decide whether the default retention periods (`retention.*`) are enough, and how to handle what is not deleted by default, such as the audit log.
- **Access rights**: Who gets `viewer` or higher. Manage access on the assumption that reads are not recorded.
- **Security measures**: Permissions and encryption of the DB file and its backups. API keys entered in the UI are stored in the DB in plain text.
- **Requests from data subjects**: Procedures and deadlines for requests for disclosure, correction, deletion, suspension of use, etc.
- **In case of a leak**: Know, based on this page, which tables and which external destinations hold data.
- **Employee monitoring**: Internal rules and notice when the host sensor or the Gate records employees' communications or activity.
- **Deception**: The wording and placement of decoys and AI canaries ([Deception (Mirage)](Deception-en)).

## Related pages

- [LLM setup & cost](LLM-en): provider and redaction settings
- [Connecting sensors](Sensors-en): Gate and Agent settings
- [Configuration reference](Configuration-en)
- [Web UI guide](Web-UI-en): roles and screens
