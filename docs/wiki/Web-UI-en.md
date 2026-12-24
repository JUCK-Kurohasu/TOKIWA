> 🌐 [日本語](Web-UI) · **English** · [中文](Web-UI-zh) · [Español](Web-UI-es)

# Web UI guide

Open the TOKIWA UI at `http://<server>:8788`. The sidebar on the left is divided into five groups.
Use the buttons at the top right to switch the **display language (Japanese / English)** and the **light / dark theme**.
Alerts and incidents update in real time (SSE).

Dates and times always carry a time zone name (for example `11/11/2026, 09:43:09 GMT+9`). The clock button at the top right (showing `JST`, `UTC`, …)
switches the **display time zone (browser local / UTC)**; the choice is remembered per browser. Hovering over a time also shows
the ISO 8601 value in UTC (for example `2026-11-11T00:43:09.000Z`). The API, raw (JSON) views, the Gate and logs always use UTC.
A custom time range on the Events screen is read in the display time zone as well.

## Roles (permissions)

| Role | What it can do |
|---|---|
| `viewer` | View only. Request bodies, query strings, header values, command lines and prompts in events are masked (`[redacted: analyst role required]`). Cannot use the Copilot by default (`copilot.min_role`) |
| `analyst` | Everything a viewer can do, plus running triage, updating incidents, **approving, rejecting, and reverting response actions**, editing deception assets, and more |
| `admin` | Everything. Manages users, API tokens, notification channels, and LLM settings |

The user you create first on the setup page is an `admin`. Add users under **Settings → Users**.

A login lasts 12 hours by default (`server.token_ttl_minutes`). **Log out** (top right) ends that user's logins on **every device**. Changing a user's password or role also ends their existing logins, so they sign in again. Admins can sign another user out everywhere with **Revoke sessions** under **Settings → Users** (for example when a login may have been stolen).

## Monitor

### Dashboard

An overview of the past 24 hours. Signals that come from AI agents are shown in **purple**.

- Top cards: alert count (by severity), open incidents, number of AI agent sessions, today's LLM cost and budget,
  **response actions awaiting approval**, and the number of matches between known exploited vulnerabilities (KEV) and your assets
- Activity: event and alert trends (6 hours to 7 days)
- Live feed: new alerts, incidents, and response action proposals that arrived after you opened the page
- Top sources, top rules, recent incidents

### Alerts

A list of individual detections. You can filter by status, severity, category, source IP, and AI score.
The detail view shows the events the detection was based on (evidence) and the LLM triage result, and you can re-run triage manually.
The alert detail's **Token / sensor that delivered the evidence** lists the tokens and sensors that sent the evidence events (newest 200), as in Response below.

Setting the status to **False positive** opens a dialog that decides what happens to recurrences (the bulk status change of the list does the same).

| Choice | Effect |
|---|---|
| Server default (preselected) | For `detection.fp_suppress_hours` (168 h by default), the same finding (same rule, matched signatures, path and source) is counted on this alert instead of raising a new one. No triage, notification or incident linking |
| Don't suppress | Recurrences raise new alerts as usual |
| Suppress for a number of hours / permanently | Changes the duration (permanent = until lifted) |
| Suppress for every source | The same kind of finding on this route and parameter goes quiet from any source. An attacker using the same shape is missed too, so use it only for legitimate input from many changing sources |

New signatures, another parameter or a higher severity are not suppressed. The detail of an alert marked false positive shows the
suppression made from it (expiry, how many it held back) and a **Lift** button. Changing the status back from false positive also lifts it (after a confirmation).

### Suppressions

The recurrence suppressions of alerts marked false positive and the **allowlists** for authorised vulnerability scans and load tests
(filter by kind, toggle expired / lifted). Suppressed findings raise no new alert, triage, notification or response proposal. **Lift** needs `analyst` or above.

**Create allowlist** is for `admin` only. A source CIDR and a duration in hours are required; rule ID and path are optional. **Leaving the CIDR empty** makes a route exception (below).

- The duration is capped by `detection.allowlist_max_hours` (720 h by default). Permanent allowlists are not possible.
- Ranges wider than IPv4 /8 or IPv6 /32 are refused.
- Handling is "Record as info" (default: still listed, but no triage, notification or proposal) or "Don't record" (count only).

- **Route exception (source-agnostic)**: leave the CIDR empty and give **both the rule ID and the path** (an all-rules or all-paths exception cannot be created). When one feature of a CMS or a code-sharing page is a false positive, this avoids switching the detector off site-wide. You can narrow it by "location" (query / body / header / path / cookie) and "parameter name" (case-sensitive; if the same request has a hit in another parameter the exception does not apply and the alert is raised). A duration is required, creation is audited and the hit count is shown in the table. **It cannot be created for deception / AI-canary rules (`deception.*`, `ai_canary`) and never applies to them.** On that route an attacker's identical technique is invisible too, so keep the duration minimal.
- False-positive rate: under the detectors tab of the **Rules** page, the per-rule false-positive rate (last 7 / 30 / 90 days) is shown. It counts only alerts an analyst marked false positive, so it reads lower than the real rate.

### AI sessions

Units of behavior (sessions) grouped by **source + client fingerprint**. From behavioral features, TOKIWA estimates
"AI agent / automated scanner / human / benign" and assigns an AI score.

- List: AI score, classification, request count, error rate, path count, duration
- Detail: a timeline of requests. The interval since the previous request (ms) is color-coded into bands, "burst / intermediate / thinking pause / long",
  so you can see the **burst → pause → burst** rhythm typical of AI agents. The score breakdown (which features contributed) is also shown.
- Sites with several people behind one IP: with `gate.credential_ref_key` set on the Gate ([Configuration reference](Configuration-en)), each credential the site accepts is judged separately.
  A credential without suspicious requests gets a session of its own, and **Credentials** on its detail page links to the shared session of the address. A shared session with signs of an
  attack is judged on everybody's requests, as before.

### Hosts

Host information sent by TOKIWA Agent. Tabs: **Ports** (list of listeners), **Baselines** (allowlist) and **Sensors**.
Listeners that are not in the baseline are detected as "deviations".

The **Sensors** tab (`GET /api/v1/sensors/status`) shows the state of each sensor.

- **Clock skew**: per sensor and dataset, the difference between the event time and the time the server received it. "Ahead" is a certain lower bound: the clock is ahead by at least that value.
  "Behind" **cannot be told apart as a slow clock or a delivery delay** (replay after an agent stop, a log read from the start, and logs written when a connection ends, such as Zeek conn / Suricata flow, give the same value).
  "Unknown" means there was no event during the measurement window; it does not mean normal. This state is in the server's (worker's) memory and is emptied by a restart
  (the time in "measured from events received since …" on the screen is where it starts). "Alerting" marks a state in which the threshold has been exceeded for at least the configured time.
- **Log sources**: for each log the agent tails, the lag (unread bytes), the number of lines, parser errors, dropped bytes and the unread amount at startup. Dropped bytes are a **lower bound** (the real number may be higher);
  when the loss at startup is "unknown", the agent could not determine it. The report time is the agent's clock, and when reports stop for a while (3 times the report interval, at least 3 minutes) it is shown as "stale".

## Investigate

### Copilot

A chat where you can ask questions about TOKIWA's data in natural language (for example, "Which sources were classified as AI agents today?").
The tools the Copilot can use are **read-only**; it cannot change settings or execute response actions. If no LLM is configured,
it gives mock responses.

Because the LLM might follow instructions an attacker planted in telemetry, links in answers are handled as follows:

- Links inside TOKIWA open in the same tab only for known screens (alerts, incidents, sessions, events, …).
- External links are clickable only for https pages on allowed sites (NVD, MITRE, CISA, JVN, OSV, FIRST), and the real host name is shown next to the label.
  Anything else is shown as non-clickable text, together with its host name and "link disabled".
- When a label looks like a URL but differs from the real destination, a "label and destination differ" warning is shown.
- A link to a URL that appeared in a tool result of the same conversation (telemetry such as event bodies and paths, which an attacker can write) is not clickable,
  even on an allowed site (the reason is shown as "link disabled: from a tool result"). The same applies when the LLM joins a `host` + `path` that an event returns as separate fields into one URL.
  Differences in scheme (http / https), anything after `#`, the case of the host name, and a trailing `/` are treated as the same URL.
  When the server could not list all the URLs (more than 500), it fails safe and disables every external link.
  The same rule applies when you reopen a saved conversation. The reference links returned by `lookup_vuln` are also covered (open them from the vulnerability screen).
  If you do not want this, set `copilot.block_tool_result_urls: false`.

An admin can change the allowed sites at runtime from "Link domains" at the bottom left of the Copilot screen (one per line; recorded in the audit log as
`copilot.link_policy.update`). The format is the same as `notify.allowed_hosts` for notifications: `example.com` is that host only,
and `.example.com` is that domain and all its subdomains. Wildcards (`*`), IP addresses, schemes, ports and paths cannot be used.
Public suffixes such as `.co.jp` and shared hosting such as `.github.io` cannot be added on this screen (they can be in the config file, but this is
not recommended). "Reset to default" returns to `copilot.link_allowed_domains`. The API is `GET/PUT/DELETE /api/v1/copilot/link-policy`
(GET for all users, PUT/DELETE for admins).

### Incidents

Related alerts grouped by source, session, and entity.

- List: severity, status, **Actor attribution** (AI agent / human / scanner, and so on), AI score
  (attribution comes from rules and behaviour. Only when the rules cannot attribute is the LLM verdict used, and only to raise it to
  AI agent / scanner; an LLM verdict of "human" or "benign" does not change it)
- Detail: attack stage (kill chain: reconnaissance → initial access → …), LLM triage (summary, rationale, recommended response actions),
  the "evidence of AI involvement" cited by the LLM, and related alerts. You can set the assignee and update the status.
- "Sources by ASN" in the detail view: when ASN data is configured (`detection.asn_csv_files`), the incident's source addresses are listed per ASN. This is **display only**: one ASN holds many unrelated users, so it does not mean the same actor and is no basis for a response. When not configured, it says so.

The server verifies that the evidence (event IDs) included in the LLM triage refers to events that actually exist.

### Events

Search the raw ingested events. You can filter by type, dataset, source IP, host, time range, and keyword (path / User-Agent).

When a path, User-Agent, header or body contains **invisible characters or characters that reorder the display**
(the bidirectional control U+202E, the zero-width U+200B, …), each one is shown as `⟨U+202E⟩` in a warning colour and the row or event
gets a "Contains invisible / bidi control characters" badge (this defeats tricks such as showing `invoice⟨U+202E⟩fdp.exe` as `invoiceexe.pdf`).
The raw (JSON) view shows them as `\u202E`. Only the display changes; searches and filters use the original string.
This applies to the event list, event details, alert evidence, session details, and Copilot answers and tool results.

Events that arrived while free space on the storage was low (tag `storage_degraded`) show "Stored without its body because storage was nearly full"
(the raw record, request body, headers and LLM prompt are not stored; detection ran on the complete event before it was stored).
Half-open connections (SYN_RECV) from the host sensor arrive not as individual connections but as a **summary** event per port. The screen also shows it as a "SYN_RECV summary",
with the number of new ones, the total of half-open connections on that port, the number of distinct sources and example sources (up to 8; not all of them), and the source (source) is empty
(the source of a half-open connection can be spoofed). These two notes are shown in the event list and event details.

## Intelligence

### Intelligence

Vulnerability information and the results of matching it against your assets. Tabs: **Vulnerabilities** (merged from KEV / EPSS / NVD / JVN / OSV / GHSA),
**Asset matches**, **Advisories** (prioritized advice from the LLM), **News** (RSS), **Web research**
(0-day research by the LLM), **Sources**. For details, see [Vulnerability intelligence](Threat-Intel-en).

Advisories that GHSA / OSV withdrew (retracted as invalid, duplicate, …) are marked **Withdrawn** in the vulnerability list and detail
and in the asset matches (the whole vulnerability was withdrawn; exposures based on it were auto-closed). When only some advisories were
withdrawn and data from other sources such as NVD remains, the badge reads **Partly withdrawn**. Hover the badge for the withdrawn advisory
IDs and dates. The badge states the vulnerability's state; it does not prove why a given exposure was closed (the auto-close reason keeps its usual wording).

### Assets

Register the hosts you need to protect and the software running on them (product name, version, CPE). Registered assets are used for matching
against vulnerability information and for prioritizing incidents (whether a KEV entry applies).

Turning on **Protect from blocking** in the edit screen (off by default; `analyst` or higher) rejects blocks that overlap this asset's IP addresses at each stage: proposal, execution and Gate delivery.
Blocks that are already active are reverted (within 30 seconds). The switch goes through a confirmation dialog and takes effect separately from saving the form (it is recorded in the audit log).
Because there are cases where you want to block a compromised server of your own, attach it only to the assets that need it. Assets with it on show "Protected from blocking" in the list.

### Rules

- **Detectors**: enable / disable the built-in detectors (web attack signatures, AI behavior, deception, ports, and so on)
- **Sigma rules**: manage rules in Sigma format (25 bundled + any you add). When one of the 14 bundled web attack rules
  matches a request on which the built-in web detector of the same kind also fires, the two are merged (one alert, recorded
  in `details.corroborated_by`); if the detector is enabled but stays silent, the rule's alert is recorded as low. The rule
  keeps its own severity only while that detector is disabled
- **LLM proposals**: rules the LLM proposed based on vulnerability information. **They are not enabled automatically**; you review and adopt them

## Respond

### Response

A list of response actions proposed by the LLM, rules, and users. Tabs: **Awaiting approval** / **Active** / **History** / **Suppressions** (targets marked "do not re-propose" on reject or revert; lift them here).
Users with `analyst` or higher can approve, reject, and revert. For details, see [Response (approval workflow)](Response-en).

Information shown before approval (in the approval dialog and on the cards awaiting approval; for details, see "Information shown before approval" in [Response](Response-en)):

- **Step extension of the TTL**: if there was an earlier block on the same target, it shows "TTL extended to X because this is the N-th block". Auto-approved proposals are not extended, and this is shown too.
- **Impact estimate**: the number of other sessions, the number of other User-Agents and the number of users who logged in successfully ("unknown" if there are no authentication events; it does not mean 0 users). When a threshold is exceeded, it shows that the proposal is not eligible for auto-approval (this is a possible shared address, not a certainty). When the aggregation cap is reached, the figure is a lower bound.
- **Derived from X-Forwarded-For**: it warns when the evidence's source was decided from X-Forwarded-For. The header can be spoofed.
- **A path that does not go through the Gate**: when the target also appears in a dataset that does not go through the Gate, it shows "this path does not go through the Gate, so it is not blocked" (an aggregate at the time of the proposal).
- **History of expiry extensions**: the history of extensions of an active action's expiry by `response.extend_on_evidence` (off by default) (inside the fold-out of the card on the Active / History tabs).

Opening the link from a notification or from "Unreached notifications" under **Settings → Notifications** (`/response?action=<ID>`) shows that action at the top of the screen.

The approval dialog shows **which API token and sensor delivered the evidence** of the alert behind the action (for an action linked only to an
incident, up to 5 of its alerts), from the events' `ingest.token` / `ingest.token_id` labels. A sensor_id replaced by the token's binding
(`ingest.claimed_sensor_id`) is shown too. When the evidence contains **Gate / deception telemetry from a token without the gate scope**
(`ingest.trust=low`), a warning about possible forgery appears: a stolen token can forge the source IP and decoy trips, so confirm the source in
the Gate logs or other sensors before approving. Events without provenance labels (data from before the labels, or generated inside TOKIWA) are shown as "No provenance record".

### Deception

Manage decoys, honeytokens, AI canaries, and labyrinths, and view the records of anything that touched them (trips).
You can also preview what is served. For details, see [Deception (Mirage)](Deception-en).

## System

### LLM

- **Settings**: provider, models (fast / deep; a dropdown for Anthropic), daily budget, output language, API key (write-only). Includes a **Connection test** button
- **Usage**: daily cost, number of calls, and token counts (by purpose)
- **Call log**: an audit log of every LLM call. Admins can also see the redacted input and response bodies

For details, see [LLM setup & cost](LLM-en).

### Settings (admins only)

**Users**, **API tokens** (for sensors; shown only once when created), **Notifications** (Webhook / Slack / Discord / email),
**System** (status of the version, environment, DB, and LLM provider; detectors; config hash; readiness; data retention; list of background jobs and manual runs).
The config hash is a short hash of the static configuration (environment, config file, defaults): servers with the same hash
run with the same settings (secrets count only as set / unset, their values are not included; the startup log shows the same
value as `config_hash=`; #206).

**Unreached notifications** (admins only), under **Notifications**, is a per-channel record of approval requests and the like that did not arrive (by default "retrying + given up").
It shows the channel, the notification, the state, the number of tries, the next try and the last error, and those tied to an action link to the Response screen. "Given up" means it did not reach that channel.
The defaults of resending and of grouping approval requests of the same campaign (`notify.outbox_*` / `notify.proposal_group_seconds`) are in the fold-out of the same card
(the current values are decided by the server settings and cannot be changed from the screen).

**Readiness** (`GET /api/v1/health/ready`) on the **System** tab shows whether the server can accept telemetry right now, as the list of checks returned
(the names of the checks are not fixed. Each call makes one small write to the DB, and the screen refreshes every 60 seconds). **Data retention**
(`GET /api/v1/retention/status`) shows whether the periodic deletion is enabled, the free space (the pressure and degraded states), the last run, and the retention days (0 means unlimited).
The **Estimate of what would be removed** button counts how many rows would be deleted if the deletion ran now (it deletes nothing, and on a large DB it can take up to about 60 seconds, so it runs only when you press it).
When the free space shows "not measured", outside SQLite `retention.max_db_mb` or `retention.disk_path` is not set.
