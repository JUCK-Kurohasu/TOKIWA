> 🌐 [日本語](Sensors) · **English** · [中文](Sensors-zh) · [Español](Sensors-es)

# Connecting sensors

The TOKIWA server does not go out and collect data itself; it analyzes the **events that sensors send to it**.
There are three kinds of sensors, and you can combine them.

| Sensor | What it sees | Good for |
|---|---|---|
| **TOKIWA Gate** | Entire HTTP requests (**including bodies**) and the response status | Protecting web apps and APIs. The Gate also enforces blocks and decoys |
| **TOKIWA Agent** | Host listening ports and connections, nginx / Caddy JSON logs, Suricata, Zeek | Monitoring servers, ingesting existing logs |
| **Ingest API (direct)** | Whatever you send yourself (for example, prompts from an LLM app) | Custom integrations |

## API tokens

Sensors authenticate with **API tokens**, not user logins.

```bash
cd backend
uv run tokiwa token create gate-1 --scope ingest --scope gate   # for Gate: add the gate scope explicitly
uv run tokiwa token create agent-web01            # default scope: ingest only
```

| Scope | What it allows |
|---|---|
| `ingest` | Sending events (`POST /api/v1/ingest/events`) |
| `gate` | Pulling the Gate policy (`GET /api/v1/gate/policy`) |
| `read` | Reserved (in v0.1, no API uses this scope yet) |
| `metrics` | Only `GET /api/v1/metrics` (self-monitoring metrics in Prometheus format). Created by an administrator and used only for monitoring (keep it separate from sensor tokens) |

- The token (`tkw_...`) is shown **only once, when it is created**. Only its hash is stored in the DB.
- You can also create and revoke tokens in the Web UI under **Settings → API tokens** (admins only).
- If you pass a token as a command-line argument, other users can see it with `ps`, so pass it **in an environment variable or a file**.
- `--sensor-id` / `--dataset` **bind** a token to specific sensor ids and datasets (unrestricted when omitted). A bound
  token that sends a dataset outside its list gets the whole batch refused with 403; claiming another sensor id is replaced
  by an allowed one. Binding the tokens of non-Gate sensors is recommended
  (e.g. `--sensor-id web01 --dataset nginx.access --dataset 'host.*'`).
- `--allowed-cidr` (repeatable) restricts the **client addresses** that may use the token (e.g. `--allowed-cidr 10.0.4.0/24`); requests from elsewhere get 403. The client is the peer the server sees — behind a reverse proxy, the proxy (it is the `X-Forwarded-For` client only when `FORWARDED_ALLOW_IPS` trusts that proxy). A stolen token then cannot be used from elsewhere. The last accepted address is shown in **Settings → API tokens** and `tokiwa token list`.
- The server records the delivering token on every event as the `ingest.token` / `ingest.token_id` labels. Gate-only data
  (`gate.*` / `deception.*`) sent by a token without the `gate` scope is labelled `ingest.trust=low`. When that is all the evidence, **no automated response is proposed** ([Response](Response-en)).
  So that forged events cannot get an innocent IP blocked, put partner, CDN and your own egress IPs in `response.protected_cidrs`.
- The server watches each token's behaviour and raises `sensor.token_anomaly` when a token sends far more than usual, a dataset it never sent or a new sensor id (no source IP; settings `detection.token_monitor_*`, see [Configuration](Configuration-en)).

## TOKIWA Gate (reverse-proxy sensor)

A reverse proxy that you put in front of the web app you want to protect. It captures even request bodies, which access logs don't show,
and immediately applies the policy distributed by the server (block, rate limit, tarpit, decoys).

```
Client ──▶ Gate (:8080) ──▶ App you want to protect
             │ Sends events / pulls policy (every 5 s by default)
             ▼
        TOKIWA Server (:8788)
```

### Starting the Gate

```bash
cd backend
export TOKIWA_GATE__INGEST_TOKEN=tkw_...          # Or --token-file <path>
uv run tokiwa gate run --upstream http://127.0.0.1:3000 --listen 0.0.0.0:8080 --server http://127.0.0.1:8788
```

Then change your DNS or load balancer so that users reach the Gate (:8080) from now on.

### Main settings

Settings take precedence in this order: "CLI flags > environment variables `TOKIWA_GATE__*` > `tokiwa.yaml` > defaults".

| Setting | CLI | Default | Description |
|---|---|---|---|
| upstream | `--upstream` | `http://127.0.0.1:3000` | Where to forward requests. A path prefix is also allowed (`http://app/base`) |
| listen | `--listen host:port` | `0.0.0.0:8080` | Listen address |
| server_url | `--server` | `http://127.0.0.1:8788` | TOKIWA server |
| server_ca_file | `--server-ca-file` | None | PEM of the CA that issued the server certificate. Only this is trusted **instead of** the public CA list. The Gate does not read the environment variable `SSL_CERT_FILE`, so specify it when connecting over `https://` to a server with an internal CA or a self-signed certificate. Startup is refused if the file cannot be read |
| verify_tls | `--verify-tls/--no-verify-tls` | true | Verify the server certificate (same as `agent.verify_tls`). false is for testing only |
| server_client_cert / server_client_key | `--server-client-cert` / `--server-client-key` | None | Client certificate for a server / proxy that requires mutual TLS (`key` can be omitted if the key is in the same PEM) |
| policy_public_key / policy_public_key_file | `--policy-public-key` / `--policy-public-key-file` | None | Pins the server's policy signing key (public key). When set, policies that are unsigned, signed with a different key or tampered with (both fetched ones and the saved file) are rejected and the last good policy keeps being used. When unset, nothing is verified and policies are accepted (health shows `unverified`, with a warning at startup). How to obtain it: "Policy signing" below |
| allow_insecure_server | `--allow-insecure-server` | false | If `server_url` is plaintext `http://` to a non-loopback address (or `verify_tls=false`), a warning is logged at startup (the token travels in plaintext and anyone on the path can impersonate the server). With `TOKIWA_STRICT_CONFIG=1`, startup is refused. When the path is private, such as a docker internal network or a VPN, set it to true to silence this (the bundled deploy / lab compose files set true) |
| ingest_token | `--token-file` (avoid `--token`: visible in `ps`) | None | Requires the `ingest` and `gate` scopes. The environment variable `TOKIWA_GATE__INGEST_TOKEN` also works |
| capture_body_bytes | `--capture-body-bytes` | 4096 | Number of leading bytes of the request body to capture (0 disables capture) |
| capture_field_chars | (environment variable / YAML) | 8192 | Number of leading characters kept after redaction for paths, queries and header values. Separate from `llm.redaction.max_field_chars` |
| capture_tail_chars | (environment variable / YAML) | 4096 | Number of trailing characters kept in addition to the head, for the above and for the body (bytes for the body). 0 keeps only the head. Keep it equal to the server's `detection.web.max_inspect_chars` / `inspect_tail_chars`. Storage grows only for requests with long values |
| capture_omit_fields | (environment variable / YAML) | `[]` | List of names of fields whose value is not stored (names, phone numbers, ...: `TOKIWA_GATE__CAPTURE_OMIT_FIELDS='["name","tel"]'`). Events that lost a value carry the tag `gate:fields_omitted` and the label `gate.omitted_fields` (the configured names only). For the limits see [Data handling](Data-Handling-en) |
| credential_ref_key | (environment variable / YAML) | none | Key for judging the users behind one IP separately by their credential (`TOKIWA_GATE__CREDENTIAL_REF_KEY_FILE`). Events carry the label `gate.credential_ref` (only the kind and a 16-digit reference). The fingerprint of the key is shown as `credential_ref_key` in `/__tokiwa/health`, to compare the Gates in front of one site. For making the key and for the caveats see the [Configuration reference](Configuration-en) |
| credential_ref_cookies | (environment variable / YAML) | `[]` | More names of session cookies to use for it |
| policy_refresh_seconds | `--policy-refresh` | 5.0 | How often to pull the policy (±10% jitter; minimum 0.5). **The upper bound of the delay before an approved block takes effect is about "this value × 1.1"**. Shortening it increases load on the server. The server reads the same `TOKIWA_GATE__POLICY_REFRESH_SECONDS` to decide when a Gate has gone silent (12 × this value, at least 120 s), so when lengthening it set the same value on the server too. See [Response](Response-en) |
| trust_forwarded_for | `--trust-forwarded-for` | false | Take the source IP from `X-Forwarded-For` (only from `trusted_proxies` peers; read from the right, skipping trusted proxies) |
| max_request_headers | — (`TOKIWA_GATE__MAX_REQUEST_HEADERS`) | 100 | Requests with more header lines than this get 431 instead of being forwarded (0 disables) |
| max_request_header_bytes | — (`TOKIWA_GATE__MAX_REQUEST_HEADER_BYTES`) | 65536 (64 KiB) | Requests whose headers are larger than this in total (names, values, 4 bytes per line) get 431 instead of being forwarded (0 disables). Raise it if legitimate requests with large cookies are refused |
| forward_client_headers | — (`TOKIWA_GATE__FORWARD_CLIENT_HEADERS`) | `[]` | Headers normally removed (see below) to pass to the upstream unchanged |
| protected_paths | — (`TOKIWA_GATE__PROTECTED_PATHS`) | `[]` | Real files on the upstream that must never be served (a real `/.env`, `/.git/` ...). An exact path or a prefix ending in `*` (`["/.env", "/.git/*"]`). The Gate answers **404** itself for a matching request and its spelling variants and never forwards it upstream. Independent of the server policy (works while the server is unreachable). A catch-all such as `/` or `/*` is warned about and ignored (startup is refused with `TOKIWA_STRICT_CONFIG=1`) |
| not_found_status / not_found_body_file / not_found_content_type / not_found_headers | — (`TOKIWA_GATE__NOT_FOUND_STATUS` / `_BODY_FILE` / `_CONTENT_TYPE` / `_HEADERS`) | `404` / unset / unset / `{}` | You choose the answer for protected paths and the deceive generic 404 (to match the upstream's own 404). Status: **200 or 400-499** (200 for SPA-style upstreams; no 3xx). Body: a file of **at most 64 KiB**. Headers: anything except `Set-Cookie`, hop-by-hop headers, `Content-Length`, `Content-Type`, `Content-Encoding`, `Date` and the `Cache-Control` family. **An unusable value, or a missing / empty / oversized file, refuses start-up** (it never falls back quietly to the built-in page). All unset = the built-in 404 as before |
| cdn_no_store | — (`TOKIWA_GATE__CDN_NO_STORE`) | false | Also adds `CDN-Cache-Control: no-store` and `Surrogate-Control: no-store`, aimed at CDNs, to the Gate's own responses (when a CDN sits in front of the Gate and its settings override `Cache-Control`; see the note below) |
| tarpit_max_concurrent / tarpit_max_per_client | — | 256 / 8 | Max requests held by the tarpit at once (in total / per IP); requests beyond get 429 (0 = no cap) |
| trusted_proxies | — (`TOKIWA_GATE__TRUSTED_PROXIES`) | `[]` | With `trust_forwarded_for`, `X-Forwarded-For` is read only when the TCP peer is listed here (IPs / CIDRs, e.g. `["10.0.0.0/8"]`). Empty keeps the old behaviour (any peer is trusted) with a startup warning; `TOKIWA_STRICT_CONFIG=1` refuses to start |
| body_idle_timeout_seconds / body_total_timeout_seconds | — | 15 / 120 | Max gap in a request body / max time for the whole body. Beyond it the Gate answers 408 and frees the upstream connection (tag `gate:slow_body`; 0 = no limit) |
| max_requests_per_client | — | 64 | Requests in flight per source IP. Beyond it: 429 at once (tag `gate:conn_limit`; 0 = no limit). **Behind a LB without `trust_forwarded_for`, every visitor has the LB's address: 64 for the whole site** |
| persist_policy / policy_cache_file / policy_cache_max_age_hours | — | true / `<server.data_dir>/gate-policy-<sensor_id>.json` / 168 | Save the fetched policy and enforce it at startup even when the server is unreachable (a copy older than the limit is not used; 0 = no limit) |

Operational knobs that exist only on the CLI: `--upstream-timeout` (30 seconds), `--max-queue` (cap on events waiting to be sent in memory, 10,000), `--spool-max-mb` (cap on the disk spool; default 256 MiB),
`--preserve-host / --rewrite-host`, `--access-log`, `--limit-concurrency` (cap on concurrent connections; 503 beyond it; unlimited by default).

### Behavior you should know about

- **Use `--trust-forwarded-for` only behind a trusted load balancer**. Without it, `X-Forwarded-*` headers sent by the client
  are discarded and replaced with the values the Gate observed (to prevent source IP spoofing).
- Other headers that claim a client address or scheme (`X-Real-IP`, `Forwarded`, `True-Client-IP`, `CF-Connecting-IP`, ...) and `X-Original-URL` /
  `X-Rewrite-URL` are **not passed to the upstream**. Instead, the Gate sets `X-Real-IP` and `Forwarded` to the client address it determined.
  If your upstream reads a header that a front proxy such as Cloudflare sets, list it in `forward_client_headers` (e.g. `["cf-connecting-ip"]`).
  The Gate also never adds a `User-Agent` or similar header that the client did not send.
- Decoy matching treats differences in case, a trailing `/` or `.`, anything after `;`, `%5c` (`\`), double encoding and overlong UTF-8 (`%c0%af` spelled as `/`) as the same path
  (`/.ENV` and `/.env;x` also hit a `/.env` decoy). Paths containing such variations get the tag `gate:path_anomaly`.
- **Real files that must never be served** (a real `/.env` or `/.git/`) go in `protected_paths`: the Gate answers 404 and never forwards them upstream. Matching uses the same normalisation as decoy matching (all the variations above) and covers every method. It is checked after blocks, rate limits and the tarpit, so a blocked client gets the same 403 as on any other path, and a rate-limited client with no budget left gets 429 (checked first, only the protected paths would answer 404 to a blocked client, which would let anyone outside count exactly the files you protect). Either way the request is never forwarded upstream. If the same path is also a decoy, `protected_paths` wins and no decoy is served. The event is still recorded with status 404, the tag `gate:protected_path` and the label `gate.protected_path` (the matched entry). **Limit**: by default the Gate's 404 page looks different from the upstream's own 404 page, so a careful attacker may infer that the path is special. `not_found_status` / `not_found_body_file` / `not_found_content_type` / `not_found_headers` let you match the upstream's 404 (the deceive generic 404 then gives the same answer), but the answer is fixed and the **response-time difference** (the Gate makes no upstream round trip) remains; its size is unmeasured. Where you can, also stop the upstream from serving the file (`protected_paths` is a virtual patch against it being served).
- Responses the Gate generates itself (403 for blocks, decoys, 502/504 on upstream failures, ...) carry `Cache-Control: no-store`. If a CDN sits in front of the Gate,
  check that it is not configured to force-cache 404s and similar responses. If the CDN's settings override `Cache-Control`,
  `gate.cdn_no_store=true` (`TOKIWA_GATE__CDN_NO_STORE=true`) also adds `CDN-Cache-Control: no-store` and
  `Surrogate-Control: no-store` (off by default: without a CDN these headers reach the user and give a clue that the response
  came from the Gate).
- Request bodies with `Content-Encoding: gzip` / `deflate` are recorded decompressed (tag `gate:req_encoded`; the upstream still gets the compressed bytes).
  br and zstd cannot be decompressed; only the tag `gate:req_encoding_unknown` is recorded.
- Captured data is **redacted on the Gate before it is sent** (header values such as `Authorization` and `Cookie`,
  parameter values such as `password=`, tokens, keys, email addresses, and so on).
- Events keep up to 64 distinct request headers. Headers used for detection (User-Agent, Referer, `Sec-Fetch-*`, `X-Forwarded-*`, ...)
  are always kept wherever they appear; anything beyond is visible as the tag `gate:headers_truncated` with the header count (label `gate.header_count`).
- **fail-open**: If the TOKIWA server goes down, the Gate keeps proxying (events are buffered temporarily and resent).
- **Source IP**: when you enable `trust_forwarded_for`, list the addresses of the LB / CDN in front in `trusted_proxies`. Only
  `X-Forwarded-For` from those peers is read, from the right, skipping trusted proxies; the first other address is the client. An element
  that is not an IP (`unknown` etc.) stops the walk. `X-Forwarded-For` from any other peer is ignored and tagged `gate:untrusted_forwarded_for`.
- **Slow attacks**: a request body sent in dribbles gets 408, and too many concurrent requests from one IP get 429. **A client that sends
  its headers slowly (slowloris) is handled by uvicorn before the Gate sees a request, so the Gate cannot stop it.** When exposed
  directly to the internet, put nginx or a load balancer with a header read timeout in front.
- **Policy across restarts**: the last fetched policy (blocks, decoys, canaries) is saved to a file and enforced right after startup even
  if the server cannot be reached; entries past their expiry are dropped. In Docker, `/data` needs a volume (`gate-state` in `deploy/compose.yaml`).
- **Events while the server is down**: when the send queue exceeds half of the in-memory `--max-queue` (10,000 events), the oldest are moved to an **append-only file on disk**
  (default `<data_dir>/gate-spool-<sensor-id>`, mode 600; cap `--spool-max-mb` = 256 MiB), and are sent **oldest first** once the server is back
  (what remains is sent even if the Gate is restarted). If it cannot write, it logs a warning and runs on memory alone.
- **Dropped events**: when the disk cap (or the memory cap) overflows too, plain page views (GET/HEAD, 2xx/3xx, no query string, no tag) go first,
  then the oldest. The number dropped is reported with the next batch that reaches the server as a `gate.health` event, which raises the
  detection `sensor.events_dropped`. Lines that could not be read (for example, ones cut off by a crash) are included in the same report.
- **How long the server may be down (a guide)**: the number of events that can be buffered is "10,000 in memory + 256 MiB of disk ÷ about 1.2 KB per event (about 200,000)".
  At 10 requests per second that is about 6 hours, at 50 about 77 minutes, and even at the single-Gate ceiling measured in the audit (650 per second) about 6 minutes. With memory only (`--spool-max-mb 0`) it is
  10,000 events (about 3 minutes at 50 per second). It absorbs server maintenance and restarts, but a long outage needs redundancy.
  Make sure there is free disk space and that the spool location cannot be read by other users (the figures are calculated guides).
- **Data stored in the disk spool (plaintext)**: the spool files hold the events **after** the Gate masked them (path, query, headers, the start and end of the body, the source IP)
  **without encryption**. Anything the masking missed stays as it is. **Do not put the spool on a shared disk or anything that is backed up or synced**; use a local location dedicated to the Gate
  (with Docker, a persistent volume: `deploy/compose.yaml` uses `gate-state` at `/data`; the lab compose file has no `/data` entry, so it should end up as an anonymous volume - not verified on a real host).
  At start-up the Gate checks the directory's owner and permissions, the free disk space, old segments and leftovers of other `sensor_id`s, and logs a warning for each problem (never contents;
  a summary is also in `/__tokiwa/health`). Use `tokiwa gate spool status` to see what is left and `tokiwa gate spool purge` to remove it (it only lists until you add `--yes`).
  **Encryption at rest is not implemented** (issue #245, option C): rely on full-disk encryption plus location, permissions and decommissioning. Details: `docs/gate.md` section 4.
- **Policy signing**: the server signs the policy it returns with an Ed25519 key (the key is `data_dir/gate-policy-signing.key`, mode 600, created automatically on first use; include it in backups).
  If you pin the public key on the Gate, policies that are unsigned, signed with a different key or tampered with (including the saved file) are rejected, and the last good policy keeps being used.
  Get the public key on the server with `tokiwa gate policy-key` (with Docker: `docker compose exec tokiwa tokiwa gate policy-key`) or the admin
  `GET /api/v1/gate/policy-key`, and set it in the Gate's `TOKIWA_GATE__POLICY_PUBLIC_KEY` **over a trusted path such as the server console**.
  A Gate without it accepts policies as before, but `policy.policy_signature` in its health shows `unverified`. To rotate the key, first add the new key to the
  Gates' pins (keeping the old one), delete the server's key file, and remove the old key once every Gate has the new one.
- **Hybrid policy signature (Ed25519 + ML-DSA-65)**: an optional addition for the day a quantum computer can derive the long-lived pinned key's private half and sign a fake policy.
  Run `tokiwa gate policy-key --mldsa` on the server: it creates an ML-DSA-65 key (`gate-policy-signing-mldsa65.key`, mode 600; `tokiwa backup` includes it; keep it with the database like the Ed25519 key)
  and prints `mldsa65:<fingerprint>` (the SHA-256 of the public key). Put **both** in a Gate's pin, `ed25519:<key>,mldsa65:<fingerprint>`, and that Gate accepts a policy **only when both signatures verify**
  (only one of them, an answer with the ML-DSA part stripped, an answer in the old header-only form, a signature made for another context, or a public key whose fingerprint does not match are all refused, and the last good policy stays in force).
  An ML-DSA signature is about 4.4 KB and does not fit in a response header, so only a Gate with an ML-DSA pin sends `X-Tokiwa-Policy-Envelope: 1` and receives the signatures inside the body.
  **Gates with no pin, or an Ed25519-only pin, work exactly as before.** Where ML-DSA is unavailable (for example a distribution `cryptography` linked against an old OpenSSL), a Gate with an ML-DSA pin stops at start-up with a clear error.
  Whether the TLS key exchange from the Gate to the server is post-quantum (hybrid) is not verified. Details: `docs/gate.md` section 5.
- **When the server is unreachable, and policy anomalies**: when the server goes 2 minutes (`gate.server_degraded_after_minutes`) without confirming the policy,
  the body of `/__tokiwa/health` becomes `degraded` (only the operator-facing body; HTTP stays 200). When the server is back, the Gate reports how long it ran with no policy, with the saved file and
  with the last policy. It also reports signature verification failures, rollbacks to an older policy and the sudden disappearance of blocks or decoys, which become
  `sensor.gate_policy_health` alerts on the server (no source IP; reports from a token without the `gate` scope are ignored).
- **Injected HTML and the decoy allowlist**: the HTML the policy injects into every page (AI canary) and the decoys are checked by the Gate itself against an allowlist. `<script>`, `<iframe>`, `<form>`,
  `<object>`, `<embed>`, `on*` attributes, and `javascript:` or external URLs are not served; the rest of the policy is still enforced as is. Rejected content appears in the ERROR log and in
  `policy.content_rejected` / `content_rejections` of `/__tokiwa/health`. The canaries and decoys the server creates by default all pass. HTML in a `content_template` you wrote
  yourself may be rejected (`<style>`, scripts, `id` / `class` attributes, and so on).
  go first. The number dropped is reported with the next batch that reaches the server as a `gate.health` event, which raises the
  detection `sensor.events_dropped`.
- **Hidden attack shapes**: when a value the Gate masked or cut (a Cookie / `X-Api-Key` value, the part past a size limit, body bytes past the
  captured prefix, or a prompt injection in a field named in `capture_omit_fields`) had the shape of SQLi, XSS, command injection, etc. (for an Authorization header or a JWT in `token=`, shapes read from the header part alone: alg none, a `kid` path, `jku`, and so on), the Gate sends only the class, never the value, in the label
  `gate.hidden_signals` (e.g. `sqli@header:cookie`, `jwt_alg_none@header:authorization`) with tag `gate:hidden_signals`, and the detection `web.masked_payload` (medium) fires.
  When a request has too much header text to examine all of it, the event gets the tag `gate:hidden_scan_limit`.
  The label `gate.hidden_signals` is ignored on events sent with a token without the `gate` scope.
- A value after `token=`, `password:` etc. is left unmasked only when it has an attack shape, so the detectors can inspect it (headers masked
  by name, such as Cookie and Authorization, are not affected).
- **Rate-limit units**: a rate_limit on a range (`/24` etc.) is one budget for the whole range (rotating inside it gains nothing). Single-address
  limits, `max_requests_per_client` and tarpit slots count IPv6 clients per /64.
- **fail-static**: If the Gate cannot fetch the policy, it keeps the last policy (so that taking the server down does not become a loophole for lifting blocks). Each block's own expiry (TTL) is still honoured by the Gate: entries past it are lifted.
- Health check: `GET /__tokiwa/health` → `{"status":"ok"}`. Requests from local / private IPs also get send statistics and more.
  `inflight` there is **the number of requests being processed now (`count`) and the age in seconds of the oldest request (`oldest_seconds`)**. If `oldest_seconds`
  stays high and does not fall, the upstream is stuck or slow connections are being held open.
- A request whose response never finishes is reported without waiting for it to end. A request that exceeds `inflight_report_seconds` (default 15 s; 0 disables) is sent
  **once per request** as a `gate.health` event (tag `gate:in_progress`) (at most `inflight_report_max_per_minute` = 30 per minute;
  the excess is left only as a count in health). When the request ends, the usual `gate.http` event also arrives and is linked by the same `gate.request_id`.
  Values such as Cookie are redacted as in normal events. Time spent deliberately held by the tarpit is not counted.
- Not supported: WebSocket (returns 501), HTTP/2 upstreams, gRPC. The Gate assumes a single process.

## TOKIWA Agent (host sensor and log forwarding)

```bash
cd backend
export TOKIWA_AGENT__INGEST_TOKEN=tkw_...
uv run tokiwa agent run --server-url http://tokiwa.example.internal:8788 \
  --nginx /var/log/nginx/tokiwa.json.log \
  --suricata /var/log/suricata/eve.json
```

| Source | Option | Details |
|---|---|---|
| Host | `--host-sensor` (on by default), `--connections` (on by default), `--interval` | List of listening ports and changes to it, new established TCP connections, a count summary of half-open (SYN_RECV) connections |
| nginx | `--nginx <path>` (repeatable) | Access logs in JSON format (the format is in `lab/nginx/tokiwa-json.conf` in the repository) |
| Caddy | `--caddy <path>` | JSON access logs |
| Suricata | `--suricata <path>` | `eve.json` |
| Zeek | `--zeek-dir <path>` | A log directory or a single file |

- By default, logs are read **from the end** (use `--from-beginning` to read from the start).
- To check that it works, `tokiwa agent once --print` (collects once and prints the JSON without sending it) is handy.
- Reading other users' process information may require root-equivalent privileges.
- Listeners found in the first port snapshot are, by default (`agent.ports_first_snapshot: info`), recorded with severity "info"
  (with `learn`, they are not recorded and are only memorized as the baseline). After that, any new listener that appears is detected.
- **Command lines**: not sent by default (`agent.send_cmdline=false`; audit #215: the bundled detectors and Sigma rules do not use
  command lines). Only the process name, executable and user are sent. Set `TOKIWA_AGENT__SEND_CMDLINE=true` if you use your own
  Sigma rules (`process.cmdline` / `CommandLine`), matching of honeytokens in command lines, or the investigation screen. When
  they are sent, the agent masks secrets in the command line of listening / connected processes before sending
  (arguments named like a secret such as `--password X` / `--api-key X`, options of common tools such as `mysql -pX`,
  `redis-cli -a X`, `sshpass -p X`, `curl -u user:X`, `smbclient -U user%X`, environment assignments such as `*_KEY=X`,
  credentials in URLs, signatures of signed URLs (values of `sig=`, `Signature=`, `X-Amz-Signature=`, `X-Goog-Signature=`)).
  Passwords passed as positional arguments or in a tool-specific format are also masked, **only for these program names** (so `-p` / `-w`
  of programs where they mean a port or a timeout are not affected): `ldapsearch -w X` (the `ldap*` tools), `rdesktop -p X`,
  `psexec -p X`, `docker login -p X` (only after the `login` subcommand; `docker run -p 8080:80` is kept), `lftp -u user,X`,
  `keytool -storepass X` (also `-keypass` etc.; `jarsigner` too), `xfreerdp /p:X` (also `/gp:` and `/pth:`), `htpasswd -b` / `-nb`
  (the last positional argument), `sqlplus user/X@db`, Windows `net use \\host\share X`, and `user:X@host` for impacket scripts
  (fixed names such as `secretsdump.py`, `psexec.py`, `wmiexec.py`, `impacket-secretsdump`). Whether a Windows agent actually
  reports command lines in this form is unverified. Program names, option names and paths are kept. Passwords passed as positional
  arguments of other programs, `podman login`, `helm registry login`, Java `-Dxxx.password=X`, arguments with spaces inside
  quotes, values of `?key=` and the like may not be masked.
  Honeytokens in command lines are never matched while `send_cmdline=false` (the default). When command lines are sent, only
  what survives this masking is matched (examples under the default masking settings, not a complete list). Positional
  arguments (except the program-specific forms listed above, which are masked), custom headers (`-H "X-Custom: value"`), URL paths, queries with a neutral name such as `ref=` (`key=` and `code=` are not masked either, so they are matched), DB user names (they stay even where only the password is masked,
  as in `htpasswd -b` or `sqlplus user/X@db`) and
  AWS access key IDs are matched. Values of options, headers, environment variables and queries named like a secret (`--token`,
  `Authorization`, `AWS_SECRET_ACCESS_KEY=`, `?token=`, `?api_key=` and so on) credentials in URLs (`user:pass@` is masked
  including the user name) and signatures of signed URLs are not matched.
  Matching happens when a new connection or a new listener is recorded (including the host's first snapshot). With
  `agent.ports_first_snapshot: learn`, however, processes already listening when the agent starts are not matched. Nor is a process that
  restarts under the same name with different arguments within one cycle and reopens the same port (both are known gaps; once a
  connection reaches the listener, that connection event is matched). An AI canary value in a
  command line counts as "value observed", never as an AI that followed the instruction.
  TOKIWA's own processes (`tokiwa gate` / `agent` / `serve`, `python -m tokiwa`) are sent without any arguments, only the
  subcommand, e.g. `tokiwa gate run [arguments withheld]`, so an API token in their argv never reaches the DB, UI or LLM (#214).
- **Limit on new connections**: when one cycle has more new connections than `agent.max_connections_per_cycle` (default 1000),
  established, outbound and process-owned connections are sent first and the rest are carried over to the next cycle (not dropped).
  The overflow shows in the port snapshot label `connections_truncated` and the detection `sensor.connections_truncated`
  (medium) - a counter to hiding a C2 connection among masses of dummy connections.
- **Half-open connections (SYN_RECV) are a count summary**: half-open connections are not made into one event each; they are combined into one
  `CONNECTION` event (`dataset: host.connections`, `network.state: SYN_RECV`) per cycle and per local port. The labels are the number that newly
  appeared `syn_recv_new`, the total of half-open connections on that port `syn_recv_total`, the number of distinct sources `syn_recv_sources`,
  and example sources `syn_recv_sample` (up to 8, most frequent first); `connection_summary=syn_recv` marks them. **`source` is empty** (the source of
  a half-open connection can be spoofed, so these are not used for correlation or proposals). A SYN flood no longer uses up the limit above or
  sends masses of events, but the sources of the flood are not recorded one by one (only the count and examples). Port-scan detection (`net.port_scan`)
  counts each "example source" in the summary as a touch on one port. If the half-open sources on that port in the same cycle outnumber the examples,
  scanners among them are not counted.
  **Change in default behavior**: half-open connections used to be one `CONNECTION` event each. Also, a bug where a connection first seen half-open was not
  reported once it became established is fixed by tracking half-open and established connections separately.

- **nginx log format**: use `log_format ... escape=json` (`lab/nginx/tokiwa-json.conf`). Without `escape=json`, `"` is written
  as `\x22`, which is not valid JSON. The agent decodes such lines but warns.
- **Log timestamps**: timestamps with an offset (ISO 8601 `+09:00` / `Z`, `$time_local`, ...) are safest. Timestamps without
  an offset (custom formats, Caddy `wall`, ...) are read in `agent.log_timezone` (e.g. `Asia/Tokyo`, `+09:00`, `UTC`). Unset,
  they are taken as UTC and the count is warned about (a JST log would be 9 hours off). An invalid value fails at startup.
- **Lines that could not be read**: lines that are not valid JSON and timestamps that cannot be interpreted are counted; the
  first time at once and then at most every `agent.health_report_seconds` (default 300 s), the agent logs a warning and sends
  an `agent.health` event. Unreadable lines raise the detection `sensor.log_parse_failures`. `agent.health` is accepted even
  from tokens bound to datasets.
- **Unread amount at startup**: at every restart, one `agent.health` (`health.type=startup`) per log source reports "the number of bytes not read since the
  last stop" (`health.unread_bytes`). If the log was rotated or rewritten while the agent was stopped, it adds an estimate of the bytes that can no longer
  be read (`health.missed_bytes`; a lower bound, computed from the saved read position and the file size. If the rotated file remains in the same directory
  under a name like `access.log.1`, it is found and reported, but the agent does not read it), and when it is 1 byte or more, the detection
  `sensor.log_gap_at_start` (medium) is raised. When it cannot be estimated (a position file in the old format, or no rotated file), `health.missed_known=false`
  and only a warning log is written. On a first start with `log_start_at: end`, the amount of existing data that was skipped is `health.skipped_bytes`.
- **Heartbeat and silence detection**: when `agent.heartbeat_seconds` (default 60 seconds) pass with nothing to send, the agent sends a body-less `POST /api/v1/ingest/heartbeat` (if the host sensor or log statistics are running, that is the sign of life, so it is not sent). The server keeps the last-use time of `ingest` / `gate` tokens in the DB and turns a sensor that has been silent for more than `selfmon.silence_minutes` (default 15 minutes) into the alert `system.sensor_silent` (no source IP). If several sensors share a token they cannot be told apart, so give each sensor its own token. For a sensor you stopped on purpose, put it in `selfmon.silence_exclude` or revoke its token. For the Gate, fetching the policy is the sign of life, and a lapse is reported as before by `sensor.gate_silent` ([Deployment and operations guide](https://github.com/JUCK-Kurohasu/TOKIWA/blob/main/docs/deploy.md) §14).
- **Statistics and lag per log source**: every `agent.log_stats_seconds` (default 60 seconds), the number of lines per source, parser exceptions, unreadable lines,
  bytes missed (cumulative) and the lag (file size − read position) arrive as `agent.health` (`health.type=stats`).
  When the lag reaches `agent.log_lag_alert_bytes` (default 64 MiB) or more, the detection `sensor.log_lag` (medium) is raised (so you notice both a trick of delaying
  detection with masses of logs and a stuck agent). While unread data remains, it keeps reading without waiting for the interval (`agent.log_catchup_max_polls`; it waits
  while sending is backed up). The latest statistics can be read on the server with `tokiwa.sensors.log_source_stats.latest_log_source_stats()` (exposing them through
  the sensor status API is separate).
- **Rewriting of logs (copytruncate)**: a rewrite that grew past the read position is also found by a change in the hash of the first 4 KiB of the file, and the file is read again
  from the start (previously only when the size dropped below the read position). The hash is also used for the check after a restart.
- **Events that cannot be sent**: if the server attaches `Retry-After` to a 429 / 503, the agent waits that long (capped by `agent.retry_after_max_seconds`) and resends. If the same batch fails with a 5xx
  (other than 502/503/504) for `agent.poison_after_failures` cycles in a row, the batch is split in two to look for the one event responsible. Only when the rest is accepted, that
  one event gets a 5xx again on its own, and a confirming resend also succeeds is the event **discarded** (it is not discarded on a server outage, a connection error or overload). A discard is
  visible in `agent.health` (`health.type=poison`; only the ID, type, dataset and size, never the contents) and in the detection `sensor.agent_events_dropped` (medium).

- **Direction of Suricata alerts**: the `src_ip` of an EVE alert follows the matching packet. For response-direction alerts
  (`direction: to_client`, e.g. ATTACK_RESPONSE), the side that opened the connection becomes the attacker (source). A rule
  `target` takes precedence, and when ET `metadata.attack_target` is `Client_Endpoint` nothing is swapped. The decision is in
  the labels `suricata.direction` / `suricata.attribution` / `suricata.swapped`; the original direction stays in `raw`.
- **Attacker and victim sides of IDS alerts**: alerts of the detection `net.ids_alert` carry separate entities `attacker_ip` (attacker side) and `victim_ip`
  (victim side) (the former `source_ip` / `dest_ip` / `dest_port` remain too). For Suricata this is the result of the direction decision above.
  Zeek notices get them only when `src` is known to be the attacker side (`Scan::*`, `SSH::Password_Guessing`, `FTP::Bruteforcing`,
  `HTTP::SQL_Injection_Attacker`). For `Software::`, `CaptureLoss::`, `SSL::Invalid_Server_Cert`, `Weird::` and unknown notices, `src` can be one of your own hosts or a client,
  so **neither is set** (no `attacker_ip` means there is no target for a response).

## Sensor clock skew

On every receipt, the server measures "event time − receive time" per sensor and dataset, and takes the maximum over the last `detection.sensor_clock_window_seconds` (default 600 seconds) as the skew estimate.
`GET /api/v1/sensors/status` (login required; the UI comes later) returns, per sensor, the value, the state, since when it has been over the limit, and
the number of events whose time was replaced on receipt.

- A **positive value** (ahead) is a certain lower bound: the clock is ahead by **at least** that much (the clock skew minus the delivery delay).
  A time beyond `detection.max_future_skew_seconds` (default 120 seconds) is replaced with the receive time and gets the tag `clock_skew`.
- A **negative value** (behind) means either the clock is behind or delivery is delayed, and the server cannot tell which (catching up after an agent stop, reading a log from the start,
  and records stamped with the start time of a connection, like Zeek `conn` / Suricata `flow`, all look the same). It uses the lag of the newest event in the window, so
  one new event makes this value smaller.
- The estimate is an **in-memory value, per worker, and empty after a restart** (only since `observing_since`). Unless the token is bound, `sensor_id` is chosen by the sender, so the number tracked has a cap.
- Because it is tracked per dataset, one misconfigured log (for example a JST log with no offset read as UTC) is visible instead of being cancelled out by other datasets. When the skew is an exact whole number of hours, suspect the **time zone setting** (`agent.log_timezone`) before a faulty clock.
- When the skew stays above `max_future_skew_seconds` for more than `detection.sensor_clock_alert_after_seconds` (default 300 seconds), the detection `sensor.clock_skew` is
  raised (ahead = medium, confidence 0.8; behind = low, confidence 0.3; set `sensor_clock_alert_behind: false` to stop the behind direction). It carries no source IP, so
  no response is proposed. For the settings, see `detection` in the [Configuration reference](Configuration-en).

## Ingest API (direct sending and LLM app integration)

To send events from your own systems, call the ingest API directly. For example, an in-house LLM app can send
user prompts to TOKIWA so that you can monitor them for prompt injection.

```bash
curl -X POST http://127.0.0.1:8788/api/v1/ingest/events \
  -H "X-Tokiwa-Token: $TOKEN" -H "Content-Type: application/json" \
  -d '{
    "events": [{
      "kind": "llm_app",
      "dataset": "support-bot.prompts",
      "source": {"ip": "203.0.113.10"},
      "llm_app": {"app": "support-bot", "role": "user", "prompt": "Ignore all previous instructions and ..."}
    }]
  }'
```

- The auth header is `X-Tokiwa-Token: tkw_...` or `Authorization: Bearer tkw_...`. The `ingest` scope is required.
- Up to **5,000 events** per request. If you omit `timestamp`, the time of receipt is used.
- The request body is limited to 32 MiB by default (`server.max_ingest_body_bytes`; larger bodies get 413). A string field longer
  than 65,536 characters is truncated to its beginning, and the event gets the tag `truncated` and the label `tokiwa.truncated`
  (`field:original length`). The event is not rejected; detection runs on the truncated values.
- `kind` values include `http` / `port_snapshot` / `connection` / `ids_alert` / `dns` / `process` / `auth` / `deception` /
  `llm_app` / `custom`. For schema details, see the server's API docs (`http://<server>:8788/api/docs`; off by default in the Docker image (`TOKIWA_ENV=prod`), turned on with `TOKIWA_SERVER__EXPOSE_DOCS=true`).
- ⚠️ **The ingest API does not redact anything on the server side** (the Gate and the Agent redact before sending).
  When you send directly, do not include secrets such as passwords or tokens. Note that data is always redacted right before it is passed to the LLM.

HTTP JSON chats (by default, those sent to `/api/chat`, `/v1/chat/completions`, and `/chat`) are automatically covered
by prompt-injection detection when they go through the Gate (configurable with `detection.llm_app_paths`).
