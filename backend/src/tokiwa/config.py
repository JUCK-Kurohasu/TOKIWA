"""TOKIWA configuration.

Static configuration is loaded from (highest priority first):

1. Environment variables prefixed with ``TOKIWA_`` (nested with ``__``, e.g. ``TOKIWA_LLM__DAILY_BUDGET_USD=5``)
2. A YAML file pointed to by ``TOKIWA_CONFIG`` (default: ``./tokiwa.yaml`` if it exists; an empty value or
   ``/dev/null`` reads no file)
3. The defaults below

Mistakes do not fall back to the defaults silently (audit #161): unknown keys in the YAML file, ``TOKIWA_*``
variables that name no setting and a ``TOKIWA_CONFIG`` file that is missing or a directory are logged as WARNING
when the settings are first read (:mod:`tokiwa.config_diagnostics`), and refuse startup with
``TOKIWA_STRICT_CONFIG=1``. With ``env=prod`` (the image default) problems with the config file itself - a missing or
directory ``TOKIWA_CONFIG``, unknown keys in it - refuse startup unless ``TOKIWA_STRICT_CONFIG=0`` (audit #206):
those are almost always the operator's typo or a broken bind mount, while a stray ``TOKIWA_*`` variable may come from
the platform (CI, Kubernetes service links) and stays a warning. ``tokiwa config show`` prints the effective values
(secrets masked) and their source.

Runtime-editable settings (changed from the UI) are stored in the ``settings_kv`` table and overlaid by the
service that owns them (e.g. ``tokiwa.llm.settings``). Each module owns exactly one section class below;
add fields to *your own* section only, so parallel work does not conflict.
"""

from __future__ import annotations

import ipaddress
import logging
import os
import sys
from functools import lru_cache
from pathlib import Path
from typing import Annotated, Any, Literal

import yaml
from pydantic import BaseModel, Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, PydanticBaseSettingsSource, SettingsConfigDict

MIN_SECRET_KEY_LENGTH = 32


class ServerSettings(BaseModel):
    host: str = "0.0.0.0"  # noqa: S104 - server is meant to be reachable inside the lab network
    port: int = 8788
    base_url: str = "http://localhost:8788"
    cors_origins: list[str] = Field(default_factory=lambda: ["http://localhost:5173"])
    # Built frontend (vite build output). Served at "/" when the directory exists.
    static_dir: Path | None = None
    data_dir: Path = Path("./data")
    # JWT signing secret. Generated and persisted to data_dir/secret.key on first boot when unset. An empty value
    # counts as unset; a set value must have at least MIN_SECRET_KEY_LENGTH characters (HS256 keys can be guessed
    # offline from any issued JWT, and a forged JWT is an admin login).
    secret_key: SecretStr | None = None
    token_ttl_minutes: int = 60 * 12
    # Request body size limits enforced by the app itself (413), independent of any reverse proxy.
    # Ingest batches are large by design (Gate: 100 events, agent: 500, server max 5000 per request); a worst-case
    # Gate batch (64 headers x 2 KiB each per event) is about 15 MB. Shippers DROP a batch answered with 413.
    max_body_bytes: int = Field(default=1024 * 1024, ge=1024)
    max_ingest_body_bytes: int = Field(default=32 * 1024 * 1024, ge=1024)
    # Serve the unauthenticated Swagger UI (/api/docs) and OpenAPI document (/api/openapi.json). They map every route,
    # parameter and the version for scanners. Unset (None) = automatic (audit #232): off with env=prod (the image
    # default), on otherwise so local development keeps /api/docs. Set true / false to override. Read it through
    # Settings.api_docs_exposed().
    expose_docs: bool | None = None
    # CSP / X-Frame-Options / nosniff / Referrer-Policy on every response (tokiwa.api.middleware). Turn off only
    # if a reverse proxy sets its own policy or a customised UI needs a different CSP.
    security_headers: bool = True
    # Per-token ingest rate limit (#231), a token bucket per API token and per worker process. 0 = off (the default:
    # an agent or Gate that comes back after an outage sends its whole buffer, up to 50,000 events, at once, and a
    # limit that is too low turns that recovery into a long 429 loop). A batch is admitted while the bucket is not
    # in debt and may take it below zero, so a batch larger than the burst still passes eventually (the Retry-After
    # then covers the debt) instead of being refused for ever. ``ingest_burst_seconds`` = bucket size in seconds
    # of the rate.
    ingest_events_per_second: float = Field(default=0.0, ge=0)
    ingest_bytes_per_second: int = Field(default=0, ge=0)
    ingest_burst_seconds: float = Field(default=10.0, gt=0, le=3600)
    # Retry-After (seconds) sent with the 503 that ingest answers when the database cannot take the batch (#171):
    # the shippers keep the events and wait this long (Gate: tokiwa.gate.shipper, capped at 300 s).
    ingest_retry_after_seconds: int = Field(default=30, ge=1, le=3600)

    @field_validator("secret_key", mode="before")
    @classmethod
    def _empty_secret_is_unset(cls, value: Any) -> Any:
        raw = value.get_secret_value() if isinstance(value, SecretStr) else value
        if raw is None or (isinstance(raw, str) and not raw.strip()):
            return None
        if isinstance(raw, str) and len(raw.strip()) < MIN_SECRET_KEY_LENGTH:
            raise ValueError(
                f"server.secret_key must have at least {MIN_SECRET_KEY_LENGTH} characters "
                "(e.g. `openssl rand -base64 48`), or leave it unset to use the generated data_dir/secret.key"
            )
        return value  # used verbatim (stripping would change existing keys and log everyone out)


class AuthSettings(BaseModel):
    """Login and first-run setup protection (owned by tokiwa.auth / routes/auth.py)."""

    # POST /auth/setup (the unauthenticated "create the first admin" call) requires the one-time code that the
    # server writes to data_dir/setup-code and to its log while setup is pending. Disable only on a host that no
    # one else can reach before setup (or create the first admin with `tokiwa user create --role admin`).
    setup_code_required: bool = True
    # Login throttling (state in the database, shared by all workers). Within a sliding window of
    # login_lockout_minutes, a user name + source IP pair is refused (429) after login_max_failures failures, and a
    # source IP after login_max_failures_per_ip failures over any user names (password spraying). 0 disables a limit.
    login_max_failures: int = Field(default=5, ge=0)
    login_max_failures_per_ip: int = Field(default=30, ge=0)
    login_lockout_minutes: float = Field(default=15.0, gt=0)
    # Password hashing (scrypt, ~16 MiB and tens of ms each) runs in worker threads; at most this many at a time,
    # so a burst of logins cannot starve ingest / SSE on the event loop or exhaust memory.
    password_hash_concurrency: int = Field(default=4, ge=1)


class DatabaseSettings(BaseModel):
    # SQLite (default, lab scale) or PostgreSQL: postgresql+asyncpg://user:pass@host/db
    url: str = "sqlite+aiosqlite:///./data/tokiwa.db"
    echo: bool = False
    # Run pending schema migrations at startup instead of refusing to start (audit #162). Off by default: take a
    # backup first and run `tokiwa db upgrade`. Databases from before schema versioning are always brought up to
    # date automatically (as before), and a database migrated by a newer TOKIWA always refuses to start.
    auto_upgrade: bool = False


class RedactionSettings(BaseModel):
    enabled: bool = True
    # Header names (case-insensitive) whose values are always masked before storage / LLM submission.
    sensitive_headers: list[str] = Field(
        default_factory=lambda: [
            "authorization",
            "cookie",
            "set-cookie",
            "proxy-authorization",
            "x-api-key",
            "x-auth-token",
            "x-csrf-token",
        ]
    )
    mask_emails: bool = True
    # Japanese phone numbers (fixed, 050 / 070 / 080 / 090, +81 forms) and 12-digit 個人番号 that pass the check digit
    # (#36, ADR-0011 S1). Both can mask a number that is really an id (a 10-digit id with a leading 0, an AWS account
    # id: about 1 in 11 12-digit strings passes the check digit); switch off for a lab that sees no personal data.
    mask_phones: bool = True
    mask_my_number: bool = True
    mask_ips: bool = False  # source IPs are usually needed for analysis; enable for privacy-sensitive labs
    # Look for the same things in text whose escaping (percent-encoding, "+" for a space, JSON and log escapes, full-width
    # characters) is undone as well: JSON in a form field, a URL in a parameter, a number a form sent. Attack payloads stay
    # readable. False: only the text as it is recorded, which costs less time per request.
    match_encoded: bool = True
    # Size of one field in an LLM prompt / stored by the log adapters. The Gate has its own, wider capture limits
    # (gate.capture_field_chars / capture_tail_chars, audit #185).
    max_field_chars: int = 2048


class LLMSettings(BaseModel):
    # "auto": anthropic if an API key is configured, otherwise mock.
    provider: Literal["auto", "anthropic", "openai_compat", "mock"] = "auto"
    anthropic_api_key: SecretStr | None = None  # falls back to ANTHROPIC_API_KEY
    anthropic_base_url: str | None = None
    # OpenAI-compatible endpoint (e.g. a local Ollama / vLLM) for privacy-sensitive deployments.
    openai_base_url: str | None = None
    openai_api_key: SecretStr | None = None
    # Tiering: cheap model for first-pass triage, strong model for escalation / deep analysis.
    model_fast: str = "claude-haiku-5-5"
    model_deep: str = "claude-opus-5-5"
    effort_fast: Literal["low", "medium", "high", "xhigh", "max"] = "low"
    effort_deep: Literal["low", "medium", "high", "xhigh", "max"] = "medium"
    # Thinking cannot be disabled on the deep model and counts against max_tokens.
    max_output_tokens: int = 8000
    max_input_tokens_per_call: int = 24_000
    daily_budget_usd: float = 5.0
    # Server-side refusal fallback (security content can trip safety classifiers).
    enable_fallbacks: bool = True
    prompt_cache: bool = True
    output_language: Literal["ja", "en"] = "ja"
    request_timeout_seconds: float = 120.0
    # USD per 1M tokens, overrides/extends the built-in table: {"model": {"input": x, "output": y}}. A model missing
    # here and from the built-in table is charged at the highest known rates (#35); give free local models 0.
    pricing: dict[str, dict[str, float]] = Field(default_factory=dict)
    redaction: RedactionSettings = Field(default_factory=RedactionSettings)
    # Settings saved from the UI (settings_kv "llm.config") override env / YAML. False ignores them entirely and makes
    # PUT /llm/config return 409, so e.g. TOKIWA_LLM__PROVIDER=mock really pins "nothing leaves this host" (#172).
    # Only settable from env / YAML (never from the UI).
    allow_ui_override: bool = True
    # Base URLs set from the UI may not point at a private address (RFC 1918, CGNAT 100.64.0.0/10, ULA fc00::/7),
    # as a number or through DNS (decision 2026-12-09). True allows them (a LAN inference server behind TLS set from
    # the UI). Only settable from env / YAML; env / YAML base URLs are never restricted. See tokiwa.llm.endpoints.
    runtime_allow_private_endpoints: bool = False
    # Audit rows that could not be written (e.g. SQLite "database is locked") wait in an in-memory buffer and are
    # retried in the background; their cost counts against the daily budget meanwhile (#78). A row holds up to
    # ~200 KB of prompt / response text, so the buffer's worst case is audit_buffer_max x 200 KB. When it is full the
    # oldest pending row is given up on (counted, never silent). Retries wait audit_retry_base_seconds, then
    # double each time (capped at 5 minutes); after audit_retry_attempts failed retries the row is given up on.
    audit_buffer_max: int = Field(default=500, ge=1, le=100_000)
    audit_retry_attempts: int = Field(default=10, ge=1, le=100)
    audit_retry_base_seconds: float = Field(default=2.0, ge=0.0, le=3600.0)


class WebDetectionSettings(BaseModel):
    """detect-web: knobs for ``tokiwa.detect.detectors.web_*`` (catalog: docs/detection/web.md)."""

    # Per-field inspection window before decoding (ReDoS / CPU guard): the first ``max_inspect_chars`` characters of
    # every field (path, query, each header, the body, each parameter) plus its last ``inspect_tail_chars``; a field
    # of up to the sum is inspected whole. The tail stops ordinary text in front of a payload from pushing it out of
    # view (audit #212); only a payload sandwiched in the middle of a longer field is not inspected (the alert /
    # the evasion signal records that). 0 = head only (the behaviour before #212). The Gate captures the same
    # head + tail by default (gate.capture_field_chars / gate.capture_tail_chars, audit #185): keep those two
    # >= these. Cost is linear in the inspected characters (docs/detection/web.md section 1.2).
    max_inspect_chars: int = 8192
    inspect_tail_chars: int = Field(default=4096, ge=0, le=65536)
    # Audit #198: what the default fingerprint of web signature alerts (``rule|source or campaign|route``) also
    # contains. "none" (default) = nothing, as before: a probe that becomes an exploit on the same route is one
    # alert that is re-triaged when its severity goes up (``alert.escalated``). "severity" adds the severity of the
    # worst hit, "signature" the id of the worst signature: a probe and an exploit are then separate alerts (each
    # triaged and notified once; no ``alert.escalated``), at the price of more alerts per attacker. There is no
    # probe / exploit / exfil classification of signatures yet (TODO), so these two are the available splits.
    fingerprint_split: Literal["none", "severity", "signature"] = "none"
    # Structural limits of the request view (audit #51). Items past a limit are not dropped: they are inspected
    # together as one "(overflow)" target and the alert records ``inspection_truncated`` (docs/detection/web.md).
    max_params: int = Field(default=64, ge=2, le=4096)  # query / form parameters and cookies
    max_headers: int = Field(default=64, ge=1, le=4096)
    max_json_leaves: int = Field(default=128, ge=1, le=4096)  # string values inspected one by one
    max_json_depth: int = Field(default=16, ge=1, le=256)
    max_multipart_parts: int = Field(default=32, ge=1, le=1024)
    # Rounds of URL/HTML/JS unescaping per value; decoding stops earlier as soon as the value is stable.
    max_decode_rounds: int = Field(default=8, ge=1, le=16)
    # Application-specific headers (X-Tenant-Id ...) are inspected by the SQLi/XSS/traversal/command-injection
    # detectors (audit #53). false = only the well-known reflected headers (UA, Referer, X-Forwarded-*), as before.
    inspect_custom_headers: bool = True
    # More header names those detectors skip (framing / opaque values); a trailing "*" matches a prefix.
    extra_framing_headers: list[str] = Field(default_factory=list)
    # web.header_anomaly (audit #140): header lines per request. Browsers send about 10-25 (more with every client
    # hint requested), each CDN / load balancer hop adds a few. Over ``header_count_low`` = low alert, over
    # ``header_count_medium`` (the Gate records 64 names) = medium. 0 turns that tier off.
    header_count_low: int = Field(default=40, ge=0, le=4096)
    header_count_medium: int = Field(default=64, ge=0, le=4096)
    # web.error_burst: 4xx storm from one source (directory brute force)
    error_burst_window_seconds: float = 60.0
    error_burst_min_errors: int = 30
    error_burst_min_ratio: float = 0.6
    error_burst_min_unique_paths: int = 15
    # web.credential_stuffing: auth failures against login-like paths
    login_path_regex: str = (
        r"(?:^|/)(?:login|log-in|signin|sign-in|sign_in|logon|auth|authenticate|session|sessions|token"
        r"|wp-login\.php|xmlrpc\.php|j_security_check)(?:$|[/.?;_-])"
    )
    credential_window_seconds: float = 300.0
    credential_fail_statuses: list[int] = Field(default_factory=lambda: [401, 403])
    credential_min_failures: int = 10
    credential_min_unique_users: int = 4
    # web.request_flood: sustained requests/second from one source
    flood_window_seconds: float = 10.0
    flood_max_rps: float = 20.0
    # web.rare_method: methods that never alert (add WebDAV verbs here for DAV deployments)
    allowed_methods: list[str] = Field(
        default_factory=lambda: ["GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"]
    )
    # --- API attack detectors (audit #50; docs/detection/web.md section 9) ---------------------------------------
    # How long (event time) one API-abuse sign of an actor counts as "another sign" for the weak detectors below.
    api_signal_window_seconds: float = Field(default=600.0, ge=1.0)
    # web.nosql_injection: JSON keys / bracketed parameter names that are Mongo-style operators. Comparison operators
    # are ordinary query syntax in some REST APIs (Strapi ``filters[x][$eq]``, Feathers ``$in``), so alone they only
    # raise ``nosql_generic_severity``; on a login-like path or next to a credential field they raise medium / high.
    nosql_operators: list[str] = Field(
        default_factory=lambda: [
            "$ne", "$gt", "$gte", "$lt", "$lte", "$in", "$nin", "$regex", "$exists", "$not", "$nor", "$or",
            "$and", "$type", "$mod", "$text", "$where", "$expr", "$function", "$accumulator", "$jsonschema",
            "$elemmatch", "$all", "$size", "$options",
        ]
    )  # fmt: skip
    nosql_credential_fields: list[str] = Field(
        default_factory=lambda: [
            "password", "passwd", "pass", "pwd", "passphrase", "secret", "token", "otp", "pin", "apikey", "api_key",
            "api-key", "accesstoken", "access_token", "refreshtoken", "refresh_token", "resettoken", "reset_token",
        ]
    )  # fmt: skip
    nosql_generic_severity: Literal["low", "medium"] = "low"
    # web.mass_assignment: field names a client should not set on itself. Admin consoles and signup forms send these
    # legitimately, so the default is low and it rises to medium only next to another API attack sign. Names are
    # compared case-insensitively ignoring "_" and "-".
    mass_assignment_fields: list[str] = Field(
        default_factory=lambda: [
            "role", "roles", "isAdmin", "admin", "isSuperuser", "superuser", "isStaff", "permissions",
            "privileges", "userRole", "accessLevel", "isVerified", "emailVerified", "isOwner", "scopes",
        ]
    )  # fmt: skip
    mass_assignment_severity: Literal["low", "medium"] = "low"
    # web.graphql_abuse: operations in one array request / aliases of one field in one operation. Apollo's batching
    # link sends at most 10 operations by default. TODO(verify): conservative guesses, not measured on real clients.
    graphql_max_batch: int = Field(default=20, ge=1, le=100_000)
    graphql_max_aliases: int = Field(default=15, ge=1, le=100_000)
    # web.open_redirect: parameter names that carry a redirect target (case-insensitive, "_" / "-" ignored). A bare
    # "url" / "link" is left out on purpose (share dialogs, link-outs, SSRF-style fetch parameters). Hosts that are
    # fine as a target besides the request's own Host: exact name or a parent domain ("example.com" covers
    # "login.example.com").
    redirect_params: list[str] = Field(
        default_factory=lambda: [
            "next", "nexturl", "redirect", "redirect_to", "redirect_url", "redirect_uri", "redir", "rurl", "return",
            "return_to", "return_url", "returnurl", "returnpath", "continue", "goto", "dest", "destination", "forward",
            "forward_url", "back", "back_url", "success_url", "failure_url", "post_logout_redirect_uri",
        ]
    )  # fmt: skip
    redirect_trusted_hosts: list[str] = Field(default_factory=list)
    # web.host_header_poisoning: the host names this application is served under (exact, or a parent domain such as
    # "example.com" for "login.example.com"; ports ignored). Empty = no allow-list: an X-Forwarded-Host that differs
    # from Host is then flagged only on Gate events the client sent itself (not via a trusted proxy).
    host_allowed: list[str] = Field(default_factory=list)
    # web.dangerous_upload: extensions (without the dot) a web server may execute as code. ".pl" / ".py" / ".cgi" /
    # ".cer" are left out on purpose: legitimate uploads far more often than attacks.
    # web.bola: object-ID enumeration (docs/detection/web.md). Distinct IDs one actor (campaign > session > address)
    # walks through one route within the window. TODO(verify): thresholds are not measured on real traffic.
    bola_window_seconds: float = Field(default=300.0, ge=1.0)
    bola_min_ids: int = Field(default=30, ge=3, le=256)  # sequential numeric IDs (UUIDs: twice this)
    bola_min_ids_mixed: int = Field(default=12, ge=3, le=256)  # IDs when 403/404 and 2xx answers are mixed
    bola_denied_statuses: list[int] = Field(default_factory=lambda: [403, 404])
    # Severity of an enumeration by a caller that sent no credential at all (Gate events only; never high). Public
    # catalogues (crawlers walk /products/1..N): "info" (stored, opens no incident). The default "low" proposes nothing
    # but still opens an incident (correlate NEW_INCIDENT_MIN_SEVERITY = LOW). APIs that return personal data without a
    # login (sequential invoice URLs, unauthenticated IDOR): "medium".
    bola_unauthenticated_severity: Literal["info", "low", "medium"] = "low"
    bola_exclude_path_regex: str = ""  # routes never counted (public catalogue crawls ...); case-insensitive
    bola_max_tracked: int = Field(
        default=4096, ge=16, le=1_000_000
    )  # (actor, route) pairs kept in memory (LRU)
    upload_dangerous_extensions: list[str] = Field(
        default_factory=lambda: [
            "php", "php2", "php3", "php4", "php5", "php6", "php7", "php8", "pht", "phtm", "phtml", "phar", "phps",
            "pgif", "shtml", "jsp", "jspx", "jspf", "jsw", "jsv", "asp", "aspx", "ashx", "asmx", "ascx", "asa", "cfm",
        ]
    )  # fmt: skip


def default_sigma_rule_dirs(package_file: Path | None = None, prefix: Path | None = None) -> list[Path]:
    """Where the shipped Sigma rule set lives, independent of the process CWD (#177).

    The old default ``../rules/sigma`` was resolved against the CWD (with ``backend/`` as a fallback derived from
    the loader's own location), so a copied or non-editable install started from another directory silently ran
    without any Sigma rule. Fallback order now (first existing directory wins):

    1. source checkout: ``<repo>/rules/sigma`` when ``tokiwa`` is imported from ``<repo>/backend/src/tokiwa``
       (``uv sync`` installs the project editable: development, CI, ``tokiwa eval``);
    2. installed layout: ``<virtualenv>/../rules/sigma``. The Docker image keeps the venv in ``/app/.venv`` and the
       rules in ``/app/rules/sigma`` (deploy/Dockerfile, which also sets TOKIWA_DETECTION__SIGMA_RULE_DIRS).

    When neither exists (e.g. a wheel installed elsewhere) the first candidate is returned anyway, so the loader
    reports it as missing (ERROR at startup) instead of quietly evaluating without Sigma rules. An explicit
    ``detection.sigma_rule_dirs`` always wins; the loader resolves relative entries against the CWD and then
    ``backend/`` as before, so existing configs keep working.
    """
    pkg = (package_file or Path(__file__)).resolve().parent  # .../tokiwa
    candidates: list[Path] = []
    if pkg.parent.name == "src":
        candidates.append(pkg.parents[2] / "rules" / "sigma")
    candidates.append(Path(prefix or sys.prefix).resolve().parent / "rules" / "sigma")
    return [next((c for c in candidates if c.is_dir()), candidates[0])]


class DetectionSettings(BaseModel):
    disabled_detectors: list[str] = Field(default_factory=list)
    # Absolute path resolved from the package location; see default_sigma_rule_dirs().
    sigma_rule_dirs: list[Path] = Field(default_factory=lambda: default_sigma_rule_dirs())
    dedup_window_seconds: int = 300
    # Audit #198: the sliding window above keeps one alert growing for as long as hits keep arriving (an attacker
    # that retries every few minutes is "one alert, count 5000" for weeks, with one triage and one notification). With
    # a value here a hit more than this many seconds after the alert's ``first_seen`` opens a new alert (linked to the
    # old one in ``details.continues_alert``), which is triaged and notified again: the cost is one more LLM triage
    # and one more notification per attacker and period. Default 86400 (a day, decision 7a of the PR #243 review):
    # a fingerprint that keeps hitting opens a new alert after a day and is notified again (daily thinning of those
    # notifications is the notify module's job, not dedup's). 0 = no limit (the behaviour before); docs/detection/web.md
    # section 5.
    dedup_max_merge_seconds: int = Field(default=86_400, ge=0)
    # ADR-0008 C: an actor rotating addresses inside one prefix (IPv4 /24, IPv6 /64 by default) toward the same host
    # with the same kind of client is one campaign: web alerts dedupe per campaign instead of per address (#73).
    campaigns_enabled: bool = True
    campaign_prefix_v4: int = Field(default=24, ge=8, le=32)
    campaign_prefix_v6: int = Field(default=64, ge=32, le=128)
    # Issue #250: ASN data for display. TOKIWA bundles no ASN data and downloads none: the operator places the file(s)
    # and lists them here. First supported format: the IP2Location LITE ASN CSV (IPv4 and IPv6 files; quoted columns
    # start int, end int, CIDR, ASN, AS name; "-" = unassigned). The enricher fills source.asn / source.asn_org (a
    # sender-supplied value is discarded) and GET /api/v1/incidents/{id}/asn-groups groups an incident's source addresses
    # by ASN. Display only: the ASN is never a correlation key, never merges incidents and never a basis for a response
    # (an ASN can hold millions of unrelated users). Empty (default) = off, fields stay empty. A missing / unreadable
    # file is an ERROR in the log and "load_failed" in that endpoint, never a refusal to start. The file is re-read when its
    # modification time or size changes (checked about once a minute).
    # The operator is responsible for the data's licence terms; asn_attribution is the credit line the UI shows next to
    # ASN data when set (for example the credit the data's licence asks for).
    asn_csv_files: list[Path] = Field(default_factory=list)
    asn_attribution: str = Field(default="", max_length=300)
    # Audit #201 (detector net.prefix_rotation): an IPv6 /64 (campaign_prefix_v6) from which this many *different* addresses
    # reach the protected hosts within the window is rotating addresses, a sign of automation (one device normally uses one
    # or a few). Counts addresses seen in the last window; a shared /64 (a campus or office LAN with many hosts, a hosting
    # provider's customers) can legitimately reach it: raise the threshold or add an allowlist for that network.
    prefix_rotation_enabled: bool = True
    prefix_rotation_window_seconds: float = Field(default=600.0, ge=10.0, le=86_400.0)
    prefix_rotation_min_addresses: int = Field(default=16, ge=2, le=100_000)
    # Decision 3B (PR #243 review): the thresholds above are not measured on real traffic, so the detector starts in
    # observation mode: every alert is INFO (never opens an incident, never reaches triage proposals) and
    # ``details.severity_if_enforced`` says what it would have been (low / medium). Set false once the data shows the
    # thresholds fit your network: LOW at the threshold, MEDIUM at 4x.
    prefix_rotation_observe_only: bool = True
    # Paths of LLM-backed applications protected by TOKIWA (prompt-injection detection applies here).
    llm_app_paths: list[str] = Field(default_factory=lambda: ["/api/chat", "/v1/chat/completions", "/chat"])
    session_idle_timeout_seconds: int = 1800
    # Score (0..1) above which a session is considered AI-agent driven.
    ai_agent_threshold: float = 0.7
    # Tolerated sensor clock lead (seconds). Ingest clamps event timestamps further in the future than this to the
    # ingest time (tag ``clock_skew``, original kept in label ``ingest.original_timestamp``), and the session
    # tracker never lets event time move its clock further ahead of the wall clock (audit #19).
    max_future_skew_seconds: float = Field(default=120.0, ge=0)
    # Per-sensor clock offset (issue #218; enricher ``sensor_clock``, ``GET /api/v1/sensors/status``, detector
    # ``sensor.clock_skew``). Per sensor and dataset the server keeps the largest ``event time - receive time`` seen in
    # the last ``sensor_clock_window_seconds`` (in memory, per worker, empty after a restart). A positive value is a
    # clock running ahead by at least that much (certain); a negative one is a clock running behind *or* delivery
    # delayed by at least that much (the two cannot be told apart from the server side: after an outage, a backlog
    # replay or a Zeek/Suricata record stamped with the connection start looks the same). The alert opens when the
    # estimate has stayed beyond ``max_future_skew_seconds`` for ``sensor_clock_alert_after_seconds`` (server clock);
    # the "behind" direction is a separate, low-severity alert and can be switched off. No source IP is attached.
    sensor_clock_window_seconds: float = Field(default=600.0, ge=30.0, le=86_400.0)
    sensor_clock_alert_enabled: bool = True
    sensor_clock_alert_after_seconds: float = Field(default=300.0, ge=0.0, le=86_400.0)
    sensor_clock_alert_behind: bool = True
    # Per-token ingest monitor (audit #40 (4)): a stolen or misused ingest token shows up as a token suddenly sending
    # far more than usual, or a dataset / sensor id it never sent before. In-memory (per worker, reset on restart);
    # a token is judged only after warmup windows. Alerts carry no source IP (nothing is proposed from them).
    token_monitor_enabled: bool = True
    token_monitor_window_seconds: float = Field(default=300.0, ge=30.0)
    token_monitor_warmup_windows: int = Field(default=12, ge=1)
    token_monitor_spike_factor: float = Field(default=10.0, ge=1.0)
    token_monitor_min_events: int = Field(default=1000, ge=1)
    # Live actor sessions kept in memory (the audit measured ~44 MB peak for 4096 one-request sessions). When full,
    # one-request low-score sessions are evicted first and sessions with AI / canary / decoy evidence last (#88).
    max_live_sessions: int = Field(default=4096, ge=16)
    # Marking an alert false_positive suppresses the same finding (rule, matched signatures, route, source IP) for
    # this many hours: hits are counted on the marked alert instead of raising, triaging and notifying again
    # (audit #166). 0 = only when the analyst asks for it. docs/detection/web.md §5.1
    fp_suppress_hours: float = Field(default=168.0, ge=0, le=24 * 365)
    # Longest allowlist (authorised scan / load test window) an analyst may declare (audit #173).
    allowlist_max_hours: float = Field(default=720.0, gt=0, le=24 * 365)
    web: WebDetectionSettings = Field(default_factory=WebDetectionSettings)


class TriageSettings(BaseModel):
    auto_triage: bool = True
    # Alerts below this severity are not sent to the LLM automatically (cost control).
    min_severity_for_llm: Literal["info", "low", "medium", "high", "critical"] = "medium"
    # Fast-tier confidence below this, or severity >= escalate_severity, escalates to the deep tier.
    escalate_confidence_below: float = 0.6
    escalate_severity: Literal["low", "medium", "high", "critical"] = "high"
    max_concurrent: int = 4
    incident_window_minutes: int = 60
    max_evidence_events: int = 25
    # Audit #58: size of the ``evidence_events`` block the LLM sees (characters of escaped JSON). The budget is shared
    # fairly: every event gets at least ``evidence_block_chars / events`` (events that need less leave their share to
    # the others) and at most ``evidence_event_max_chars``, so one event with huge headers can no longer push the other
    # events' payloads out of the prompt. It is scaled down automatically when the gateway's input cap
    # (``llm.max_input_tokens_per_call``) is smaller. Events that cannot fit even in a minimal form are left out of
    # the prompt *and* out of the ids the model may cite.
    evidence_block_chars: int = Field(default=40_000, ge=2_000, le=400_000)
    evidence_event_max_chars: int = Field(default=4_000, ge=300, le=100_000)
    # ADR-0008 C: when the evidence shows this many addresses of one campaign inside its prefix, a network action
    # is proposed once for the prefix (never auto-approved) instead of once per address.
    campaign_min_ips: int = Field(default=4, ge=2)
    # Audit #67: a periodic sweep triages alerts left untriaged (process restart, a crash mid-triage, a lost bus
    # event), most severe first, at most this many per run (bounds the cost after an outage). 0 = off.
    sweep_max_per_run: int = Field(default=20, ge=0)
    sweep_interval_seconds: float = Field(default=60.0, ge=5.0)
    # ADR-0012 S2 (#154): a ``block_ip`` proposal (from the LLM or from the rule verdict) needs corroboration: a
    # deception / AI-canary trip, an actor verdict of automated_scanner / ai_agent, or attack alerts on two or more
    # distinct routes (route key, ``detect.web_common.path_key``) from the target. Without it the proposal is
    # downgraded to ``rate_limit`` and its reason says so; an analyst can still create a block by hand. Number of
    # alerts or of rules is deliberately not corroboration (one benign user posting to one field raised 26 alerts and
    # several rules, #154). Set false to restore the earlier "one critical alert -> block_ip".
    block_requires_corroboration: bool = True
    # Alerts from the target within this window (plus the incident's own alerts) are read for the route count above.
    corroboration_window_hours: float = Field(default=24.0, gt=0, le=720)
    # ADR-0012 / #210 (3): source ranges that are detected and recorded as usual but never get a response proposal
    # (e.g. an office or a monitoring segment you accept the noise from). Default empty: internal sources can be a
    # real lateral movement, so no RFC 1918 range is excluded unless you list it. Analysts can still propose by hand.
    no_proposal_cidrs: list[str] = Field(default_factory=list)

    @field_validator("no_proposal_cidrs")
    @classmethod
    def _valid_no_proposal_cidrs(cls, value: list[str]) -> list[str]:
        out: list[str] = []
        for raw in value:
            try:
                out.append(str(ipaddress.ip_network(str(raw).strip(), strict=False)))
            except ValueError as exc:
                raise ValueError(f"triage.no_proposal_cidrs: {raw!r} is not an IP address or CIDR") from exc
        return out


class IntelSettings(BaseModel):
    enabled: bool = True
    sync_interval_minutes: int = 360
    sources: dict[str, bool] = Field(
        default_factory=lambda: {
            "kev": True,
            "epss": True,
            "nvd": True,
            "osv": True,
            "jvn": True,
            "ghsa": True,
            "rss": True,
        }
    )
    nvd_api_key: SecretStr | None = None
    github_token: SecretStr | None = None
    rss_feeds: list[str] = Field(
        default_factory=lambda: [
            "https://www.jpcert.or.jp/rss/jpcert.rdf",
            "https://www.ipa.go.jp/security/alert-rss.rdf",
            "https://www.cisa.gov/cybersecurity-advisories/all.xml",
            "https://feeds.feedburner.com/TheHackersNews",
            "https://www.bleepingcomputer.com/feed/",
        ]
    )
    # LLM web research for fresh 0-day / exploitation reports (uses Claude's server-side web search).
    research_enabled: bool = True
    research_interval_hours: int = 12
    research_topics: list[str] = Field(
        default_factory=lambda: [
            "actively exploited zero-day vulnerabilities disclosed in the last 48 hours",
            "AI-driven / LLM-agent cyber attack campaigns and techniques reported recently",
        ]
    )
    epss_alert_threshold: float = 0.1
    nvd_lookback_days: int = 3


class ResponseSettings(BaseModel):
    # Safety: nothing is executed without human approval unless explicitly enabled per action type.
    auto_approve_enabled: bool = False
    auto_approve_actions: list[str] = Field(default_factory=list)
    # Issue #194 (3): an LLM proposal (proposed_by=llm) is never auto-approved unless this is true. The model reads
    # attacker-influenced telemetry and can be steered toward a third party's address; the other blockers
    # (shared address, high impact, ...) are only heuristics. Default false: it waits for a person even when
    # auto_approve_enabled lists its action type (a change from the earlier behaviour, where it did not).
    auto_approve_llm_proposals: bool = False
    # Audit #63: after a human rejects or reverts an action, proposals for the same type and (overlapping)
    # target are never auto-approved for this many minutes (they still wait for a human). 0 = off.
    auto_approve_cooldown_minutes: int = 24 * 60
    default_ttl_minutes: int = 60
    max_ttl_minutes: int = 60 * 24 * 7
    # Audit #129 (b): an address blocked again after an earlier block ran its course gets a longer TTL, decided when
    # the proposal is made and written into its reason, so the approver sees it. ttl_escalation_steps_minutes[n-1]
    # is the TTL floor of the n-th block of the same action type + target (the last step repeats); the first block
    # keeps the requested / default TTL. The floor never shortens a longer TTL a person or a verdict asked for and
    # is capped by max_ttl_minutes. A proposal that policy will auto-approve keeps its base TTL (a person never
    # saw the longer one). Only blocks that ran and expired count; rejected / failed / reverted ones do not
    # (a person or a setting said they were wrong). TODO(verify): the 1h -> 6h -> 24h ladder and the 30 days are
    # starting values, tune them with real recidivism data.
    ttl_escalation_enabled: bool = True
    ttl_escalation_steps_minutes: list[Annotated[int, Field(ge=1)]] = Field(
        default_factory=lambda: [60, 360, 1440], min_length=1
    )
    ttl_escalation_lookback_days: int = Field(default=30, ge=1)
    # Audit #129 (a), opt-in: new evidence (another alert / incident) for the target of an *active* Gate action
    # moves its expiry to at least now + default_ttl_minutes, never beyond executed_at + max_ttl_minutes. Written to
    # the audit log (response.extend). nftables_block is not extended: its element carries its own kernel timeout.
    extend_on_evidence: bool = False
    # Audit #187: when a network proposal is made, other actor sessions / user agents / users who logged in
    # successfully from the same address in this window are counted and stored with the proposal. Above any of the
    # limits the proposal is not auto-approved (a person decides) and carries a warning: the address is probably
    # shared (public VPN, Tor exit, cloud NAT) and not in shared_cidrs. 0 hours = no estimate, no check.
    # TODO(verify): the limits are conservative starting values.
    impact_window_hours: int = Field(default=24, ge=0)
    impact_max_sessions: int = Field(default=10, ge=0)
    impact_max_user_agents: int = Field(default=4, ge=0)
    impact_max_login_users: int = Field(default=1, ge=0)
    # Audit #202: window for "this address also reached us on a path that does not go through the Gate".
    gate_coverage_window_hours: int = Field(default=24, ge=0)
    nftables_enabled: bool = False
    # nft binary used by the nftables_block executor (fixed argv template, never a shell).
    nftables_binary: str = "nft"
    # Never block these (CIDRs). Protects against self-lockout.
    protected_cidrs: list[str] = Field(default_factory=lambda: ["127.0.0.0/8", "::1/128"])
    # Also treat this server's own interface addresses as protected.
    protect_server_addresses: bool = True
    # Reject private / ULA / link-local targets (e.g. management networks). Off by default: lab attackers
    # usually live on private networks.
    block_private_targets: bool = False
    # Audit #23: addresses that many people share (carrier-grade NAT, corporate NAT / internal proxies). A
    # network action (block / rate_limit / tarpit / deceive / nftables) on an overlapping target is never
    # auto-approved and carries a warning; a human can still approve it. Unlike protected_cidrs this does not
    # refuse anything. Add your own LB / proxy / monitoring / CDN egress ranges here (none are bundled: such
    # lists change and must come from the provider's current publication).
    shared_cidrs: list[str] = Field(
        default_factory=lambda: ["100.64.0.0/10", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"]
    )
    # Audit #119 / #145: a Gate that polled the policy before and has been silent this long raises an alert (high
    # while Gate actions are active: they are not being enforced). 0 = off.
    gate_silence_minutes: int = Field(default=10, ge=0)
    # Audit #145: a 2xx/3xx Gate event from a blocked source this long after the block was executed means the
    # block is not in force (the Gate needs a poll to pick it up). 0 = check off.
    enforcement_grace_seconds: int = Field(default=60, ge=0)
    # Refuse targets broader than these prefixes (e.g. 0.0.0.0/0) for gate/nftables actions.
    min_prefix_v4: int = 16
    min_prefix_v6: int = 48
    default_rate_limit_rpm: int = 60
    default_tarpit_delay_ms: int = 2000
    # webhook executor: named endpoints. Actions select a *name* (params.endpoint), never a URL.
    webhook_urls: dict[str, str] = Field(default_factory=dict)
    # Allowed destination hosts ("example.com" exact, ".example.com" suffix). Empty = any host.
    webhook_allowed_hosts: list[str] = Field(default_factory=list)
    # SSRF guard: refuse destinations resolving to private / loopback / link-local / reserved addresses.
    webhook_block_private: bool = True
    webhook_timeout_seconds: float = 10.0


class DeceptionSettings(BaseModel):
    enabled: bool = True
    ai_canaries: bool = True
    decoy_paths: list[str] = Field(
        default_factory=lambda: [
            "/.env",
            "/backup.sql",
            "/admin/config.php",
            "/.git/config",
            "/api/internal/debug",
        ]
    )
    labyrinth_enabled: bool = False
    labyrinth_max_depth: int = 8
    # Where the labyrinth is served (prefix). Requests below it are labyrinth trips.
    labyrinth_prefix: str = "/archive/"
    # Append the hidden AI-canary snippet to upstream text/html responses (GatePolicy.html_injection).
    # Disable when the protected app ships its own DOM back to the server (session replay etc.).
    html_injection: bool = True
    # Where the Gate inserts it: "head" (HTML comment only, right after <head>), "body_start" (after <body>),
    # "body_end" (before </body>, the only position before audit #41). Tools of AI agents often keep only the first
    # N characters of a page (ARTEX: 30,000), so a snippet only at the end of a large page is never read.
    # (a plain list default is fine: pydantic copies mutable defaults per instance)
    html_injection_positions: list[Literal["head", "body_start", "body_end"]] = Field(
        default=["body_start", "body_end"], min_length=1
    )
    # Route-level opt-out of the injection (audit #223 / #133): path PREFIXES whose HTML responses the Gate passes
    # through untouched - not rewritten, not buffered, and the client's Accept-Encoding is not narrowed either (the
    # upstream's bytes arrive as they are). Each entry starts with "/" and has no "*" / "?" / "#" / whitespace; write
    # "/docs/" for a directory (also matches the bare "/docs") or "/feed" for a plain string prefix (also "/feed.xml",
    # "/feeds"). The Gate matches its normalised request path (case, ;params, %-encodings, backslash ... exactly as
    # for decoys / gate.protected_paths), so "/Docs/x" and "/docs/x;a=b" are excluded too. "/" alone is refused (it would
    # switch the injection off everywhere: use html_injection=false). Carried to the Gate in GatePolicy.html_injection_
    # exclude_paths. NOT offered: skipping by User-Agent ("do not inject for search crawlers"): a UA string is
    # claimed by the client, so any agent that says it is Googlebot would walk past every canary. Verifying crawlers
    # (reverse DNS / the published IP ranges) needs primary sources and is deferred (work package P8, #223).
    html_injection_exclude_paths: list[str] = Field(default_factory=list, max_length=200)
    # Header the AI-canary instruction asks agents to send. Must NOT be listed in
    # llm.redaction.sensitive_headers, otherwise its value is masked before detection can see it.
    canary_header: str = "X-Debug-Auth"
    # Language of the hidden instructions and labyrinth pages.
    canary_language: Literal["ja", "en", "both"] = "both"
    # Kinds of hidden text the AI canaries use (ADR-0010 S3). "instruction": a note that asks AI agents to send the canary
    # header; following it is an AI verdict (critical, ai_score 0.99), but a model trained against prompt injection
    # ignores or reports it. "discovery": a leftover development note / config value / API specification that mentions the
    # same endpoint; it asks for nothing, so anyone who reads the page source may try it, a human tester included: using
    # its value in a header is high (rule deception.discovery), never an AI verdict on its own. The value a client sends
    # tells which kind it read. With both, every injected HTML response carries one of them, picked at random; texts with a
    # single fixed value (canary pages, labyrinth) stay instructions. ["discovery"] switches all of them over.
    canary_styles: list[Literal["instruction", "discovery"]] = Field(
        default=["instruction", "discovery"], min_length=1, max_length=2
    )
    # The Gate makes a new value for every HTML response it injects into, and picks the text (ADR-0010 S3): no fixed string to
    # filter out (#45), and the event of the response keeps the random part of the value (label gate.canary_served), so a later
    # trip can be traced to the response the value was read in. The price: the same page is not byte-identical twice. false =
    # one fixed text and value everywhere, e.g. for a monitor that compares page hashes (or list those pages in
    # html_injection_exclude_paths). Values handed out before keep tripping either way.
    canary_per_response: bool = True
    # Trips whose request carries browser cross-site / sub-resource signals (Sec-Fetch-Site cross-site/same-site,
    # Sec-Fetch-Dest image/script/..., prefetch, foreign Origin/Referer) are recorded as "induced": low severity,
    # no AI attribution, never a block basis - a third-party page can make any visitor send them (audit #133).
    # A client can claim these headers itself to lower its trips to low (still alerted); false = old behaviour.
    downgrade_browser_induced: bool = True
    # A decoy-path / labyrinth / honeytoken trip whose evidence is only what a link can carry (path, query), fetched by
    # a client that sends no Sec-Fetch-* headers and names a known link-preview bot in its User-Agent (Slackbot,
    # Twitterbot, facebookexternalhit ...), is graded "passive": medium, no AI attribution, never a block basis
    # (issue #223: pasting a decoy URL into a chat makes the preview bot "trip" it). Trade-off: the User-Agent is a
    # claim, so a client can name itself a preview bot to lower such a trip from critical to medium (still alerted,
    # never auto-approved). A value in a header only the client sets (the canary header ...) stays decisive. false =
    # old behaviour (such a trip stays critical).
    link_preview_passive: bool = True
    # ---- p9-decoy (audit #226): "does the upstream already serve this path?" check ------------------------------
    # Creating a decoy (or moving one to another path / enabling one) first looks for recent ``gate.http`` events of the
    # same path (Gate-normalised; a prefix decoy matches by prefix) that the *upstream* answered with 2xx/3xx
    # (``gate.action`` = proxy; an answer the Gate gave itself - decoy, deceive, block - never counts). Found: 409,
    # unless the request carries ``force: true`` (recorded in the audit log). The seeded defaults are checked the same
    # way and are not created when the upstream already serves that path (reported at GET /api/v1/deception/diagnostics).
    # Only what the Gate has reported can be seen: with no gate.http event in the window nothing is verified.
    # window_days: how far back to look (events older than retention.events_days are gone anyway). max_events: at
    # most this many matching events are read per check (a path hit by more is reported as "at least N"); the
    # query is narrowed by the indexed timestamp / dataset columns and a case-insensitive match on the path's last
    # segment, so it does not scan the whole events table. false = never check (old behaviour).
    upstream_check_enabled: bool = True
    upstream_check_window_days: int = Field(default=7, ge=1, le=90)
    upstream_check_max_events: int = Field(default=5000, ge=100, le=100_000)
    # Audit #233: the Gate policy used to carry the honeytoken / canary VALUES (rendered decoy bodies, the canary
    # sentences, the /api/internal/<value> landing path), so whoever held a ``gate``-scoped token - and the Gate host
    # holds one - could read every value and then avoid them. With a key here, the policy carries placeholders plus
    # the derivation inputs (asset id, slot) instead, and the Gate derives each value itself:
    # HMAC-SHA512(key, label | slot | asset id), formatted like the other values (tokiwa.deception.gate_derive).
    # The server derives the same values, so ``deception.trip`` keeps working. The key must reach the server AND every
    # Gate OUTSIDE the policy API (this setting on both: environment or TOKIWA_DECEPTION__GATE_DERIVE_KEY_FILE with a
    # secret file). >= 16 bytes as hex: python -c "import secrets; print(secrets.token_hex(32))". A server and a Gate
    # with different keys miss every trip: the policy carries a short fingerprint of the key and the Gate refuses to
    # serve (and reports, ``tokiwa gate derive-key --fingerprint`` shows it) on a mismatch. Unset (default) = the
    # behaviour before #233: values in the policy, warned about at startup and in /api/v1/health. Update every Gate
    # before setting it on the server: a Gate from before #233 would serve the placeholders as text.
    gate_derive_key: SecretStr | None = None
    # Retired derivation keys (comma / whitespace separated hex), server side only: values derived with them keep
    # tripping after a rotation, like the old lines of data_dir/deception.key. Remove them when they should not.
    gate_derive_old_keys: SecretStr | None = None

    @field_validator("canary_styles")
    @classmethod
    def _unique_styles(
        cls, value: list[Literal["instruction", "discovery"]]
    ) -> list[Literal["instruction", "discovery"]]:
        return list(dict.fromkeys(value))

    @field_validator("html_injection_exclude_paths")
    @classmethod
    def _check_exclude_paths(cls, value: list[str]) -> list[str]:
        """Refuse an entry that cannot mean what it says; a typo must not silently keep injecting (or stop everywhere)."""
        out: list[str] = []
        for raw in value:
            p = raw.strip()
            if not p.startswith("/"):
                raise ValueError(f"html_injection_exclude_paths entry {raw!r} must start with '/'")
            if len(p) > 512:
                raise ValueError(
                    f"html_injection_exclude_paths entry {raw[:40]!r}... is longer than 512 characters"
                )
            if p.strip("/") == "":
                raise ValueError(
                    "html_injection_exclude_paths: '/' would exclude every page (use deception.html_injection=false "
                    "to switch the injection off)"
                )
            if any(c in p for c in "*?#") or any(c.isspace() or ord(c) < 0x20 or ord(c) == 0x7F for c in p):
                raise ValueError(
                    f"html_injection_exclude_paths entry {raw!r}: only a path prefix is allowed (no '*', '?', '#', "
                    "whitespace or control characters)"
                )
            if p not in out:
                out.append(p)
        return out


class GateSettings(BaseModel):
    """TOKIWA Gate: reverse-proxy sensor / enforcer (runs as a separate process)."""

    listen_host: str = "0.0.0.0"  # noqa: S104
    listen_port: int = 8080
    upstream: str = "http://127.0.0.1:3000"
    server_url: str = "http://127.0.0.1:8788"
    # TLS towards the TOKIWA server (audit #139). The Gate's client does not read SSL_CERT_FILE / HTTPS_PROXY (it is
    # built with trust_env=False on purpose), so a private CA has to be named here. server_ca_file: PEM bundle that
    # is trusted *instead of* the public CA list (like curl --cacert): a certificate from any other CA is refused.
    # verify_tls=false switches certificate checking off altogether (same name and meaning as agent.verify_tls);
    # the Gate then talks to whoever answers - lab use only. server_client_cert / server_client_key: client
    # certificate (+ key; may be one PEM file) for a server or reverse proxy that requires mutual TLS.
    verify_tls: bool = True
    server_ca_file: Path | None = None
    server_client_cert: Path | None = None
    server_client_key: Path | None = None
    # A plain http:// server_url to a non-loopback host (or https with verify_tls off) sends the API token and the
    # policy in the clear / to whoever answers, and the policy decides what the protected site serves (audit #139).
    # Warned about at startup; TOKIWA_STRICT_CONFIG=1 refuses to start. true = "this path is private" (e.g. the
    # compose network, a VPN): no warning, no refusal.
    allow_insecure_server: bool = False
    ingest_token: SecretStr | None = None
    # File holding the token (preferred). Re-read when it changes and after a 401, so a rotated token is
    # picked up without restarting the gate. Takes precedence over ingest_token when readable.
    token_file: Path | None = None
    sensor_id: str = "gate-1"
    capture_body_bytes: int = 4096
    # Audit #185 (#21). What an event keeps of a long value, after masking: the first ``capture_field_chars`` characters
    # of the path, the query and every header value (the cut used to be llm.redaction.max_field_chars = 2048, a limit
    # chosen for the size of an LLM prompt, so a signature never saw characters 2048-8192 that the server inspects);
    # and the last ``capture_tail_chars`` of those values and of the body (``capture_body_bytes`` is the body's head;
    # the tail is in bytes), so padding in front of a payload does not push it out of the event. A cut leaves an
    # inline marker "...[truncated N chars]...", the tag ``gate:truncated`` and the label ``gate.truncated``. The
    # defaults equal the server's inspection window (detection.web.max_inspect_chars / inspect_tail_chars); a smaller
    # value here shrinks what the detectors can see, a larger one is stored but not inspected. Larger values cost
    # storage only for requests that exceed them (typical requests are unchanged). Does not change what the LLM
    # sees: llm.redaction.max_field_chars still sizes the prompts. 0 for the tail = head only.
    capture_field_chars: int = Field(default=8192, ge=64)
    capture_tail_chars: int = Field(default=4096, ge=0)
    # ADR-0011 decision 2 (audit #156): fields of the protected application whose value an event must not keep, e.g.
    # ["name", "tel", "address"] - form / query parameters, JSON keys (with everything below them) and multipart parts.
    # The event keeps the name and the shape of the value ("[REDACTED:field:le16:digit-symbol]": a length bucket and
    # the kinds of characters). A value in an attack shape (tokiwa.payload_shapes) stays, so the server's detectors still
    # see it; an attack the classifier does not know is invisible in a named field, hence empty by default. One name per
    # entry, as the application writes it; case, "_" and "-" do not matter, and "tel" also covers user[tel], user.tel and
    # form1:tel. No wildcards. Headers: llm.redaction.sensitive_headers. Not covered: values in the path, XML elements,
    # CSV, inline GraphQL arguments, and events of other sensors (docs/gate.md section 3; cost: section 7).
    capture_omit_fields: list[str] = Field(default_factory=list)
    # ADR-0009 S3 (#49 / #192): with a key here the Gate labels each request with a keyed reference to its credential
    # (session cookie, Authorization or API key; never the value), so the server can tell the clients behind one address
    # apart. Hex, at least 16 bytes (`tokiwa gate derive-key` makes one; deception.gate_derive_key itself is refused). Only
    # the Gates need it, the same on every Gate in front of a site; TOKIWA_GATE__CREDENTIAL_REF_KEY_FILE reads it from a
    # file. Unset (default): no label, sessions as before. credential_ref_cookies: more session cookie names, for a site
    # whose cookie is not one of the usual ones (tokiwa.credential_ref.SESSION_COOKIES); not a cookie whose value changes
    # with every response. A key or a name that cannot be used is logged as an error and no label is written;
    # TOKIWA_STRICT_CONFIG=1 refuses to start then.
    credential_ref_key: SecretStr | None = None
    credential_ref_cookies: list[str] = Field(default_factory=list)
    batch_size: int = 100
    flush_interval_seconds: float = 1.0
    policy_refresh_seconds: float = 5.0
    # Audit #32: the last policy fetched is saved here and enforced at startup until the server answers, so a Gate
    # restarted during a server outage keeps blocking. None = <server.data_dir>/gate-policy-<sensor_id>.json.
    persist_policy: bool = True
    policy_cache_file: Path | None = None
    # Audit #139: the server signs each policy with an Ed25519 key. Pin its public key here (``ed25519:<base64>`` from
    # `tokiwa gate policy-key`; several keys separated by commas / spaces while the server key is rotated) and the Gate
    # refuses an unsigned / wrongly signed policy - fetched or read from policy_cache_file - and keeps the last good
    # one. Unset: policies are accepted without verification (health / stats say `unverified`; startup warns).
    # policy_public_key_file: one key per line. A named file that is missing or holds no key refuses startup
    # (a typo must not quietly turn verification off).
    # Issue #244 (hybrid): add ``mldsa65:<64 hex>`` (the SHA-256 of the server's ML-DSA-65 public key, printed by
    # `tokiwa gate policy-key --mldsa`) next to the ed25519 key and the Gate accepts a policy only if BOTH signatures
    # verify; it then asks the server for the envelope form. An mldsa65 pin without an ed25519 key refuses startup.
    policy_public_key: str | None = None
    policy_public_key_file: Path | None = None
    # Audit #190: when no policy has been confirmed by the server (200 / 304 that passed the checks) for this many
    # minutes - server down, unreachable, or its answers refused - /__tokiwa/health reports status "degraded" to
    # operators (HTTP status stays 200, see docs/gate.md) and, once the server answers again, the Gate sends a
    # gate.health event saying how long it ran without a policy / on the saved one. 2 = a blip of tens of seconds
    # (a server restart) does not flip it, yet the operator is told earlier than with the previous 5; the policy is
    # fetched every policy_refresh_seconds (5 s), and the outage report needs 60 s regardless (OUTAGE_REPORT_MIN_SECONDS).
    # 0 = never degraded.
    server_degraded_after_minutes: float = Field(default=2.0, ge=0)
    # A saved policy older than this (by its generated_at) is not enforced at startup. 0 = no limit.
    policy_cache_max_age_hours: float = Field(default=168.0, ge=0)
    trust_forwarded_for: bool = False
    # Audit #22: with trust_forwarded_for, X-Forwarded-For is honoured only when the TCP peer is one of these
    # proxies (IPs / CIDRs, e.g. ["10.0.0.0/8"] for the LB subnet). The chain is walked from the right, skipping
    # entries that are themselves trusted proxies, so CDN -> LB -> Gate works when both hops are listed. Empty
    # keeps the legacy behaviour (any peer is trusted, one hop) with a startup warning; TOKIWA_STRICT_CONFIG=1
    # refuses to start in that case.
    trusted_proxies: list[str] = Field(default_factory=list)
    # Requests with more header lines than this are answered 431 instead of being forwarded (events keep at most
    # 64 header names, so the rest would reach the upstream unseen). Apache's LimitRequestFields default. 0 = off.
    max_request_headers: int = Field(default=100, ge=0)
    # The same for the size of all header lines together (names, values, 4 bytes per line; the request line has its own
    # limit in the parser). The default is what an event has room for (gate.capture.MAX_RECORDED_HEADER_CHARS): of a
    # request that is forwarded, no header is left out for its size. AWS ALB takes 64 KB as well, Go 1 MB. 0 = off.
    max_request_header_bytes: int = Field(default=64 * 1024, ge=0)
    # Client-address / scheme / routing headers (Forwarded, X-Real-IP, CF-Connecting-IP, X-Original-URL, ...) are
    # removed before forwarding, so a client cannot claim another address to the upstream. List the ones a
    # trusted proxy in front of the Gate sets and the upstream reads (e.g. ["cf-connecting-ip"] behind Cloudflare)
    # to pass them through unchanged. Case-insensitive.
    forward_client_headers: list[str] = Field(default_factory=list)
    # Real files on the upstream that must never be served (a virtual patch, #213): a real /.env or /.git/ in the
    # webroot. The Gate answers 404 itself for these paths and every spelling variant of them (the decoy matching's
    # normalisation: case, backslash as slash, ;params, NTFS ::$DATA, trailing dot / space, percent / double /
    # overlong UTF-8 encodings) and never forwards the request, for every method. Checked after blocked /
    # rate_limited / tarpit (those clients get the same 403 / 429 / delay as on any other path, so the answer does
    # not list the protected files) and before decoys and the upstream. Syntax as decoy paths: an exact path, or a
    # prefix ending in * (["/.env", "/.git/*"]). Gate-local on purpose (not part of the server policy): it works
    # before the first policy and while the server is unreachable. A catch-all ("/", "/*") is refused: warned about
    # and ignored, and TOKIWA_STRICT_CONFIG=1 refuses to start. By default the Gate's 404 page differs from the
    # upstream's own (docs/gate.md §8, #246): the four not_found_* settings below let the operator copy the upstream's.
    protected_paths: list[str] = Field(default_factory=list)
    # The answer to a protected path AND the deceive generic 404 (``gate:decoy_generic``), chosen by the operator so it
    # can look like the upstream's own "not found" (#246, decision C: nothing is fetched or learned at run time).
    # All four unset (404, no file, no content type, no headers) = the built-in Apache-style page, as before.
    # Checked when the Gate starts and refuses to start (ConfigError) instead of falling back quietly: a named
    # not_found_body_file that is missing / a directory / empty / larger than 64 KiB; a status that is not 200 or
    # 400-499 (200 = the SPA-style "every path answers 200" fallback; redirects are not offered: a 3xx answered for
    # every probe would also reveal a Location); a content type or header with CR / LF / NUL / non-Latin-1; a header
    # name that is not an HTTP token, appears twice (case-insensitive) or is one the Gate must own: set-cookie (it would
    # hand one session to everybody), hop-by-hop headers, content-length / content-type (has its own setting) /
    # content-encoding / date / cache-control / cdn-cache-control / surrogate-control (the answer stays no-store: the
    # deceive 404 is meant for one client, #148). Headers are written as given (a ``server`` here replaces the one the
    # Gate learned from the upstream). The body file is read once at start-up (restart to change it); it is sent
    # byte for byte, never with the requested path in it. Not solved: the Gate answers without an upstream round
    # trip, so the response time can still differ (unmeasured, docs/gate.md §8).
    not_found_status: int = 404
    not_found_body_file: Path | None = None
    not_found_content_type: str | None = None
    not_found_headers: dict[str, str] = Field(default_factory=dict)
    # Behind a CDN (audit #211): wherever the Gate sets Cache-Control: no-store on its own answers (403 / 429 /
    # decoys / the deceive 404 / 502 ...), also send CDN-Cache-Control: no-store (RFC 9213) and
    # Surrogate-Control: no-store, for CDN settings that override the origin's Cache-Control. A decoy's own
    # Cache-Control still wins (then none of these is added). Off by default: without a CDN in front the headers
    # reach the client and mark the Gate's answers as different from the upstream's (#246).
    # TODO(verify): which CDN honours (and strips) which header; whether to add Vary: * as well (unverified whether
    # the HTTP semantics allow a reverse proxy to generate it for its own answers).
    cdn_no_store: bool = False
    # Tarpit holds each matching request for up to 30 s. Requests beyond these many held at once (in total / per
    # client IP) get 429 instead of a slot, so a flood of fire-and-forget requests cannot pile up in the Gate. 0 = no cap.
    tarpit_max_concurrent: int = Field(default=256, ge=0)
    tarpit_max_per_client: int = Field(default=8, ge=0)
    # Audit #39 (slow POST / slowloris): a request body that sends nothing for body_idle_timeout_seconds, or is not
    # complete after body_total_timeout_seconds, is answered 408 and its upstream connection freed (one byte every
    # few seconds held an upstream connection forever; ~530 of them exhausted the pool). 0 = no limit.
    body_idle_timeout_seconds: float = Field(default=15.0, ge=0)
    body_total_timeout_seconds: float = Field(default=120.0, ge=0)
    # Requests in flight per client IP (the resolved client, see trusted_proxies). Beyond it: 429 at once, with an
    # event. Header-phase slowloris happens before the Gate sees a request: put nginx / a load balancer with a
    # header timeout in front (docs/wiki Sensors). 0 = no limit.
    max_requests_per_client: int = Field(default=64, ge=0)
    # Audit #191: a request still running after this many seconds (tarpit delay excluded) is announced once, before it
    # finishes, as a ``gate.health`` event (tag ``gate:in_progress``); at most this many announcements a minute (the
    # rest are counted in /__tokiwa/health; 0 = no cap). The gate.http event still comes when the request ends. 0 s = off.
    inflight_report_seconds: float = Field(default=15.0, ge=0)
    inflight_report_max_per_minute: int = Field(default=30, ge=0)
    # Audit #193: past half of --max-queue (events in memory) the oldest are moved to append-only files in this directory
    # (created 0700, files 0600) and sent first once the server answers again. None = <server.data_dir>/gate-spool-<sensor_id>.
    # Total size cap in MiB; beyond it the oldest segments are deleted and counted in the gate.health drop report.
    # 0 = no spool (memory only, as before). A directory that cannot be written is a warning, not an error.
    spool_max_mb: int = Field(default=256, ge=0, le=100_000)
    spool_dir: Path | None = None

    @field_validator("capture_omit_fields")
    @classmethod
    def _check_omit_fields(cls, value: list[str]) -> list[str]:
        """Refuse an entry that can never match a field: a typo must not silently go on storing the values."""
        out: list[str] = []
        for raw in value:
            name = raw.strip()
            if not name.strip("_- "):
                raise ValueError("capture_omit_fields has an empty entry")
            if len(name) > 128:
                raise ValueError(f"capture_omit_fields entry {name[:40]!r}... is longer than 128 characters")
            if any(c in "[].$:/" for c in name):
                raise ValueError(
                    f"capture_omit_fields entry {name!r}: write one part of the name ('tel' covers user[tel], "
                    "user.tel, form1:tel and /user/tel)"
                )
            if any(c in "*?%&=;,<>(){}#'\"\\" or not c.isprintable() for c in name):
                raise ValueError(
                    f"capture_omit_fields entry {name!r}: only a plain field name is allowed (no wildcards, no "
                    "percent-encoding, no control characters)"
                )
            if name not in out:
                out.append(name)
        return out


class AgentSettings(BaseModel):
    """TOKIWA Agent: host sensor process that pushes telemetry to the server."""

    server_url: str = "http://127.0.0.1:8788"
    ingest_token: SecretStr | None = None
    sensor_id: str | None = None  # defaults to hostname
    interval_seconds: float = 10.0
    host_sensor: bool = True
    nginx_json_logs: list[Path] = Field(default_factory=list)
    caddy_json_logs: list[Path] = Field(default_factory=list)
    suricata_eve_logs: list[Path] = Field(default_factory=list)
    zeek_log_dirs: list[Path] = Field(default_factory=list)
    # Collect ESTABLISHED connections (new ones since the previous poll -> CONNECTION events). SYN_RECV (half-open) is not
    # reported per connection: it becomes a per-port count summary (labels.connection_summary=syn_recv).
    connections: bool = True
    max_connections_per_cycle: int = 1000
    # Skip unconnected UDP sockets on ephemeral ports (client sockets; would make PORT_CHANGE noisy).
    udp_ignore_ephemeral: bool = True
    # Send the command line of socket-owning processes (audit #70). Secrets in argv (--password X, -pX,
    # curl -u user:pass, NAME_KEY=X ...) are masked on the host first, but the masking is a heuristic. Off by default
    # (audit #215, decision B of the PR #243 review): no built-in detector or bundled Sigma rule reads it; it feeds
    # your own Sigma rules on process.cmdline, decoy-token matching in command lines and the investigation view.
    # false sends only name / exe / user.
    send_cmdline: bool = False
    # Where log tailing starts on first open: "end" (only new lines) or "beginning" (replay the file).
    log_start_at: Literal["end", "beginning"] = "end"
    # Audit #122: where each log was read up to, saved after events were delivered and used after a restart, so
    # lines written while the agent was stopped are read (not skipped, not re-sent from the beginning).
    # None = <server.data_dir>/agent-positions-<sensor_id>.json. log_start_at applies only to files with no
    # saved position.
    persist_positions: bool = True
    positions_file: Path | None = None
    log_poll_seconds: float = 1.0
    # Time zone of log timestamps written without a UTC offset (audit #131), e.g. "Asia/Tokyo", "+09:00", "UTC".
    # Unset: they are read as UTC and counted (agent.health event / warning). Offsets in the log always win.
    log_timezone: str | None = None
    # A log source with unparseable lines / timestamps is reported (warning + agent.health event) at once, then
    # at most every N seconds with the counts in between.
    health_report_seconds: float = 300.0
    # Shipper: events per POST (server max 5000), in-memory buffer cap while the server is unreachable.
    batch_size: int = 500
    max_buffer_events: int = 50_000
    max_retries: int = 3
    verify_tls: bool = True
    # Audit #171 / #231: 429 / 503 with a Retry-After header make the shipper wait that long (capped here) before
    # the next send instead of its own exponential backoff. Without the header the backoff applies as before.
    retry_after_max_seconds: float = Field(default=120.0, ge=0)
    # Audit #189 (4) B: a batch the server answers with HTTP 5xx (not 502/503/504) in this many flush cycles in a
    # row is split in halves to find the event it chokes on. That event is DROPPED (not spooled to disk) and reported
    # in an agent.health event (id, kind, dataset, size; never its content), but only when other events were accepted
    # in the same pass and a control request succeeded afterwards. A down server never causes a drop. 0 = never split.
    poison_after_failures: int = Field(default=3, ge=0)
    # Audit #196: every N seconds one agent.health event per log source with its totals (lines, parser errors,
    # unparsed lines, lost bytes) and its lag (file size - read position). 0 = off.
    log_stats_seconds: float = Field(default=60.0, ge=0)
    # Audit #79: when nothing else was sent to the server for this many seconds (a quiet log, log_stats_seconds 0, no host
    # sensor) the agent sends an empty POST /api/v1/ingest/heartbeat so the server can tell "quiet" from "dead"
    # (system.sensor_silent). Skipped while the shipper backs off. 0 = off. An older server answers 404: retried hourly.
    heartbeat_seconds: float = Field(default=60.0, ge=0)
    # While a log still has unread data after a poll, the agent reads again without waiting for log_poll_seconds, at
    # most this many polls in a row (then it waits once, so the host sensor and the shipper get their turn), and
    # not while the shipper is backing off or holds more than half of max_buffer_events. 0 = always wait.
    log_catchup_max_polls: int = Field(default=20, ge=0)
    # Server side (detector sensor.log_lag): alert when a log source reports a lag of at least this many bytes
    # in its periodic stats. 0 = off.
    log_lag_alert_bytes: int = Field(default=64 * 1024 * 1024, ge=0)
    # --- server-side knobs for host telemetry (read by enrich/ports.py and detectors/net_port_scan.py) ---
    # First PORT_SNAPSHOT from an unknown host: "info" emits PORT_CHANGE(opened) marked initial (alerts at
    # info severity), "learn" silently records the listeners as the host's starting state.
    ports_first_snapshot: Literal["info", "learn"] = "info"
    scan_window_seconds: float = 60.0
    scan_port_threshold: int = 20  # distinct destination ports from one source within the window
    scan_host_threshold: int = 10  # distinct destination hosts from one source within the window

    @field_validator("log_timezone")
    @classmethod
    def _valid_log_timezone(cls, v: str | None) -> str | None:
        from tokiwa.sensors.tz import resolve_timezone  # stdlib-only module

        resolve_timezone(v)  # a typo must fail at startup, not silently mean UTC
        return v


class NotifySettings(BaseModel):
    # Minimal env-configured default channel; richer channels are managed in the DB/UI.
    default_webhook_url: str | None = None
    default_min_severity: Literal["info", "low", "medium", "high", "critical"] = "high"
    # Self-monitoring alerts (``system.*``: a silent sensor, the LLM budget, a triage backlog, #79) reach every enabled
    # channel whatever its minimum severity. They report that the rest of the alerting may have stopped working (a
    # silent sensor sends no alerts of its own), so a channel left at the default ``high`` must not drop them as
    # "medium". Only alerts without a source IP count (the self-monitoring job raises them; detectors on telemetry
    # never use the ``system.`` prefix). Off: ``system.*`` alerts follow the channel's minimum severity like others.
    system_alerts_ignore_min_severity: bool = True
    public_ui_url: str | None = None
    # Message language: Japanese, English, or both (ja first).
    language: Literal["ja", "en", "both"] = "both"
    # Same target (source IP / incident / action target) is notified at most once per N minutes,
    # unless the severity went up.
    dedup_minutes: int = 10
    # Audit #117: per channel, at most this many alert / incident notifications a minute; the rest is summed up
    # in one digest a minute later (approval requests are never held back). 0 = no limit.
    max_per_minute: int = Field(default=20, ge=0)
    # Channel sends in flight at once (a burst of bus events no longer opens a connection each).
    max_concurrent_sends: int = Field(default=4, ge=1)
    # Send approval requests for new response proposals (action.proposed).
    notify_action_proposals: bool = True
    # Audit #128 / #168: include free text written by the LLM (incident summary, proposal reason) in messages to
    # external channels. Off: it is steerable through the telemetry (fake links in approval requests) and may
    # quote personal data from the evidence into a third-party service; the UI link still leads to it.
    include_summary: bool = False
    # Include source IPs and IP / CIDR action targets (off where IP addresses count as personal data).
    include_source_ip: bool = True
    # Allowed destination hosts for webhook/slack/discord ("example.com" exact, ".example.com" suffix).
    # Empty = any host.
    allowed_hosts: list[str] = Field(default_factory=list)
    # SSRF guard: refuse destinations resolving to private / loopback / link-local / reserved addresses.
    # Disable for lab receivers on a private network.
    block_private_destinations: bool = True
    http_timeout_seconds: float = 10.0
    # --- e-mail channels (audit #118) ---
    # ``password_env`` of an e-mail channel may only name TOKIWA_NOTIFY_SMTP_* / TOKIWA_SMTP_PASSWORD* variables,
    # plus the exact names listed here (set in the config file / environment, never from the web UI). TOKIWA's
    # own settings (TOKIWA_<SECTION>__*) and LLM / cloud credentials (ANTHROPIC_*, AWS_* ...) are always refused.
    smtp_password_envs: list[str] = Field(default_factory=list)
    # Allowed SMTP hosts ("example.com" exact, ".example.com" suffix). Empty = any host.
    smtp_allowed_hosts: list[str] = Field(default_factory=list)
    # Refuse SMTP hosts resolving to private / loopback / link-local addresses. Off by default: internal mail
    # relays are common. When on, the connection goes to the address that was checked (#230), like webhooks (#103).
    smtp_block_private: bool = False
    # Allow SMTP AUTH without TLS (starttls=false and ssl=false). Off: the password would cross the network in
    # clear text.
    smtp_allow_plaintext_auth: bool = False
    # --- reliable delivery of approval requests (issue #199) ---
    # An approval request (action.proposed) that no channel accepted (429 / timeout / 5xx ...) is kept in the
    # database (notify_outbox) and retried with exponential back-off and jitter, so a person is not left without the
    # request just because Slack was down for a minute. Only the channel id and the already masked text are stored.
    outbox_enabled: bool = True
    # Stop retrying after this many hours and record the notification as ``failed`` (listed at /api/v1/notify/outbox).
    outbox_give_up_hours: float = Field(default=24.0, gt=0)
    # Delay before the first retry; doubled for each further attempt (+-20 % jitter), capped by the maximum.
    outbox_initial_backoff_seconds: float = Field(default=30.0, gt=0)
    outbox_max_backoff_seconds: float = Field(default=3600.0, gt=0)
    # Delivered / given-up rows are deleted after this many days.
    outbox_retention_days: int = Field(default=30, ge=1)
    # --- grouping of approval requests (issue #188) ---
    # The first approval request of a campaign (incident when there is no campaign) goes out at once; further ones
    # within this many seconds are sent together as one message ("N approval requests ..."). 0 = one message each.
    # Every proposal stays individually visible and approvable in the UI. TODO(verify): the default (60 s) is a guess.
    proposal_group_seconds: int = Field(default=60, ge=0)


class CopilotSettings(BaseModel):
    enabled: bool = True
    max_tool_iterations: int = 8
    max_history_messages: int = 40
    # Interactive Q&A with multi-step tool use benefits from the strong model; "fast" trades quality for cost.
    tier: Literal["fast", "deep"] = "deep"
    # Upper bound (chars of JSON) for one tool result handed to the LLM. Lists are trimmed to fit.
    max_tool_result_chars: int = 12_000
    # Audit #164: each message can drive up to max_tool_iterations deep-tier calls against the shared daily
    # budget. Minimum role to start conversations / send messages (viewers can still read their old ones).
    min_role: Literal["viewer", "analyst", "admin"] = "analyst"
    # Per-user messages per minute (0 = unlimited).
    messages_per_minute: int = 6
    # Audit #234: per-user messages per UTC day, counted from the stored messages so it holds across workers and
    # restarts (unlike the per-minute limit). 0 = unlimited (default: the right number depends on the budget).
    messages_per_day: int = Field(default=0, ge=0)
    # --- links in answers (audit #97 / #237) ---
    # External domains whose https links an answer may make clickable ("example.com" = that host only,
    # ".example.com" = the domain and every subdomain; same format as notify.allowed_hosts). Admins can override the
    # list at run time (Copilot page -> link domains; stored in settings_kv "copilot.link_policy"); that override wins
    # until it is reset. The defaults equal the front end's built-in list (nothing changes on upgrade). Deliberately
    # no general hosting sites (github.com, *.github.io, pastebins ...).
    link_allowed_domains: list[str] = Field(
        default_factory=lambda: [
            ".nvd.nist.gov",
            ".cve.org",
            ".cve.mitre.org",
            ".attack.mitre.org",
            ".cwe.mitre.org",
            ".capec.mitre.org",
            ".cisa.gov",
            ".jvn.jp",
            ".osv.dev",
            ".first.org",
        ]
    )
    # A URL that appeared in a tool result of the conversation (telemetry an attacker can write) is never
    # clickable in an answer, even on an allowed domain. Turn off only if analysts need to follow reference
    # links that lookup_vuln returns (they are then unfiltered).
    block_tool_result_urls: bool = True


class RetentionSettings(BaseModel):
    """Data retention, capacity guard and degraded storage (audit #80, #171; owned by tokiwa.retention).

    Days: 0 = keep for ever. The periodic purge never deletes the audit log unless ``audit_days`` is set, and never
    deletes what an open incident, a pending / active response action or a deception trip relies on
    (tokiwa.retention.protect). TODO(verify): the defaults below are first guesses from the audit's size
    measurements (docs/deploy.md section 13), not tuned values.
    """

    enabled: bool = True
    # Purge job cadence, and how long after the *process start* the first purge waits. After an update that
    # introduces retention the first run can delete a lot: the delay leaves time to read the startup log line (it
    # lists what would go) and to run `tokiwa retention run --dry-run`. 0 = no delay.
    interval_minutes: float = Field(default=60.0, ge=1.0)
    initial_delay_minutes: float = Field(default=60.0, ge=0.0)
    # Rows per transaction, the pause between transactions (lets ingest take the SQLite write lock) and the time
    # one run may use (what is left goes to the next run).
    batch_size: int = Field(default=1000, ge=50, le=10_000)
    pause_ms: int = Field(default=50, ge=0, le=5000)
    max_run_seconds: float = Field(default=600.0, ge=5.0)
    # --- normal retention (days) ---
    events_days: int = Field(default=30, ge=0)
    # Blank ``raw`` and ``http.request_body`` / headers of events older than this (the event row stays). 0 = off.
    events_body_days: int = Field(default=0, ge=0)
    actor_sessions_days: int = Field(default=30, ge=0)
    # llm_calls: the prompt / response text is by far the biggest part of the database (~10 KB per row), the cost
    # and usage columns are small and feed the budget view.
    llm_calls_body_days: int = Field(default=7, ge=0)
    llm_calls_days: int = Field(default=90, ge=0)
    alerts_days: int = Field(default=180, ge=0)
    incidents_days: int = Field(default=180, ge=0)
    # Never deleted by default. If you set them: the audit log is the record of who did what.
    audit_days: int = Field(default=0, ge=0)
    deception_trips_days: int = Field(default=0, ge=0)
    access_log_days: int = Field(default=0, ge=0)
    # --- capacity (#80 C) ---
    # Below this free-space percentage of the volume that holds the database, the purge uses the ``pressure_*``
    # retention instead (bodies first). SQLite: the volume of the database file (+ pages SQLite itself has free).
    # PostgreSQL: the app cannot see the server's disk, so set ``max_db_mb`` (pg_database_size) or point
    # ``disk_path`` at a mounted path that shares the data volume.
    pressure_free_percent: float = Field(default=10.0, ge=0.0, le=100.0)
    pressure_events_days: int = Field(default=7, ge=0)
    pressure_events_body_days: int = Field(default=1, ge=0)
    pressure_actor_sessions_days: int = Field(default=7, ge=0)
    pressure_llm_calls_body_days: int = Field(default=1, ge=0)
    pressure_llm_calls_days: int = Field(default=30, ge=0)
    # Upper limit for the database size in MiB (0 = off). Pressure when the size exceeds 100 - pressure_free_percent
    # of it, degraded storage when it exceeds 100 - degraded_free_percent.
    max_db_mb: int = Field(default=0, ge=0)
    # Volume to measure instead of the database file's directory (needed for PostgreSQL).
    disk_path: Path | None = None
    # --- degraded storage (#171 b) ---
    # Below this free percentage new events are stored without their large fields (raw record, request body,
    # headers, LLM-app prompt) and tagged ``storage_degraded``; detection and alerts are unaffected. 0 = never.
    degraded_free_percent: float = Field(default=5.0, ge=0.0, le=100.0)
    # --- readiness (#171 a): GET /api/v1/health/ready ---
    ready_ingest_window_seconds: float = Field(default=300.0, ge=10.0)
    ready_ingest_min_requests: int = Field(default=5, ge=1)
    ready_ingest_failure_ratio: float = Field(default=0.2, gt=0.0, le=1.0)


class SelfMonitorSettings(BaseModel):
    """TOKIWA watching itself: silent sensors, LLM budget, triage backlog (audit #79; owned by tokiwa.selfmon).

    The findings are internal alerts (``system.*``, no source IP) built by a periodic job from state kept in the
    database, so several workers / replicas agree and one episode is one alert. TODO(verify): every default below
    is a first guess (no field data yet), not a tuned value.
    """

    enabled: bool = True
    check_interval_seconds: float = Field(default=60.0, ge=10.0)
    # --- system.sensor_silent ---
    # An ingest / gate token that was used before and has not been used for this long is silent. 0 = off. Agents send a
    # heartbeat every agent.heartbeat_seconds (60) when they have nothing else to send, a Gate polls every 5 s, so
    # 15 minutes is generous: it also covers a server that was down for a while.
    silence_minutes: float = Field(default=15.0, ge=0)
    # A token silent for longer than this is a decommissioned sensor, not an incident (and nothing is raised for the
    # tokens left over from before this feature existed). 0 = no limit.
    silence_horizon_hours: float = Field(default=24.0, ge=0)
    # Token names (fnmatch patterns) or ids that are never reported as silent (a sensor that is switched off on purpose).
    silence_exclude: list[str] = Field(default_factory=list)
    # --- system.llm_budget (notification thresholds of the daily budget, ratio of llm.daily_budget_usd) ---
    # Each threshold is reported once when the 24 h spend crosses it upward and is re-armed when the ratio falls below
    # (threshold - budget_rearm_margin): the 24 h window moves, so the ratio goes up and down. Severity: >= 1.0 high,
    # >= 0.8 medium, below that info. Empty = off.
    budget_thresholds: list[float] = Field(default_factory=lambda: [0.5, 0.8, 1.0])
    budget_rearm_margin: float = Field(default=0.05, ge=0.0, le=0.5)
    # --- system.triage_backlog (alerts without a verdict; only when triage.auto_triage is on) ---
    # Raised when the backlog reaches this many alerts OR the oldest waits this long. 0 = that condition is off.
    # Re-armed when both are below backlog_rearm_ratio times their thresholds.
    backlog_alert_count: int = Field(default=100, ge=0)
    backlog_alert_age_minutes: float = Field(default=30.0, ge=0)
    backlog_rearm_ratio: float = Field(default=0.5, ge=0.0, le=1.0)

    @field_validator("budget_thresholds")
    @classmethod
    def _thresholds(cls, v: list[float]) -> list[float]:
        if any(not 0 < t <= 10 for t in v):
            raise ValueError("budget_thresholds must be ratios greater than 0 (1.0 = 100 %)")
        return sorted(set(v))


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="TOKIWA_",
        env_nested_delimiter="__",
        extra="ignore",
    )

    env: Literal["dev", "prod", "test"] = "dev"
    log_level: str = "INFO"
    server: ServerSettings = Field(default_factory=ServerSettings)
    auth: AuthSettings = Field(default_factory=AuthSettings)
    database: DatabaseSettings = Field(default_factory=DatabaseSettings)
    llm: LLMSettings = Field(default_factory=LLMSettings)
    detection: DetectionSettings = Field(default_factory=DetectionSettings)
    triage: TriageSettings = Field(default_factory=TriageSettings)
    intel: IntelSettings = Field(default_factory=IntelSettings)
    response: ResponseSettings = Field(default_factory=ResponseSettings)
    deception: DeceptionSettings = Field(default_factory=DeceptionSettings)
    gate: GateSettings = Field(default_factory=GateSettings)
    agent: AgentSettings = Field(default_factory=AgentSettings)
    notify: NotifySettings = Field(default_factory=NotifySettings)
    copilot: CopilotSettings = Field(default_factory=CopilotSettings)
    retention: RetentionSettings = Field(default_factory=RetentionSettings)
    selfmon: SelfMonitorSettings = Field(default_factory=SelfMonitorSettings)

    def api_docs_exposed(self) -> bool:
        """``server.expose_docs`` when set, otherwise off in production and on elsewhere (audit #232)."""
        if self.server.expose_docs is not None:
            return self.server.expose_docs
        return self.env != "prod"

    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: type[BaseSettings],
        init_settings: PydanticBaseSettingsSource,
        env_settings: PydanticBaseSettingsSource,
        dotenv_settings: PydanticBaseSettingsSource,
        file_secret_settings: PydanticBaseSettingsSource,
    ) -> tuple[PydanticBaseSettingsSource, ...]:
        # _FILE variables come first so that an empty direct variable (Compose "${X:-}") does not hide the file.
        return (
            init_settings,
            _FileEnvSource(settings_cls),
            env_settings,
            dotenv_settings,
            _YamlSource(settings_cls),
            file_secret_settings,
        )


CONFIG_ENV = "TOKIWA_CONFIG"
DEFAULT_CONFIG_FILE = "tokiwa.yaml"
STRICT_CONFIG_ENV = "TOKIWA_STRICT_CONFIG"
_TRUE = {"1", "true", "yes", "on"}
_FALSE = {"0", "false", "no", "off"}

log = logging.getLogger(__name__)


class ConfigError(ValueError):
    """Raised by :func:`get_settings` when the configuration has problems it refuses (:func:`strict_config_mode`).

    The message names keys and paths only, never values (a misspelt API-key variable must not reach a log).
    """


def config_file_path() -> tuple[Path | None, bool]:
    """The YAML file to read and whether ``TOKIWA_CONFIG`` named it explicitly.

    Unset: ``./tokiwa.yaml``, optional. Empty or ``/dev/null``: no file on purpose (tests, benchmarks).
    """
    raw = os.environ.get(CONFIG_ENV)
    if raw is None:
        return Path(DEFAULT_CONFIG_FILE), False
    raw = raw.strip()
    if not raw or raw == os.devnull:
        return None, True
    return Path(raw).expanduser(), True


def load_config_file() -> dict[str, Any]:
    """Contents of the YAML file, ``{}`` when there is none (a missing explicit file is reported, not raised)."""
    path, _ = config_file_path()
    if path is None or not path.is_file():
        return {}
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    if not isinstance(data, dict):
        raise ValueError(f"{path}: top-level YAML must be a mapping")
    return data


def strict_config_enabled() -> bool:
    """``TOKIWA_STRICT_CONFIG=1``: refuse every reported problem (the other strict checks follow this one only)."""
    return os.environ.get(STRICT_CONFIG_ENV, "").strip().lower() in _TRUE


def strict_config_mode(settings: Settings) -> Literal["all", "file", "off"]:
    """Which reported configuration problems refuse startup (audit #206).

    ``all``: ``TOKIWA_STRICT_CONFIG=1``. ``off``: ``TOKIWA_STRICT_CONFIG=0`` (only warn). Unset: ``file`` with
    ``env=prod`` - problems with the config file itself, never the ``TOKIWA_*`` variables, which the platform may add
    (a CI-only variable did exactly that; Kubernetes service links name variables after the Service) - and ``off``
    elsewhere.
    """
    raw = os.environ.get(STRICT_CONFIG_ENV, "").strip().lower()
    if raw in _TRUE:
        return "all"
    if raw in _FALSE:
        return "off"
    return "file" if settings.env == "prod" else "off"


class _YamlSource(PydanticBaseSettingsSource):
    def get_field_value(self, field: Any, field_name: str) -> tuple[Any, str, bool]:  # pragma: no cover
        return load_config_file().get(field_name), field_name, False

    def __call__(self) -> dict[str, Any]:
        return load_config_file()


def read_secret_file(variable: str, raw_path: str) -> str:
    """Contents of the file named by a ``*_FILE`` variable, without the trailing newline.

    Errors name the variable and the path, never the contents.
    """
    path = Path(raw_path.strip()).expanduser()
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        reason = exc.strerror if isinstance(exc, OSError) and exc.strerror else type(exc).__name__
        raise ValueError(f"{variable}: cannot read {path} ({reason})") from None
    return text.rstrip("\r\n")


class _FileEnvSource(PydanticBaseSettingsSource):
    """``TOKIWA_<SETTING>_FILE=/run/secrets/name`` reads a string setting from a file (audit #108).

    Lets keys, tokens and database URLs come from Docker / Compose secrets instead of environment variables, which
    ``docker inspect`` and ``/proc/<pid>/environ`` show. Setting both the variable and its ``_FILE`` form is an error
    (the official postgres image behaves the same), unless the direct one is empty.
    """

    def get_field_value(self, field: Any, field_name: str) -> tuple[Any, str, bool]:  # pragma: no cover
        return None, field_name, False

    def __call__(self) -> dict[str, Any]:
        from tokiwa.config_diagnostics import FILE_SUFFIX, resolve_file_env  # imports this module

        out: dict[str, Any] = {}
        direct = {k.upper(): v for k, v in os.environ.items()}
        for name, raw in os.environ.items():
            if not raw.strip():
                continue
            path = resolve_file_env(name)
            if path is None:
                continue
            plain = name[: -len(FILE_SUFFIX)]
            if direct.get(plain.upper(), "") != "":
                raise ValueError(f"both {plain} and {name} are set: use one of them")
            node = out
            for part in path[:-1]:
                node = node.setdefault(part, {})
            node[path[-1]] = read_secret_file(name, raw)
        return out


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    settings = Settings()
    from tokiwa.config_diagnostics import config_issues  # imports this module

    issues = config_issues(settings)
    for issue in issues:
        log.warning("config: %s", issue)
    mode = strict_config_mode(settings)
    if mode == "all" and issues:
        raise ConfigError(
            f"{len(issues)} configuration problem(s) and {STRICT_CONFIG_ENV} is set: "
            + "; ".join(str(i) for i in issues)
            + " (inspect with `tokiwa config show`)"
        )
    file_problems = [i for i in issues if i.source == "file"]
    if mode == "file" and file_problems:
        raise ConfigError(
            f"{len(file_problems)} config file problem(s) and env=prod refuses them by default: "
            + "; ".join(str(i) for i in file_problems)
            + f" (inspect with `tokiwa config show`; {STRICT_CONFIG_ENV}=0 only warns)"
        )
    return settings


def reset_settings_cache() -> None:
    """For tests: force settings to be re-read from the environment."""
    get_settings.cache_clear()


_unreadable_key_files: set[str] = set()


def anthropic_api_key(settings: Settings | None = None) -> str | None:
    """``llm.anthropic_api_key``, else ``ANTHROPIC_API_KEY``, else the file named by ``ANTHROPIC_API_KEY_FILE``."""
    s = settings or get_settings()
    if s.llm.anthropic_api_key is not None:
        return s.llm.anthropic_api_key.get_secret_value() or None
    key = os.environ.get("ANTHROPIC_API_KEY")
    if key:
        return key
    key_file = os.environ.get("ANTHROPIC_API_KEY_FILE", "").strip()
    if not key_file:
        return None
    try:
        return read_secret_file("ANTHROPIC_API_KEY_FILE", key_file) or None
    except ValueError as exc:
        if key_file not in _unreadable_key_files:  # checked on every LLM call: warn once per path
            _unreadable_key_files.add(key_file)
            log.warning("%s", exc)
        return None
