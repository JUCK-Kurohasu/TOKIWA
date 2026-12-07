"""Users, tokens, LLM audit records, rules, jobs, audit log."""

from __future__ import annotations

import ipaddress
from datetime import datetime
from enum import StrEnum
from typing import Annotated, Any

from pydantic import BaseModel, Field, StringConstraints, field_validator

from tokiwa.schemas.common import ORMModel


class Role(StrEnum):
    ADMIN = "admin"
    ANALYST = "analyst"
    VIEWER = "viewer"


class User(ORMModel):
    id: str
    username: str
    role: Role
    created_at: datetime
    last_login: datetime | None = None


class UserCreate(BaseModel):
    username: str = Field(min_length=3, max_length=64, pattern=r"^[A-Za-z0-9_.-]+$")
    password: str = Field(min_length=10, max_length=256)
    role: Role = Role.ANALYST


class LoginRequest(BaseModel):
    # Bounded so an anonymous request cannot make the server hash megabytes (accounts allow <= 64 / 256 chars).
    username: str = Field(max_length=128)
    password: str = Field(max_length=1024)


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int
    user: User


class AuthStatus(BaseModel):
    setup_required: bool
    # Always None since #232 (audit #93): this endpoint is public and a version string lets a scanner match known
    # vulnerabilities. Kept for compatibility; signed-in users get the version from /health.
    version: str | None = None
    # True while setup is pending and POST /auth/setup needs the one-time code from the server log.
    setup_code_required: bool = False


class ApiTokenScope(StrEnum):
    INGEST = "ingest"  # push events (agents, gate)
    GATE = "gate"  # pull gate policy
    READ = "read"  # read-only API automation
    METRICS = "metrics"  # GET /api/v1/metrics only (Prometheus); created by an admin, grants nothing else (audit #79)


class ApiToken(ORMModel):
    id: str
    name: str
    scopes: list[str]
    prefix: str  # first chars for identification; the secret itself is shown only once
    created_at: datetime
    last_used: datetime | None = None
    revoked: bool = False
    # Ingest binding (None = unrestricted). See db.models.core.ApiTokenRow.
    allowed_sensor_ids: list[str] | None = None
    allowed_datasets: list[str] | None = None
    expires_at: datetime | None = None  # None = never expires
    created_by: str | None = None
    rotated_from: str | None = None
    allowed_cidrs: list[str] | None = None  # None = any client address (audit #40)
    last_used_ip: str | None = None


# sensor ids are host names / "gate-1" style ids; dataset patterns are "<family>.<stream>" with fnmatch "*".
SensorIdItem = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9_.:@/-]{1,128}$")]
DatasetPatternItem = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9_.*-]{1,64}$")]


def normalize_cidrs(values: list[str] | None) -> list[str] | None:
    """Parse client networks for a token binding: ``10.0.0.0/8``, ``192.0.2.7`` (= /32), ``2001:db8::/48``.

    Host bits are cleared (``10.1.2.3/8`` -> ``10.0.0.0/8``) and duplicates dropped. Raises ``ValueError``.
    """
    if values is None:
        return None
    out: list[str] = []
    for raw in values:
        try:
            net = ipaddress.ip_network(raw.strip(), strict=False)
        except ValueError as exc:
            raise ValueError(f"not an IP address or network: {raw!r}") from exc
        if str(net) not in out:
            out.append(str(net))
    return out


class ApiTokenCreate(BaseModel):
    name: str = Field(min_length=1, max_length=64)
    # Default ingest only (audit #33): the gate scope reads the whole deception layout, so it is opt-in.
    scopes: list[ApiTokenScope] = Field(default_factory=lambda: [ApiTokenScope.INGEST])
    # Optional ingest binding. Omitted / null = unrestricted. An empty list is rejected (it would mean "deny all").
    allowed_sensor_ids: list[SensorIdItem] | None = Field(default=None, min_length=1, max_length=64)
    allowed_datasets: list[DatasetPatternItem] | None = Field(default=None, min_length=1, max_length=64)
    # None = never expires (backwards compatible default). TODO(decide): default to 90 days? (NOTES #163)
    expires_in_days: int | None = Field(default=None, ge=1, le=3650)
    # Client networks the token may be used from (audit #40). Omitted / null = any address.
    allowed_cidrs: list[str] | None = Field(default=None, min_length=1, max_length=64)

    @field_validator("allowed_cidrs")
    @classmethod
    def _cidrs(cls, value: list[str] | None) -> list[str] | None:
        return normalize_cidrs(value)


class ApiTokenRotate(BaseModel):
    """Issue a replacement with the same name / scopes / binding; the old token stays valid for ``grace_hours``."""

    grace_hours: int = Field(default=24, ge=0, le=24 * 30)  # 0 = revoke the old token immediately
    expires_in_days: int | None = Field(default=None, ge=1, le=3650)  # for the new token (None = never)


class ApiTokenCreated(ApiToken):
    token: str


class LLMCallStatus(StrEnum):
    OK = "ok"
    REFUSED = "refused"
    ERROR = "error"
    BUDGET_EXCEEDED = "budget_exceeded"
    INVALID_OUTPUT = "invalid_output"


class LLMCall(ORMModel):
    id: str
    created_at: datetime
    provider: str
    model: str
    tier: str
    purpose: str
    prompt_version: str
    status: LLMCallStatus
    input_tokens: int
    output_tokens: int
    cache_read_tokens: int
    cache_write_tokens: int
    web_search_requests: int
    cost_usd: float
    latency_ms: float
    related: dict[str, str]
    error: str | None = None
    # "table" | "snapshot" | "unpriced" (estimated at the highest known rates, #35) | None (nothing billed / old row)
    cost_basis: str | None = None


class LLMCallDetail(LLMCall):
    request_redacted: str | None = None
    response_text: str | None = None


class RuleKind(StrEnum):
    SIGMA = "sigma"


class RuleStatus(StrEnum):
    ACTIVE = "active"
    DISABLED = "disabled"
    PROPOSED = "proposed"  # e.g. drafted by the LLM advisor, awaiting human review
    REJECTED = "rejected"


class RuleSource(StrEnum):
    BUILTIN = "builtin"
    USER = "user"
    LLM = "llm"


class Rule(ORMModel):
    id: str
    kind: RuleKind
    title: str
    content: str
    status: RuleStatus
    source: RuleSource
    created_at: datetime
    updated_at: datetime
    hit_count: int = 0
    meta: dict[str, Any] = Field(default_factory=dict)


class RuleIn(BaseModel):
    kind: RuleKind = RuleKind.SIGMA
    content: str
    status: RuleStatus = RuleStatus.ACTIVE


class DetectorInfo(BaseModel):
    id: str
    name: str
    description: str
    category: str
    kinds: list[str]
    enabled: bool
    mitre: list[str] = Field(default_factory=list)


class JobInfo(BaseModel):
    name: str
    interval_seconds: float
    running: bool
    last_started: datetime | None = None
    last_finished: datetime | None = None
    last_error: str | None = None
    run_count: int = 0


class AuditEntry(ORMModel):
    id: str
    created_at: datetime
    actor: str
    action: str
    target: str | None
    details: dict[str, Any]


class SystemInfo(BaseModel):
    version: str
    env: str
    llm_provider: str
    llm_available: bool
    database: str
    detectors: int
    jobs: list[JobInfo]
    # Audit #67: alerts waiting for a triage verdict and when the oldest was created.
    triage_backlog: int = 0
    triage_backlog_oldest: datetime | None = None
    # #206: hash of the static configuration (config_diagnostics.config_fingerprint); equal on servers with equal
    # settings. Secrets count only as set / unset.
    config_hash: str | None = None
