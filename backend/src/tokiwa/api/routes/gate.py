"""Gate policy pulled by TOKIWA Gate (API token with scope "gate"), and whether it is being pulled.

Supports ``If-None-Match`` with the policy ``version`` (sent back as a quoted ``ETag``) so polling Gates can
skip unchanged bodies with a 304.

Every poll (200 and 304) is recorded per Gate instance (token + source address) so ``GET /gate/status`` can
show whether an approved block is actually in a Gate's hands (audit #145). Approving an action only marks it
``active``; without a Gate polling, nothing is enforced.
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta
from typing import Annotated

from fastapi import APIRouter, Header, HTTPException, Request, Response
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from tokiwa.api.deps import AdminUser, CurrentUser, GateToken
from tokiwa.config import get_settings
from tokiwa.db.models.gate_status import GatePollRow
from tokiwa.db.session import session_scope
from tokiwa.policy_signing import (
    ALGORITHM,
    ENVELOPE_MEDIA_TYPE,
    ENVELOPE_REQUEST_HEADER,
    KEY_FILE_NAME,
    MLDSA_KEY_FILE_NAME,
    MLDSAUnavailable,
    build_envelope,
    cached_mldsa_signing_key,
    cached_signing_key,
    key_id_of,
    mldsa_key_file,
    mldsa_pin_text,
    public_key_text,
    signature_headers,
)
from tokiwa.respond.policy import build_gate_policy, enforceable_gate_rows
from tokiwa.schemas.gate_status import GateActionReflection, GateInstance, GateStatus
from tokiwa.schemas.response import GatePolicy
from tokiwa.schemas.system import ApiToken
from tokiwa.util import sha256_hex, utcnow

log = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1/gate", tags=["gate"])

# A Gate that has not polled for this long is reported as stale. The Gate polls every
# ``gate.policy_refresh_seconds`` (default 5 s); allow generous slack for restarts and network hiccups.
# TODO(verify): the server reads its own copy of that setting; a Gate configured differently is not known here.
_STALE_MIN_SECONDS = 120
_STALE_POLL_MULTIPLIER = 12


def stale_after_seconds() -> int:
    refresh = float(get_settings().gate.policy_refresh_seconds or 0)
    return int(max(_STALE_MIN_SECONDS, refresh * _STALE_POLL_MULTIPLIER))


def _poll_id(token_id: str, source_ip: str) -> str:
    return sha256_hex(f"{token_id}|{source_ip}")[:32]


async def record_poll(
    token: ApiToken, source_ip: str, version: str, fetched_at: datetime, status: int
) -> None:
    """Upsert this Gate's last poll. Never raises: a bookkeeping failure must not stop policy delivery."""
    key = _poll_id(token.id, source_ip)
    for attempt in range(2):
        try:
            async with session_scope() as session:
                row = await session.get(GatePollRow, key)
                if row is None:
                    session.add(
                        GatePollRow(
                            id=key,
                            token_id=token.id,
                            token_name=token.name[:128],
                            source_ip=source_ip[:64],
                            first_seen=fetched_at,
                            last_seen=fetched_at,
                            last_version=version,
                            last_status=status,
                            fetch_count=1,
                        )
                    )
                else:
                    row.token_name = token.name[:128]
                    row.last_seen = max(row.last_seen, fetched_at)
                    row.last_version = version
                    row.last_status = status
                    row.fetch_count = (row.fetch_count or 0) + 1
            return
        except IntegrityError:
            if attempt == 0:
                continue  # a concurrent first poll inserted the row: update it instead
            log.exception("could not record gate poll (token %s)", token.name)
        except Exception:
            log.exception("could not record gate poll (token %s)", token.name)
            return


def signed_policy_response(policy: GatePolicy, etag: str, *, want_envelope: bool = False) -> Response:
    """The policy as JSON, with a signature over those exact bytes (audit #139, :mod:`tokiwa.policy_signing`).

    The body is serialised here, once, and returned as a ``Response`` so that what is signed is what is sent (letting
    FastAPI serialise after the handler returned would leave nothing to sign). A key that cannot be created or read
    (read-only data directory, damaged file) never stops delivery: the policy goes out unsigned with an error in the
    log, and Gates that pinned the key keep enforcing their last policy until it is fixed.

    ``want_envelope`` (the Gate sent ``X-Tokiwa-Policy-Envelope: 1``, because it pinned an ML-DSA-65 key; issue #244):
    when the server has an ML-DSA key the answer is the envelope body (policy bytes + Ed25519 and ML-DSA signatures, see
    :mod:`tokiwa.policy_signing`). Without that key, or when it cannot be used, the answer is the ordinary Ed25519
    one: such a Gate then refuses it (it has no ML-DSA signature) and keeps its last policy - never a silent downgrade.
    Gates that did not ask always get the ordinary answer.
    """
    body = policy.model_dump_json().encode("utf-8")
    # Vary: the same URL answers differently to a Gate that asked for the envelope.
    headers = {"ETag": etag, "Cache-Control": "no-cache", "Vary": ENVELOPE_REQUEST_HEADER}
    data_dir = get_settings().server.data_dir
    try:
        ed_key = cached_signing_key(data_dir)
        if want_envelope:
            try:
                mldsa_key = cached_mldsa_signing_key(data_dir)
                if mldsa_key is not None:
                    envelope = build_envelope(ed_key, mldsa_key, body)
                    return Response(content=envelope, media_type=ENVELOPE_MEDIA_TYPE, headers=headers)
                log.warning(
                    "gate policy: a Gate asked for the ML-DSA envelope but %s does not exist "
                    "(create it with `tokiwa gate policy-key --mldsa`); answering with the Ed25519 signature only",
                    MLDSA_KEY_FILE_NAME,
                )
            except (OSError, ValueError, MLDSAUnavailable):
                log.exception(
                    "gate policy: cannot sign with ML-DSA-65 (check <server.data_dir>/%s and that this cryptography "
                    "build supports ML-DSA); answering with the Ed25519 signature only",
                    MLDSA_KEY_FILE_NAME,
                )
        headers.update(signature_headers(ed_key, body))
    except (OSError, ValueError):
        log.exception(
            "gate policy: cannot sign the policy (check <server.data_dir>/%s); serving it unsigned",
            KEY_FILE_NAME,
        )
    return Response(content=body, media_type="application/json", headers=headers)


@router.get("/policy", response_model=GatePolicy, responses={304: {"description": "Not modified"}})
async def gate_policy(
    token: GateToken,
    request: Request,
    if_none_match: Annotated[str | None, Header()] = None,
    x_tokiwa_policy_envelope: Annotated[str | None, Header(alias=ENVELOPE_REQUEST_HEADER)] = None,
) -> Response:
    policy = await build_gate_policy()
    source_ip = request.client.host if request.client else "unknown"
    etag = f'"{policy.version}"'
    if if_none_match is not None:
        candidates = {c.strip() for c in if_none_match.split(",")}
        if etag in candidates or policy.version in candidates or f"W/{etag}" in candidates:
            await record_poll(token, source_ip, policy.version, policy.generated_at, 304)
            return Response(status_code=304, headers={"ETag": etag})
    await record_poll(token, source_ip, policy.version, policy.generated_at, 200)
    return signed_policy_response(policy, etag, want_envelope=(x_tokiwa_policy_envelope or "").strip() == "1")


class PolicyKeyInfo(BaseModel):
    """The public half of the policy signing key: what an operator pins on each Gate."""

    algorithm: str
    key_id: str
    public_key: str  # ed25519:<base64>; the value for gate.policy_public_key
    # Hybrid (#244): present once the ML-DSA-65 key exists (`tokiwa gate policy-key --mldsa`). Pin both, comma-separated.
    mldsa65_pin: str | None = None  # mldsa65:<64 hex, SHA-256 of the public key>


@router.get("/policy-key", response_model=PolicyKeyInfo)
async def gate_policy_key(_: AdminUser) -> PolicyKeyInfo:
    """Public key that signs ``GET /gate/policy`` (admin only). Creates the key on first use.

    Pin it on the Gate (``gate.policy_public_key`` / ``--policy-public-key``) over a channel you trust: a key fetched
    over the same untrusted path proves nothing. Public keys are not secret, but the admin gate keeps the key id and
    the pinning procedure out of the hands of a ``gate``-scoped token (which the Gate host holds).
    """
    try:
        key = cached_signing_key(get_settings().server.data_dir)
    except (OSError, ValueError) as exc:
        log.exception("gate policy key unavailable")
        raise HTTPException(503, "policy signing key unavailable") from exc
    public = key.public_key()
    info = PolicyKeyInfo(algorithm=ALGORITHM, key_id=key_id_of(public), public_key=public_key_text(public))
    data_dir = get_settings().server.data_dir
    if mldsa_key_file(data_dir).exists():
        try:
            mldsa_key = cached_mldsa_signing_key(data_dir)
        except (OSError, ValueError, MLDSAUnavailable):
            log.exception("gate policy ML-DSA key unavailable")
        else:
            if mldsa_key is not None:
                info.mldsa65_pin = mldsa_pin_text(mldsa_key.public_key())
    return info


@router.get("/status", response_model=GateStatus)
async def gate_status(_: CurrentUser) -> GateStatus:
    """Gates that pulled the policy, and for each active Gate action how many Gates hold a policy containing it.

    A Gate holds an action when its last poll (200, or 304 = "my copy is current") was served a policy generated
    after the action became active. Known limits: a poll within milliseconds of the approval can be counted
    before the approving transaction commits; Gates behind one reverse proxy share a source address.
    """
    now = utcnow()
    stale = timedelta(seconds=stale_after_seconds())
    policy = await build_gate_policy(now)
    async with session_scope() as session:
        polls = list(
            (await session.execute(select(GatePollRow).order_by(GatePollRow.last_seen.desc()))).scalars()
        )
    # Same rows the policy is built from: one refused by the current settings is not served (audit #64), so it
    # must not be reported as applied either.
    actions = await enforceable_gate_rows(now)
    gates = [
        GateInstance.model_validate(p).model_copy(
            update={"current": p.last_version == policy.version, "stale": now - p.last_seen > stale}
        )
        for p in polls
    ]
    reflections: list[GateActionReflection] = []
    for a in actions:
        since = a.executed_at or a.approved_at or a.created_at
        holding = [g for g in gates if g.last_seen >= since]
        reflections.append(
            GateActionReflection(
                action_id=a.id,
                active_since=since,
                gates_applied=len(holding),
                gates_applied_fresh=sum(1 for g in holding if not g.stale),
                last_applied_at=max((g.last_seen for g in holding), default=None),
            )
        )
    return GateStatus(
        generated_at=now,
        current_version=policy.version,
        stale_after_seconds=int(stale.total_seconds()),
        gates=gates,
        actions=reflections,
    )
