"""Sensors that went quiet: which ingest / gate tokens stopped being used (audit #79).

The "last heard" time is ``api_tokens.last_used``, written to the database every time a token authenticates (any
worker, any route: ingest batches, the agent's heartbeat, a Gate's policy poll). It is therefore shared by all
workers and survives restarts, which an in-memory "last event seen" would not.

What is *not* a silence (each a false alarm we saw coming):

* a token never used (``last_used`` empty: nothing to compare with), revoked or expired;
* a token whose last use is older than ``selfmon.silence_horizon_hours``: a decommissioned sensor, and every
  forgotten token an installation has when this feature arrives;
* a token excluded by name / id (``selfmon.silence_exclude``);
* the old half of a rotation: while its grace period runs the sensor already uses the new token;
* a Gate that polls the policy: ``sensor.gate_silent`` (respond/enforcement.py) already reports it, with the policy
  context (are blocks active?), so a second alert for the same fact would only be noise.

Limits (also in docs/deploy.md): one token shared by several sensors cannot be told apart (one live sensor keeps
the token "alive"); anyone holding the token can keep it "alive" from elsewhere (``last_used_ip`` is in the alert
details to spot that); a request the server answers with 429 / 503 is rolled back with the rest of its transaction
and does not move ``last_used`` (the ingest route refreshes it for 429, see ``api/routes/ingest.py``).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from fnmatch import fnmatchcase

from sqlalchemy import select

from tokiwa.auth.api_tokens import is_expired
from tokiwa.config import SelfMonitorSettings, get_settings
from tokiwa.db.models.core import ApiTokenRow
from tokiwa.db.models.gate_status import GatePollRow
from tokiwa.db.session import session_scope
from tokiwa.schemas.system import ApiTokenScope
from tokiwa.util import ensure_utc, utcnow

MONITORED_SCOPES = frozenset({ApiTokenScope.INGEST.value, ApiTokenScope.GATE.value})


@dataclass(frozen=True)
class SensorToken:
    id: str
    name: str
    scopes: tuple[str, ...]
    last_used: datetime
    last_used_ip: str | None
    rotated_from: str | None


def _excluded(row: SensorToken, patterns: list[str]) -> bool:
    return any(p == row.id or fnmatchcase(row.name, p) for p in patterns)


async def live_sensor_tokens() -> tuple[list[SensorToken], set[str]]:
    """Live (not revoked / expired) ingest or gate tokens used at least once, and the token ids of polling Gates."""
    now = utcnow()
    async with session_scope() as session:
        rows = (
            (
                await session.execute(
                    select(ApiTokenRow).where(
                        ApiTokenRow.revoked.is_(False), ApiTokenRow.last_used.is_not(None)
                    )
                )
            )
            .scalars()
            .all()
        )
        gates = set((await session.execute(select(GatePollRow.token_id).distinct())).scalars())
    out = [
        SensorToken(
            id=r.id,
            name=r.name,
            scopes=tuple(r.scopes or ()),
            last_used=ensure_utc(r.last_used),  # type: ignore[arg-type]  # filtered above
            last_used_ip=r.last_used_ip,
            rotated_from=r.rotated_from,
        )
        for r in rows
        if MONITORED_SCOPES & set(r.scopes or ()) and not is_expired(r, now)
    ]
    return out, gates


def find_silent(
    tokens: list[SensorToken],
    gate_token_ids: set[str],
    *,
    now: datetime,
    cfg: SelfMonitorSettings | None = None,
) -> list[SensorToken]:
    """Pure decision: the tokens to report as silent at ``now`` (see the module docstring for what is skipped)."""
    cfg = cfg or get_settings().selfmon
    if cfg.silence_minutes <= 0:
        return []
    cutoff = now - timedelta(minutes=cfg.silence_minutes)
    horizon = now - timedelta(hours=cfg.silence_horizon_hours) if cfg.silence_horizon_hours > 0 else None
    fresh = {t.id for t in tokens if t.last_used >= cutoff}
    silent: list[SensorToken] = []
    for t in tokens:
        if t.last_used >= cutoff or (horizon is not None and t.last_used < horizon):
            continue
        if t.id in gate_token_ids or _excluded(t, cfg.silence_exclude):
            continue
        # Rotation: the token this one replaced, or the one that replaced it, is in use.
        successor_alive = any(o.rotated_from == t.id and o.id in fresh for o in tokens)
        predecessor_alive = t.rotated_from in fresh if t.rotated_from else False
        if successor_alive or predecessor_alive:
            continue
        silent.append(t)
    return sorted(silent, key=lambda t: (t.last_used, t.id))


async def silent_tokens(now: datetime | None = None) -> list[SensorToken]:
    tokens, gates = await live_sensor_tokens()
    return find_silent(tokens, gates, now=now or utcnow())
