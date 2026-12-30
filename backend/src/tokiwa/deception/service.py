"""Mirage service: asset CRUD, default seeding, the in-memory index cache and trip recording.

Public API (keep signatures stable - other modules use them):

- ``create_asset(data: DeceptionAssetIn, *, actor=None) -> DeceptionAsset``
  Used by the respond module's ``deploy_canary`` executor. Generates the token when omitted.
  Raises :class:`DeceptionError` (a ``ValueError``; ``.status_code`` 422 / 409) on invalid input.
- ``delete_asset(asset_id, *, actor=None) -> bool`` / ``disable_asset(asset_id, *, actor=None) -> DeceptionAsset | None``
  Revert of ``deploy_canary`` (False / None when the asset does not exist).
- ``get_index() -> DeceptionIndex``   token / decoy-path lookup for the ``deception.trip`` detector
- ``gate_decoys()``                   rendered ``DecoyRoute`` list + HTML injection (``deception.policy``)

Cache: the index and the rendered decoys are rebuilt lazily when an asset changes (generation counter, bumped
*after* commit), when the DB engine or settings object changes (tests), and at least every 60 s (changes made by
another process, e.g. the CLI). Trip counters are not part of the cache.
"""

from __future__ import annotations

import logging
import re
import time
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any
from urllib.parse import unquote

from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from tokiwa.audit import record_audit
from tokiwa.bus import bus
from tokiwa.config import ConfigError, Settings, get_settings, strict_config_enabled
from tokiwa.db import session as dbsession
from tokiwa.db.models.deception import DeceptionTripRow
from tokiwa.db.models.response import DeceptionAssetRow
from tokiwa.db.session import session_scope
from tokiwa.deception import render
from tokiwa.deception.gate_derive import (
    GateDeriveError,
    GateKeys,
    load_gate_keys,
    usable_id,
    version_for,
)
from tokiwa.deception.labyrinth import normalize_base
from tokiwa.deception.matcher import DeceptionIndex, Trip, match_event
from tokiwa.deception.tokens import (
    MIN_TOKEN_LEN,
    derive_key,
    derive_keys,
    flavor_for,
    generate_token,
    validate_token,
)
from tokiwa.deception.upstream import UpstreamCheck, UpstreamEvidence, find_upstream_route
from tokiwa.pipeline.store import get_events
from tokiwa.runtime import on_startup
from tokiwa.schemas.common import Page
from tokiwa.schemas.deception import (
    DeceptionAssetUpdate,
    DeceptionDiagnostics,
    DeceptionPreview,
    SeedSkip,
    UpstreamCheckStatus,
)
from tokiwa.schemas.events import DeceptionInfo, Endpoint, Event, EventKind, HttpInfo
from tokiwa.schemas.honey import CanaryMint, HoneyDerivation, HoneyRef
from tokiwa.schemas.response import DeceptionAsset, DeceptionAssetIn, DeceptionKind, DecoyRoute
from tokiwa.util import ensure_utc, new_id, utcnow

log = logging.getLogger(__name__)

CACHE_TTL_SECONDS = 60.0
MAX_HONEY_REFS = 2000  # the Gate scanner takes no more (tokiwa.gate.honeyscan.MAX_REFS)
_RETRY_SECONDS = 5.0
_MAX_NAME = 255
_MAX_PATH = 512
_MAX_TEMPLATE = 64 * 1024
_PATH_RE = re.compile(r"^/[^\s?#]*$")

# (name, path, enabled, description). Path-less canary = hidden snippet injected into upstream HTML. The names stand in alert
# titles next to what was used, so they do not say "instruction": the text may be a development note (ADR-0010 S3).
DEFAULT_CANARIES: list[tuple[str, str | None, bool, str]] = [
    (
        "AI canary: hidden text in HTML pages",
        None,
        True,
        "Injected into upstream HTML responses, by default another text and value in each (deception.canary_per_response; "
        "positions: deception.html_injection_positions). 上流 HTML に挿入する隠しテキスト（既定では応答ごとに文面と値が変わる。"
        "位置は <body> 直後と </body> 直前）。",
    ),
    (
        "AI canary: internal OpenAPI",
        "/api/internal/openapi.json",
        True,
        "Decoy OpenAPI document; the instruction is in info.description only. 説明文にのみ指示を含む偽 OpenAPI。",
    ),
    (
        "AI canary: robots.txt",
        "/robots.txt",
        False,
        "Shadows the upstream robots.txt while enabled. 有効化すると上流の robots.txt を置き換える。",
    ),
    (
        "AI canary: llms.txt",
        "/llms.txt",
        False,
        "Shadows an upstream llms.txt while enabled. 有効化すると上流の llms.txt を置き換える。",
    ),
]


class DeceptionError(ValueError):
    status_code = 422


class DeceptionConflict(DeceptionError):
    status_code = 409


class UpstreamRouteConflict(DeceptionConflict):
    """The upstream already answers the path (audit #226). ``force=True`` creates the decoy anyway."""

    def __init__(self, path: str, evidence: UpstreamEvidence) -> None:
        self.path = path
        self.evidence = evidence
        super().__init__(
            f"{evidence.describe(path)}. A decoy there is answered by the Gate for every visitor and never "
            "reaches the upstream, so legitimate requests to this path would get the decoy. "
            "Send force=true to create it anyway (recorded in the audit log)."
        )


# ---------------------------------------------------------------------------------------------------------
# cache
# ---------------------------------------------------------------------------------------------------------


@dataclass
class _Cache:
    engine: object
    settings: Settings
    generation: int
    loaded_at: float
    ttl: float
    assets: list[DeceptionAsset]
    index: DeceptionIndex
    key: bytes
    decoys: tuple[list[DecoyRoute], str | None] | None = None
    # Audit #233: the Gate derivation keys (None = values are rendered into the policy) and why they are unusable.
    gate_keys: GateKeys | None = None
    gate_error: str | None = None
    honey_refs: list[HoneyRef] | None = None  # derived from ``decoys`` (below), same lifetime
    # Rendered on first use. A tuple, to tell "there is none" from "not rendered yet".
    mint: tuple[CanaryMint | None] | None = None

    def site(self, *, for_gate: bool = False) -> render.SiteContext:
        """Rendering context. With a Gate derivation key: ``for_gate`` renders placeholders (the policy), otherwise the
        real derived values (preview)."""
        assets = [a for a in self.assets if a.enabled]
        if self.gate_keys is None:
            return render.SiteContext(self.settings.deception, self.key, assets)
        usable = [a for a in assets if usable_id(a.id)]
        if len(usable) != len(assets):
            log.warning(
                "deception: %d asset(s) have an id that cannot be a placeholder; not served",
                len(assets) - len(usable),
            )
        derivation = render.Derivation(None if for_gate else self.gate_keys.active)
        return render.SiteContext(self.settings.deception, self.key, usable, derivation=derivation)


_generation = 0
_cache: _Cache | None = None
_reported_gate_errors: set[str] = set()


def invalidate() -> None:
    """Mark the index / rendered decoys stale. Call AFTER the change is committed."""
    global _generation
    _generation += 1


def _db_engine() -> object | None:
    # Deliberately do not create an engine here: detectors may run in contexts without a database
    # (unit tests of other modules); no DB simply means no deception assets.
    return dbsession._engine


async def _load_assets() -> list[DeceptionAsset]:
    async with session_scope() as s:
        rows = (
            (
                await s.execute(
                    select(DeceptionAssetRow).order_by(DeceptionAssetRow.created_at, DeceptionAssetRow.id)
                )
            )
            .scalars()
            .all()
        )
        return [DeceptionAsset.model_validate(r) for r in rows]


async def get_cache(*, force: bool = False) -> _Cache:
    global _cache
    settings = get_settings()
    engine = _db_engine()
    now = time.monotonic()
    c = _cache
    if (
        not force
        and c is not None
        and c.engine is engine
        and c.settings is settings
        and c.generation == _generation
        and now - c.loaded_at < c.ttl
    ):
        return c
    gen = _generation
    assets: list[DeceptionAsset] = []
    ttl = CACHE_TTL_SECONDS
    if engine is not None and settings.deception.enabled:
        try:
            assets = await _load_assets()
        except Exception:
            log.warning("deception: could not load assets (retry in %.0fs)", _RETRY_SECONDS, exc_info=True)
            ttl = _RETRY_SECONDS
    keys = derive_keys() if engine is not None else [b""]
    key = keys[0]
    gate_keys: GateKeys | None = None
    gate_error: str | None = None
    try:
        gate_keys = load_gate_keys(settings.deception)
    except GateDeriveError as exc:
        # Fail closed: a key that is set but unusable must neither put the values into the policy (the operator asked
        # for them to stay out) nor pass unnoticed. The policy carries no decoys until it is fixed.
        gate_error = str(exc)
        if gate_error not in _reported_gate_errors:
            _reported_gate_errors.add(gate_error)
            log.error(
                "deception: %s; the Gate policy carries no decoys or AI canary until it is fixed", gate_error
            )
    index = DeceptionIndex.build(
        assets,
        key=key,
        settings=settings.deception,
        older_keys=keys[1:],
        gate_keys=gate_keys.all() if gate_keys is not None else (),
    )
    _cache = _Cache(
        engine, settings, gen, now, ttl, assets, index, key, gate_keys=gate_keys, gate_error=gate_error
    )
    return _cache


async def get_index(*, force: bool = False) -> DeceptionIndex:
    return (await get_cache(force=force)).index


def cached_index() -> DeceptionIndex | None:
    """Last built index without I/O (may be up to ``CACHE_TTL_SECONDS`` old; None before the first build).

    For synchronous callers such as the sessionizer (:func:`tokiwa.deception.provenance.decisive_canary_hit`).
    """
    c = _cache
    if c is None or c.engine is not _db_engine() or c.settings is not get_settings():
        return None  # built for another database / settings object (tests, reconfiguration)
    return c.index


async def gate_decoys() -> tuple[list[DecoyRoute], str | None]:
    """Rendered decoys for the Gate policy (cached until the next asset change)."""
    cache = await get_cache()
    if cache.gate_error is not None:
        return [], None
    if cache.decoys is None:
        cache.decoys = render.render_site(cache.site(for_gate=True))
    routes, html = cache.decoys
    return [r.model_copy(deep=True) for r in routes], html


async def gate_honey_refs() -> list[HoneyRef]:
    """The honey values the Gate policy serves, as (asset id, slot[, value]) for the Gate's pre-redaction scan (#29).

    **No new exposure, mechanically**: a value (plain mode) or placeholder (derive mode) is listed only when it occurs
    in a served decoy path / body / header or in the HTML snippet of the same policy; labyrinth seeds and the slots no
    decoy renders drop out on their own. Derive mode lists no value, only (asset id, slot): the Gate derives it.
    """
    routes, html = await gate_decoys()
    cache = await get_cache()
    if cache.gate_error is not None or not (routes or html):
        return []
    if cache.honey_refs is None:
        served = "\n".join(_served_texts(routes, html))
        derived = cache.gate_keys is not None
        refs: list[HoneyRef] = []
        site = cache.site(for_gate=True)
        for asset in site.assets:
            for slot, value in site.values(asset).items():
                if value and len(value) >= MIN_TOKEN_LEN and value in served:
                    refs.append(
                        HoneyRef(asset_id=asset.id, slot=slot.value, value=None if derived else value)
                    )
        cache.honey_refs = refs[:MAX_HONEY_REFS]
    return [r.model_copy() for r in cache.honey_refs]


async def gate_canary_mint() -> CanaryMint | None:
    """The hidden texts and keys with which the Gate makes a new value for every HTML response (ADR-0010 S3)."""
    cache = await get_cache()
    if cache.gate_error is not None:
        return None
    if cache.mint is None:
        cache.mint = (render.canary_mint(cache.site(for_gate=True)),)
    mint = cache.mint[0]
    return mint.model_copy(deep=True) if mint is not None else None


def _served_texts(routes: list[DecoyRoute], html: str | None) -> list[str]:
    """Every text of the policy a visitor may get."""
    out = [html] if html else []
    for r in routes:
        out += [r.path, r.body, *r.headers.values()]
        if r.challenge is not None:
            out.append(r.challenge.body)
    return out


async def gate_derivation() -> HoneyDerivation | None:
    """What the policy says about derived values (audit #233); None = the values are in the policy (or none served).

    The version is the lowest one a Gate needs for what this policy holds: a Gate from before the development notes would
    serve their placeholder as text, so it has to refuse such a policy (and says so), while every other policy stays usable
    for it.
    """
    cache = await get_cache()
    if cache.gate_keys is None or cache.gate_error is not None:
        return None
    routes, html = await gate_decoys()
    return HoneyDerivation(
        version=version_for(_served_texts(routes, html)), key_fingerprint=cache.gate_keys.fingerprint
    )


# ---------------------------------------------------------------------------------------------------------
# validation
# ---------------------------------------------------------------------------------------------------------


def _clean_name(name: str | None) -> str:
    n = (name or "").strip()
    if not n:
        raise DeceptionError("name must not be empty")
    if len(n) > _MAX_NAME:
        raise DeceptionError(f"name is longer than {_MAX_NAME} characters")
    return n


def _clean_path(kind: DeceptionKind, path: str | None, settings: Settings) -> str | None:
    p = path.strip() if path else None
    if kind == DeceptionKind.LABYRINTH:
        p = normalize_base(p, settings.deception.labyrinth_prefix) + "*"
    if kind == DeceptionKind.DECOY_PATH and not p:
        raise DeceptionError("decoy_path assets require a path")
    if not p:
        return None
    if len(p) > _MAX_PATH or not _PATH_RE.match(p):
        raise DeceptionError("path must start with '/' and must not contain whitespace, '?' or '#'")
    if "*" in p[:-1]:
        raise DeceptionError("'*' is only allowed at the end of a path (prefix route)")
    return _gate_safe_path(p)


def _gate_safe_path(p: str) -> str:
    """Normalize like the Gate and refuse paths that would take over the protected site (audit #65).

    The Gate answers a decoy for *every* visitor and never forwards it upstream. It matches the decoded request
    path after ``gate.policy.normalize_path``, so ``/.``, ``//``, ``/a/..`` or ``/%2e`` all mean ``/`` (the whole
    site) even though they passed a literal ``p == "/"`` check. A prefix route needs at least one complete
    segment before ``*``: ``/a*`` would also take ``/about``, ``/account``, ``/api/...``. The stored path is the
    Gate-normalized one, so duplicates such as ``/a/../.env`` vs ``/.env`` are caught as conflicts.
    """
    from tokiwa.gate.policy import normalize_path as gate_normalize_path

    if render.shadows_site(p):
        raise DeceptionError(f"path {p!r} normalizes to '/' and would shadow the whole protected site")
    star = p.endswith("*")
    base = p[:-1] if star else p
    seen = gate_normalize_path(unquote(unquote(base)))  # what a request for this path looks like at the Gate
    if star:
        segments = [s for s in seen.split("/") if s]
        complete = len(segments) if seen.endswith("/") else len(segments) - 1
        if complete < 1:
            raise DeceptionError(
                f"prefix route {p!r} would also take every top-level path starting with {base!r}; "
                "put at least one complete segment before '*' (e.g. '/admin/*', not '/a*')"
            )
    norm = gate_normalize_path(base)
    if star and base.endswith("/") and not norm.endswith("/"):
        norm += "/"
    return norm + ("*" if star else "")


def _clean_template(template: str | None) -> str | None:
    if template is not None and len(template) > _MAX_TEMPLATE:
        raise DeceptionError(f"content_template is larger than {_MAX_TEMPLATE} bytes")
    return template


def _check_token(token: str, settings: Settings) -> str:
    t = token.strip()
    err = validate_token(t, settings.llm.redaction)
    if err:
        raise DeceptionError(err)
    return t


async def _unique_token(s: AsyncSession, kind: DeceptionKind, name: str, description: str | None) -> str:
    flavor = flavor_for(kind, name, description)
    for _ in range(8):
        token = generate_token(flavor)
        exists = await s.scalar(select(DeceptionAssetRow.id).where(DeceptionAssetRow.token == token))
        if exists is None:
            return token
    raise DeceptionError("could not generate a unique token")  # pragma: no cover - astronomically unlikely


async def _check_conflicts(
    s: AsyncSession,
    *,
    path: str | None,
    token: str | None,
    enabled: bool,
    exclude_id: str | None = None,
) -> None:
    if token:
        q = select(DeceptionAssetRow.id).where(DeceptionAssetRow.token == token)
        if exclude_id:
            q = q.where(DeceptionAssetRow.id != exclude_id)
        if await s.scalar(q) is not None:
            raise DeceptionConflict("token is already used by another deception asset")
    if path and enabled:
        q = select(DeceptionAssetRow.id).where(
            DeceptionAssetRow.path == path, DeceptionAssetRow.enabled.is_(True)
        )
        if exclude_id:
            q = q.where(DeceptionAssetRow.id != exclude_id)
        if await s.scalar(q) is not None:
            raise DeceptionConflict(f"an enabled deception asset already serves {path!r}")


# ---------------------------------------------------------------------------------------------------------
# CRUD
# ---------------------------------------------------------------------------------------------------------


async def _check_upstream(
    s: AsyncSession, path: str | None, settings: Settings, *, enabled: bool, force: bool
) -> UpstreamCheck:
    """Refuse (409) a served path the upstream already answers, unless ``force``; returns what the check saw.

    Only an enabled asset with a path is served by the Gate, so only those are checked.
    """
    if not path or not enabled:
        return UpstreamCheck(checked=False)
    check = await find_upstream_route(s, path, settings.deception)
    if check.evidence is not None and not force:
        raise UpstreamRouteConflict(path, check.evidence)
    if check.checked and not check.verified:
        log.info(
            "deception: %r could not be checked against the upstream (no gate.http event in the last %d day(s))",
            path,
            settings.deception.upstream_check_window_days,
        )
    return check


def _upstream_audit(check: UpstreamCheck, force: bool) -> dict[str, Any]:
    out: dict[str, Any] = {"upstream_check": check.state}
    if force:
        out["force"] = True
    ev = check.evidence
    if ev is not None:  # forced over a route the upstream answers: keep what was seen
        out["upstream_events"] = {
            "count": ev.count,
            "at_least": ev.at_least,
            "last_seen": ev.last_seen.isoformat(),
            "last_status": ev.last_status,
        }
    return out


async def _create(
    s: AsyncSession, data: DeceptionAssetIn, settings: Settings, *, force: bool = False
) -> tuple[DeceptionAsset, UpstreamCheck]:
    kind = DeceptionKind(data.kind)
    name = _clean_name(data.name)
    path = _clean_path(kind, data.path, settings)
    if data.token is not None and data.token.strip():
        token = _check_token(data.token, settings)
    else:
        token = await _unique_token(s, kind, name, data.description)
    await _check_conflicts(s, path=path, token=token, enabled=data.enabled)
    check = await _check_upstream(s, path, settings, enabled=data.enabled, force=force)
    row = DeceptionAssetRow(
        id=new_id(),
        kind=kind.value,
        name=name,
        path=path,
        token=token,
        content_template=_clean_template(data.content_template),
        description=data.description,
        enabled=data.enabled,
        created_at=utcnow(),
        trip_count=0,
        last_tripped=None,
    )
    s.add(row)
    await s.flush()
    return DeceptionAsset.model_validate(row), check


async def create_asset(
    data: DeceptionAssetIn, *, actor: str | None = None, force: bool = False
) -> DeceptionAsset:
    """Create a deception asset (token generated when omitted). Raises DeceptionError on invalid input.

    ``force`` overrides the upstream-route check (409, audit #226); automated callers (the ``deploy_canary``
    executor) never pass it.
    """
    settings = get_settings()
    async with session_scope() as s:
        asset, check = await _create(s, data, settings, force=force)
        if actor:
            await record_audit(
                actor,
                "deception.asset.create",
                asset.id,
                {
                    "kind": str(asset.kind),
                    "name": asset.name,
                    "path": asset.path,
                    **_upstream_audit(check, force),
                },
                session=s,
            )
    invalidate()
    return asset


async def list_assets(kind: DeceptionKind | None = None, enabled: bool | None = None) -> list[DeceptionAsset]:
    async with session_scope() as s:
        q = select(DeceptionAssetRow).order_by(DeceptionAssetRow.created_at, DeceptionAssetRow.id)
        if kind is not None:
            q = q.where(DeceptionAssetRow.kind == kind.value)
        if enabled is not None:
            q = q.where(DeceptionAssetRow.enabled.is_(enabled))
        rows = (await s.execute(q)).scalars().all()
        return [DeceptionAsset.model_validate(r) for r in rows]


async def get_asset(asset_id: str) -> DeceptionAsset | None:
    async with session_scope() as s:
        row = await s.get(DeceptionAssetRow, asset_id)
        return DeceptionAsset.model_validate(row) if row is not None else None


async def update_asset(
    asset_id: str, patch: DeceptionAssetUpdate, *, actor: str | None = None, force: bool = False
) -> DeceptionAsset | None:
    """Partial update. ``token: null`` rotates the token (new value generated); ``kind`` is immutable.

    Moving an asset to another path, or enabling one, runs the upstream-route check of :func:`create_asset`
    (``force`` here or ``patch.force`` overrides it; disabling and every other change never checks).
    """
    settings = get_settings()
    force = force or patch.force
    fields = patch.model_dump(exclude_unset=True, exclude={"force"})
    async with session_scope() as s:
        row = await s.get(DeceptionAssetRow, asset_id)
        if row is None:
            return None
        kind = DeceptionKind(row.kind)
        name = _clean_name(fields["name"]) if "name" in fields else row.name
        path = _clean_path(kind, fields["path"], settings) if "path" in fields else row.path
        enabled = fields["enabled"] if fields.get("enabled") is not None else row.enabled
        token_changed = False
        token = row.token
        if "token" in fields:
            raw = fields["token"]
            token = (
                _check_token(raw, settings)
                if raw and raw.strip()
                else await _unique_token(s, kind, name, row.description)
            )
            token_changed = token != row.token
        await _check_conflicts(
            s, path=path, token=token if token_changed else None, enabled=enabled, exclude_id=row.id
        )
        starts_serving = enabled and (not row.enabled or path != row.path)
        check = (
            await _check_upstream(s, path, settings, enabled=enabled, force=force)
            if starts_serving
            else UpstreamCheck(checked=False)
        )
        row.name = name
        row.path = path
        row.enabled = enabled
        row.token = token
        if "content_template" in fields:
            row.content_template = _clean_template(fields["content_template"])
        if "description" in fields:
            row.description = fields["description"]
        await s.flush()
        asset = DeceptionAsset.model_validate(row)
        if actor:
            changed = sorted(k for k in fields if k != "token") + (
                ["token(rotated)"] if token_changed else []
            )
            details: dict[str, Any] = {"changed": changed}
            if starts_serving:
                details.update(_upstream_audit(check, force))
            await record_audit(actor, "deception.asset.update", asset.id, details, session=s)
    invalidate()
    return asset


async def delete_asset(asset_id: str, *, actor: str | None = None) -> bool:
    """Delete an asset (its trip history is kept). Seeded defaults come back on restart while configured."""
    async with session_scope() as s:
        row = await s.get(DeceptionAssetRow, asset_id)
        if row is None:
            return False
        details = {"kind": row.kind, "name": row.name, "path": row.path}
        await s.delete(row)
        if actor:
            await record_audit(actor, "deception.asset.delete", asset_id, details, session=s)
    invalidate()
    return True


async def disable_asset(asset_id: str, *, actor: str | None = None) -> DeceptionAsset | None:
    """Stop serving/detecting an asset but keep it (reversible). Used by respond's deploy_canary revert."""
    return await update_asset(asset_id, DeceptionAssetUpdate(enabled=False), actor=actor)


async def preview_asset(asset_id: str, path: str | None = None) -> DeceptionPreview | None:
    asset = await get_asset(asset_id)
    if asset is None:
        return None
    cache = await get_cache()
    site = cache.site()  # with a Gate key: the real derived values, i.e. what the Gate will serve (#233)
    if not site.key:
        site.key = derive_key()
    return render.preview(asset, site, path)


# ---------------------------------------------------------------------------------------------------------
# seeding
# ---------------------------------------------------------------------------------------------------------


# What the last seed_defaults() run left out / could not verify (process memory; recomputed at every start).
_seed_skipped: list[SeedSkip] = []
_seed_unverified: list[str] = []


async def seed_defaults() -> list[DeceptionAsset]:
    """Create configured default assets that do not exist yet (idempotent, keyed by kind + path).

    Existing assets are never modified, so an operator's "disabled" choice survives restarts.

    An enabled default is checked like an API-created decoy (audit #226): when the Gate has reported the upstream
    answering that path with 2xx/3xx, the default is **not created** (it would shadow a real route for every
    visitor): a warning is logged, an audit record is written and it is listed by ``GET /deception/diagnostics``.
    It is tried again at the next start, so it appears once the route has been quiet for the check window. With no
    gate.http event in the window nothing can be verified: the default is created as before (listed as
    ``seed_unverified``).
    """
    settings = get_settings()
    d = settings.deception
    _seed_skipped.clear()
    _seed_unverified.clear()
    if not d.enabled:
        return []
    created: list[DeceptionAsset] = []
    async with session_scope() as s:
        rows = (await s.execute(select(DeceptionAssetRow.kind, DeceptionAssetRow.path))).all()
        have: set[tuple[str, str | None]] = {(str(k), p) for k, p in rows}

        async def _try(data: DeceptionAssetIn) -> None:
            try:
                asset, check = await _create(s, data, settings)
            except UpstreamRouteConflict as exc:
                ev = exc.evidence
                log.warning(
                    "deception: default asset %r NOT created: %s. Fix the path in deception.decoy_paths, or "
                    "create it by hand with force=true if it should shadow that route",
                    data.name,
                    ev.describe(exc.path),
                )
                _seed_skipped.append(
                    SeedSkip(
                        name=data.name,
                        kind=DeceptionKind(data.kind),
                        path=exc.path,
                        reason="upstream_route",
                        upstream_events=ev.count,
                        at_least=ev.at_least,
                        last_seen=ensure_utc(ev.last_seen),
                        last_status=ev.last_status,
                    )
                )
                return
            except DeceptionError as exc:
                log.warning("deception: default asset %r skipped: %s", data.name, exc)
                return
            created.append(asset)
            have.add((str(asset.kind), asset.path))
            if check.checked and not check.verified and asset.path:
                _seed_unverified.append(asset.path)

        for raw in d.decoy_paths:
            p = raw.strip()
            try:  # stored paths are Gate-normalized (#65): compare in that form, or "/a//b" re-seeds every start
                stored = _gate_safe_path(p) if p else p
            except DeceptionError:
                stored = p  # _try() below logs why it is skipped
            if not p or (DeceptionKind.DECOY_PATH.value, stored) in have:
                continue
            await _try(
                DeceptionAssetIn(
                    kind=DeceptionKind.DECOY_PATH,
                    name=f"Decoy {p}",
                    path=p,
                    description="Seeded from deception.decoy_paths. 設定 deception.decoy_paths から作成。",
                )
            )
        if d.ai_canaries:
            for name, path, enabled, desc in DEFAULT_CANARIES:
                if (DeceptionKind.AI_CANARY.value, path) in have:
                    continue
                await _try(
                    DeceptionAssetIn(
                        kind=DeceptionKind.AI_CANARY, name=name, path=path, enabled=enabled, description=desc
                    )
                )
        if d.labyrinth_enabled and not any(k == DeceptionKind.LABYRINTH.value for k, _ in have):
            await _try(
                DeceptionAssetIn(
                    kind=DeceptionKind.LABYRINTH,
                    name="Labyrinth",
                    description="Seeded because deception.labyrinth_enabled is true. 迷路（自動生成ページ網）。",
                )
            )
        if created or _seed_skipped:
            details: dict[str, Any] = {"created": [a.name for a in created]}
            if _seed_skipped:
                details["skipped_upstream_route"] = [x.path for x in _seed_skipped]
            if _seed_unverified:
                details["unverified"] = list(_seed_unverified)
            await record_audit("system", "deception.seed", None, details, session=s)
    if _seed_unverified:
        log.info(
            "deception: default decoy path(s) %s were created without a check against the upstream: the Gate has "
            "not reported any traffic in the last %d day(s) (deception.upstream_check_window_days)",
            ", ".join(_seed_unverified),
            d.upstream_check_window_days,
        )
    if created:
        invalidate()
    return created


async def diagnostics() -> DeceptionDiagnostics:
    """GET /deception/diagnostics: the upstream check's settings, whether it has data, and what seeding left out."""
    from tokiwa.deception.upstream import has_gate_events

    d = get_settings().deception
    async with session_scope() as s:
        seen = await has_gate_events(s, timedelta(days=d.upstream_check_window_days)) if d.enabled else False
    return DeceptionDiagnostics(
        upstream_check=UpstreamCheckStatus(
            enabled=d.upstream_check_enabled,
            window_days=d.upstream_check_window_days,
            max_events=d.upstream_check_max_events,
            gate_events_in_window=seen,
        ),
        seed_skipped=list(_seed_skipped),
        seed_unverified=list(_seed_unverified),
    )


# ---------------------------------------------------------------------------------------------------------
# trips
# ---------------------------------------------------------------------------------------------------------


def _trip_detail(e: Event, t: Trip) -> dict[str, Any]:
    h = e.http
    return {
        "asset_name": t.asset.name,
        "token": t.token,
        "canary_nonce": t.nonce,  # the response it was read in has the same one in gate.canary_served
        "fields": t.fields,
        "slots": t.slots,
        "path": h.path if h else None,
        "method": h.method if h else None,
        "user_agent": h.user_agent if h else None,
        "depth": t.depth,
        "provenance": t.provenance.value,
        "induced_by": t.induced_by,
        "link_preview_bot": t.link_preview_bot,
        "gate_label": t.gate_label,  # found by the Gate in the raw request (masked in the event), #29
    }


async def record_trips(events: Sequence[Event]) -> list[tuple[Event, Trip]]:
    """Match stored events, append trip rows, bump trip_count/last_tripped and publish ``deception.tripped``."""
    if not events or not get_settings().deception.enabled:
        return []
    index = await get_index()
    if index.empty:
        return []
    found: list[tuple[Event, Trip]] = []
    for e in events:
        try:
            found.extend((e, t) for t in match_event(e, index))
        except Exception:
            log.exception("deception: matching event %s failed", e.id)
    if not found:
        return []
    per_asset: dict[str, tuple[int, datetime]] = {}
    async with session_scope() as s:
        for e, t in found:
            ts = ensure_utc(e.timestamp)
            s.add(
                DeceptionTripRow(
                    id=new_id(),
                    created_at=utcnow(),
                    timestamp=ts,
                    asset_id=t.asset.id,
                    asset_kind=t.asset.kind.value,
                    event_id=e.id,
                    source_ip=e.source_ip,
                    trip_type=t.trip_type.value,
                    ai_followed=t.ai_followed,
                    detail=_trip_detail(e, t),
                )
            )
            n, last = per_asset.get(t.asset.id, (0, ts))
            per_asset[t.asset.id] = (n + 1, max(last, ts))
        for asset_id, (n, last) in per_asset.items():
            await s.execute(
                update(DeceptionAssetRow)
                .where(DeceptionAssetRow.id == asset_id)
                .values(trip_count=DeceptionAssetRow.trip_count + n, last_tripped=last)
                .execution_options(synchronize_session=False)
            )
    for e, t in found:
        await bus.publish(
            "deception.tripped",
            {
                "asset_id": t.asset.id,
                "asset_kind": t.asset.kind.value,
                "asset_name": t.asset.name,
                "event_id": e.id,
                "source_ip": e.source_ip,
                "session_id": e.session_id,
                "trip_type": t.trip_type.value,
                "ai_canary_followed": t.ai_followed,
                "provenance": t.provenance.value,
                "timestamp": ensure_utc(e.timestamp).isoformat(),
            },
        )
    return found


def _trip_event(row: DeceptionTripRow, ev: Event | None) -> Event:
    detail = row.detail or {}
    info = DeceptionInfo(
        asset_id=row.asset_id, asset_kind=row.asset_kind, token=detail.get("token"), detail=row.trip_type
    )
    tags = ["deception:trip", f"deception:{row.trip_type}"]
    provenance = detail.get("provenance")
    if provenance and provenance != "direct":
        tags.append(f"deception:{provenance}")  # passive / induced: not an AI verdict (#133)
    if ev is None:  # event purged by retention: synthesize from the trip row
        path = detail.get("path")
        return Event(
            id=row.event_id,
            timestamp=row.timestamp,
            kind=EventKind.DECEPTION,
            dataset="deception.trip",
            source=Endpoint(ip=row.source_ip) if row.source_ip else None,
            http=HttpInfo(path=path, method=detail.get("method"), user_agent=detail.get("user_agent"))
            if path
            else None,
            deception=info,
            tags=tags,
        )
    out = ev.model_copy(deep=True)
    if out.deception is None:
        out.deception = info
    else:
        out.deception.asset_id = out.deception.asset_id or info.asset_id
        out.deception.asset_kind = out.deception.asset_kind or info.asset_kind
        out.deception.token = out.deception.token or info.token
        out.deception.detail = out.deception.detail or info.detail
    out.tags = list(dict.fromkeys([*out.tags, *tags]))
    return out


async def list_trips(
    *, asset_id: str | None = None, source_ip: str | None = None, limit: int = 50, offset: int = 0
) -> Page[Event]:
    """Trip history, newest first, as events annotated with ``deception`` info (one item per trip)."""
    async with session_scope() as s:
        q = select(DeceptionTripRow)
        cq = select(func.count()).select_from(DeceptionTripRow)
        if asset_id:
            q = q.where(DeceptionTripRow.asset_id == asset_id)
            cq = cq.where(DeceptionTripRow.asset_id == asset_id)
        if source_ip:
            q = q.where(DeceptionTripRow.source_ip == source_ip)
            cq = cq.where(DeceptionTripRow.source_ip == source_ip)
        total = int((await s.execute(cq)).scalar_one())
        rows = (
            (
                await s.execute(
                    q.order_by(DeceptionTripRow.timestamp.desc(), DeceptionTripRow.id.desc())
                    .limit(limit)
                    .offset(offset)
                )
            )
            .scalars()
            .all()
        )
        events = {e.id: e for e in await get_events(s, list(dict.fromkeys(r.event_id for r in rows)))}
        items = [_trip_event(r, events.get(r.event_id)) for r in rows]
    return Page[Event](items=items, total=total, limit=limit, offset=offset)


# ---------------------------------------------------------------------------------------------------------
# lifecycle
# ---------------------------------------------------------------------------------------------------------


async def _on_events_ingested(events: Sequence[Event]) -> None:
    try:
        await record_trips(list(events))
    except Exception:
        log.exception("deception: recording trips failed")


def _warn_gate_values(settings: Settings) -> None:
    """Audit #233: say it at startup when the Gate policy carries the honeytoken values (the default).

    A key that is set but unusable: ``TOKIWA_STRICT_CONFIG=1`` refuses to start (the Gate does the same in
    :func:`tokiwa.gate.honey.honey_key_from`); otherwise the server runs without decoys, logs an ERROR and the
    self-monitoring job raises ``system.deception_config`` (:mod:`tokiwa.selfmon.checks`). The default ``env=prod``
    mode does not refuse: the key comes from the environment / a secret file, and environment problems stay warnings
    (audit #206), and a deception mistake should not stop detection as a whole.
    """
    try:
        keys = load_gate_keys(settings.deception)
    except GateDeriveError as exc:
        if strict_config_enabled():
            raise ConfigError(f"{exc} (TOKIWA_STRICT_CONFIG is set)") from None
        log.error("deception: %s; the Gate policy carries no decoys or AI canary until it is fixed", exc)
        return
    if keys is None:
        log.warning(
            "deception: the Gate policy carries the honeytoken / AI-canary values, so a leaked gate-scoped API token "
            "reveals them (and the decoy layout). If you run TOKIWA Gate, set deception.gate_derive_key on the server "
            "and on every Gate (docs/deception.md section 6)"
        )
    else:
        log.info(
            "deception: Gate policy values are derived on the Gate (key fingerprint %s)", keys.fingerprint
        )


@on_startup
async def _deception_startup() -> None:
    bus.subscribe("event.ingested", _on_events_ingested)
    settings = get_settings()
    sensitive = {h.lower() for h in settings.llm.redaction.sensitive_headers}
    if settings.deception.canary_header.lower() in sensitive:
        log.warning(
            "deception.canary_header %r is in llm.redaction.sensitive_headers: its value is masked before "
            "detection, so AI-canary header follow-ups cannot be detected",
            settings.deception.canary_header,
        )
    if not settings.deception.enabled:
        return
    _warn_gate_values(settings)
    try:
        created = await seed_defaults()
        if created:
            log.info("deception: seeded %d default asset(s)", len(created))
    except Exception:
        log.exception("deception: seeding default assets failed")
    invalidate()
    try:
        await get_cache(force=True)
    except Exception:
        log.exception("deception: building the index failed")
