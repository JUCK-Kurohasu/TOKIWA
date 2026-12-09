"""LLM gateway: the only entry point modules use to call an LLM.

Responsibilities (NFR): tier -> model mapping, daily budget, input size cap, schema validation,
cost accounting, audit log (``llm_calls`` table) and ``llm.call`` bus events.

Budget (audit #78): the daily budget is the ``llm_calls`` cost of the last 24 hours **plus** the cost of audit rows
that could not be written (buffered for a retry, or given up on): see :mod:`tokiwa.llm.audit_ledger`. The whole state
is available from :func:`budget_status` (for the 80 % / 100 % notifications).

OWNER: llm module. Other modules: call ``get_gateway().structured(...)`` / ``.chat(...)`` only.
"""

from __future__ import annotations

import json
import logging
import time
from datetime import timedelta
from typing import Any, TypeVar

from pydantic import BaseModel, ValidationError
from sqlalchemy import func, select

from tokiwa.config import LLMSettings, Settings, anthropic_api_key, get_settings
from tokiwa.db.models.llm import LLMCallRow
from tokiwa.db.session import session_scope
from tokiwa.llm.audit_ledger import AuditStats, BudgetStatus, LedgerConfig, get_ledger, reset_ledger
from tokiwa.llm.base import (
    ChatTurn,
    LLMProvider,
    LLMPurpose,
    LLMTier,
    LLMUsage,
    StructuredRequest,
    StructuredResult,
    ToolSpec,
)
from tokiwa.llm.endpoints import EndpointResolutionError, check_resolved
from tokiwa.llm.mock import MockProvider
from tokiwa.llm.models import ModelListCache, ModelListing, builtin_listing
from tokiwa.llm.pricing import CostBasis, estimate, is_priced
from tokiwa.llm.prompting import cap_prompt
from tokiwa.schemas.system import LLMCallStatus
from tokiwa.util import new_id, utcnow

log = logging.getLogger(__name__)

T = TypeVar("T", bound=BaseModel)

# Rough chars-per-token used for the pre-flight input cap (exact counting would cost an API call).
_CHARS_PER_TOKEN = 3.0


class BudgetExceededError(RuntimeError):
    pass


def build_provider(settings: Settings | None = None) -> LLMProvider:
    s = settings or get_settings()
    kind = s.llm.provider
    if kind == "auto":
        kind = "anthropic" if anthropic_api_key(s) else ("openai_compat" if s.llm.openai_base_url else "mock")
    if kind == "anthropic":
        from tokiwa.llm.anthropic_provider import AnthropicProvider

        return AnthropicProvider(s)
    if kind == "openai_compat":
        from tokiwa.llm.openai_compat import OpenAICompatProvider

        return OpenAICompatProvider(s)
    return MockProvider()


# How long a name-resolution check of a runtime-set endpoint is reused (audit #228). Short enough that a name that
# starts pointing at an internal address is noticed, long enough not to resolve on every LLM call.
ENDPOINT_CHECK_TTL_SECONDS = 60.0

_PROVIDER_URL_FIELD = {"anthropic": "anthropic_base_url", "openai_compat": "openai_base_url"}


class LLMGateway:
    def __init__(
        self,
        provider: LLMProvider | None = None,
        settings: Settings | None = None,
        *,
        runtime_endpoints: dict[str, str] | None = None,
    ) -> None:
        """``runtime_endpoints``: ``*_base_url`` fields (-> URL) that came from the UI overlay, not from env / YAML.

        Only those are resolved and checked (:meth:`ensure_endpoint_safe`); a URL the operator put in env / YAML is
        theirs (docs/security/llm-safety.md).
        """
        self.settings = settings or get_settings()
        self.provider = provider or build_provider(self.settings)
        self._runtime_endpoints = dict(runtime_endpoints or {})
        self._endpoint_check: tuple[float, str | None] | None = None  # (monotonic time, error text or None)
        self._models_cache = ModelListCache()
        unpriced = self.unpriced_models()
        if unpriced:
            log.warning(
                "LLM model(s) %s are not in the pricing table: their calls are charged at the highest known rates "
                "so the daily budget still applies (#35). Add them to llm.pricing (0 for a free local model).",
                ", ".join(unpriced),
            )

    @property
    def llm(self) -> LLMSettings:
        return self.settings.llm

    async def ensure_endpoint_safe(self) -> None:
        """Resolve the runtime-set endpoint of the active provider and refuse one that points at an internal address.

        Runs before every provider call (cached for :data:`ENDPOINT_CHECK_TTL_SECONDS`) so it also covers the moment the
        provider builds its HTTP client. Raises :class:`~tokiwa.llm.endpoints.EndpointResolutionError`.
        TODO(verify): the check and the connection resolve separately (DNS rebinding); see tokiwa.llm.endpoints.
        """
        url = self._runtime_endpoints.get(_PROVIDER_URL_FIELD.get(self.provider.name, ""), "")
        if not url:
            return
        now = time.monotonic()
        cached = self._endpoint_check
        if cached is None or now - cached[0] >= ENDPOINT_CHECK_TTL_SECONDS:
            try:
                await check_resolved(
                    url, require_resolvable=False, allow_private=self.llm.runtime_allow_private_endpoints
                )
                cached = (now, None)
            except EndpointResolutionError as exc:
                log.warning("LLM endpoint refused: %s", exc)
                cached = (now, str(exc))
            self._endpoint_check = cached
        if cached[1] is not None:
            raise EndpointResolutionError(cached[1])

    def model_for(self, tier: LLMTier) -> str:
        return self.llm.model_fast if tier == LLMTier.FAST else self.llm.model_deep

    def effort_for(self, tier: LLMTier) -> str:
        return self.llm.effort_fast if tier == LLMTier.FAST else self.llm.effort_deep

    def unpriced_models(self) -> list[str]:
        """Configured models that have no price (budget estimates use the highest known rates). Empty for mock."""
        if self.provider.name == "mock":
            return []
        models = dict.fromkeys((self.llm.model_fast, self.llm.model_deep))
        return [m for m in models if not is_priced(m, self.llm.pricing)]

    def _cost(self, model: str, usage: LLMUsage) -> tuple[float, str | None]:
        """(cost_usd, cost_basis) for one call. Nothing billed (mock, no tokens) -> (0.0, None)."""
        if self.provider.name == "mock":
            return 0.0, None
        if not (
            usage.input_tokens
            or usage.output_tokens
            or usage.cache_read_tokens
            or usage.cache_write_tokens
            or usage.web_search_requests
        ):
            return 0.0, None
        cost, basis = estimate(model, usage, self.llm.pricing)
        if basis == CostBasis.UNPRICED:
            log.warning(
                "LLM model %r is not in the pricing table; cost estimated at the highest known rates", model
            )
        return cost, str(basis)

    async def list_models(self) -> ModelListing:
        """Anthropic model choices for the UI: live from the API when this gateway talks to Anthropic, else built-in."""
        if self.provider.name != "anthropic":
            return builtin_listing()
        cached = self._models_cache.get()
        if cached is not None:
            return ModelListing(source="api", models=cached)
        try:
            await self.ensure_endpoint_safe()
            models = await self.provider.list_models()
        except Exception as exc:
            log.warning("could not list Anthropic models: %s", exc)
            return builtin_listing(f"{type(exc).__name__}: {exc}"[:300])
        if not models:
            return builtin_listing("the API returned no models")
        self._models_cache.put(models)
        return ModelListing(source="api", models=models)

    def _ledger_config(self) -> LedgerConfig:
        return LedgerConfig(
            buffer_max=self.llm.audit_buffer_max,
            retry_attempts=self.llm.audit_retry_attempts,
            retry_base_seconds=self.llm.audit_retry_base_seconds,
        )

    async def _spent_breakdown(self) -> tuple[float, float, bool]:
        """(database sum, unwritten cost, database readable) over the last 24 hours.

        Unwritten = audit rows that are buffered or were given up on (:mod:`tokiwa.llm.audit_ledger`), so a failed
        audit write no longer lets the budget under-count (#78). When the database cannot be read the budget falls
        back to what this process spent itself (fail-closed for this process, blind to other processes) instead of
        raising into every caller.
        """
        ledger = get_ledger()
        since = utcnow() - timedelta(hours=24)
        try:
            async with session_scope() as session:
                total = (
                    await session.execute(
                        select(func.coalesce(func.sum(LLMCallRow.cost_usd), 0.0)).where(
                            LLMCallRow.created_at >= since
                        )
                    )
                ).scalar_one()
        except Exception as exc:
            log.warning(
                "could not read the LLM spend from the database (%s: %s); using this process's own total",
                type(exc).__name__,
                str(exc)[:200],
            )
            return 0.0, ledger.process_spent_usd(since), False
        return float(total or 0.0), ledger.unwritten_usd(since), True

    async def spent_today_usd(self) -> float:
        """Spend of the last 24 hours: database sum + cost not (yet) in the database."""
        db, unwritten, _ok = await self._spent_breakdown()
        return db + unwritten

    def audit_stats(self) -> AuditStats:
        """Pending / dropped audit rows (see :class:`tokiwa.llm.audit_ledger.AuditStats`)."""
        return get_ledger().stats()

    async def flush_audit(self) -> int:
        """Retry the buffered audit rows now, ignoring the backoff. Returns how many were written."""
        return await get_ledger().retry(force=True)

    async def budget_status(self) -> BudgetStatus:
        """Used amount, limit, ratio and audit-write health in one call (no notification is sent from here)."""
        db, unwritten, ok = await self._spent_breakdown()
        spent = db + unwritten
        budget = float(self.llm.daily_budget_usd)
        enforced = self.provider.name != "mock" and budget > 0
        stats = get_ledger().stats()
        return BudgetStatus(
            budget_usd=budget,
            spent_usd=round(spent, 6),
            db_spent_usd=round(db, 6),
            unwritten_usd=round(unwritten, 6),
            ratio=round(spent / budget, 6) if enforced else None,
            enforced=enforced,
            exceeded=enforced and spent >= budget,
            db_ok=ok,
            pending_audit_rows=stats.pending,
            dropped_audit_rows=stats.dropped_total,
            dropped_cost_usd=stats.dropped_cost_usd,
            recovered_audit_rows=stats.recovered_total,
        )

    async def check_budget(self) -> None:
        if self.provider.name == "mock":
            return
        if self.llm.daily_budget_usd <= 0:
            return
        if await self.spent_today_usd() >= self.llm.daily_budget_usd:
            raise BudgetExceededError(f"daily LLM budget of ${self.llm.daily_budget_usd:.2f} reached")

    def max_input_chars(self) -> int:
        """Character budget for a structured call's user prompt (prompt builders size their blocks to fit it)."""
        return int(self.llm.max_input_tokens_per_call * _CHARS_PER_TOKEN)

    def _cap_input(self, text: str) -> str:
        # Keeps head + tail and re-balances <untrusted_data> envelopes around the cut (#96): a blind text[:n] used to
        # leave an envelope open (attacker text "outside" the data) and drop closing tags and trailing instructions.
        return cap_prompt(text, self.max_input_chars())

    async def structured(self, req: StructuredRequest, schema: type[T]) -> StructuredResult[T]:
        model = self.model_for(req.tier)
        started = time.perf_counter()
        user = self._cap_input(req.user)
        try:
            await self.check_budget()
        except BudgetExceededError as exc:
            return await self._finish(
                req,
                schema,
                model,
                LLMCallStatus.BUDGET_EXCEEDED,
                None,
                LLMUsage(),
                started,
                str(exc),
                None,
                [],
            )
        try:
            await self.ensure_endpoint_safe()
            resp = await self.provider.complete_structured(
                model=model,
                system=req.system,
                user=user,
                schema=schema,
                max_tokens=req.max_output_tokens or self.llm.max_output_tokens,
                effort=self.effort_for(req.tier),
                cache=self.llm.prompt_cache,
                web_search=req.web_search,
                web_search_max_uses=req.web_search_max_uses,
                allowed_domains=req.allowed_domains,
            )
        except Exception as exc:
            log.warning("LLM call failed (%s/%s): %s", req.purpose, model, exc)
            return await self._finish(
                req,
                schema,
                model,
                LLMCallStatus.ERROR,
                None,
                LLMUsage(),
                started,
                f"{type(exc).__name__}: {exc}",
                None,
                [],
            )
        if resp.refused:
            return await self._finish(
                req,
                schema,
                resp.model,
                LLMCallStatus.REFUSED,
                None,
                resp.usage,
                started,
                f"model refused (stop_reason={resp.stop_reason})"
                + (f": {resp.text[:500]}" if resp.text else ""),
                resp.text,
                resp.citations,
            )
        output: T | None = None
        status = LLMCallStatus.OK
        error: str | None = None
        try:
            if resp.parsed is None:
                raise ValueError("no structured output returned")
            output = schema.model_validate(resp.parsed)
        except (ValidationError, ValueError) as exc:
            status, error = LLMCallStatus.INVALID_OUTPUT, str(exc)[:2000]
        return await self._finish(
            req, schema, resp.model, status, output, resp.usage, started, error, resp.text, resp.citations
        )

    async def _finish(
        self,
        req: StructuredRequest,
        schema: type[T],
        model: str,
        status: LLMCallStatus,
        output: T | None,
        usage: LLMUsage,
        started: float,
        error: str | None,
        raw_text: str | None,
        citations: list[dict[str, Any]],
    ) -> StructuredResult[T]:
        latency = (time.perf_counter() - started) * 1000
        cost, cost_basis = self._cost(model, usage)
        call_id = await self._audit(
            purpose=req.purpose,
            tier=req.tier,
            model=model,
            prompt_version=req.prompt_version,
            status=status,
            usage=usage,
            cost=cost,
            cost_basis=cost_basis,
            latency=latency,
            related=req.related,
            error=error,
            request_text=f"[system]\n{req.system}\n\n[user]\n{req.user}",
            response_text=raw_text,
        )
        return StructuredResult[schema](  # type: ignore[valid-type]
            output=output,
            status=status,
            provider=self.provider.name,
            model=model,
            usage=usage,
            cost_usd=cost,
            latency_ms=latency,
            call_id=call_id,
            error=error,
            raw_text=raw_text,
            citations=citations,
        )

    async def chat(
        self,
        *,
        purpose: LLMPurpose,
        tier: LLMTier,
        system: str,
        messages: list[dict[str, Any]],
        tools: list[ToolSpec],
        prompt_version: str,
        related: dict[str, str] | None = None,
        max_tokens: int | None = None,
    ) -> tuple[ChatTurn | None, LLMCallStatus, str | None, str | None]:
        """Returns (turn, status, error, call_id)."""
        model = self.model_for(tier)
        started = time.perf_counter()
        turn: ChatTurn | None = None
        err: str | None = None
        usage = LLMUsage()
        try:
            await self.check_budget()
            await self.ensure_endpoint_safe()
            turn = await self.provider.chat(
                model=model,
                system=system,
                messages=messages,
                tools=tools,
                max_tokens=max_tokens or self.llm.max_output_tokens,
                effort=self.effort_for(tier),
                cache=self.llm.prompt_cache,
            )
        except BudgetExceededError as exc:
            status, err = LLMCallStatus.BUDGET_EXCEEDED, str(exc)
        except Exception as exc:
            log.warning("LLM chat failed (%s/%s): %s", purpose, model, exc)
            status, err = LLMCallStatus.ERROR, f"{type(exc).__name__}: {exc}"
        else:
            usage = turn.usage
            status = LLMCallStatus.REFUSED if turn.refused else LLMCallStatus.OK
        latency = (time.perf_counter() - started) * 1000
        served_model = turn.model if turn else model  # may differ from `model` after a server-side fallback
        cost, cost_basis = self._cost(served_model, usage)
        call_id = await self._audit(
            purpose=purpose,
            tier=tier,
            model=served_model,
            prompt_version=prompt_version,
            status=status,
            usage=usage,
            cost=cost,
            cost_basis=cost_basis,
            latency=latency,
            related=related or {},
            # The returned `err` stays None for refusals (callers branch on status); the audit row gets the reason.
            error=err or (f"model refused: {turn.text[:500]}" if turn is not None and turn.refused else None),
            request_text=json.dumps(
                {"system": system, "messages": messages[-6:]}, ensure_ascii=False, default=str
            )[:50_000],
            response_text=turn.text if turn else None,
        )
        return turn, status, err, call_id

    async def _audit(
        self,
        *,
        purpose: str,
        tier: str,
        model: str,
        prompt_version: str,
        status: LLMCallStatus,
        usage: LLMUsage,
        cost: float,
        latency: float,
        related: dict[str, str],
        error: str | None,
        cost_basis: str | None = None,
        request_text: str | None,
        response_text: str | None,
    ) -> str:
        created_at = utcnow()
        values: dict[str, Any] = {
            "id": new_id(),
            "created_at": created_at,
            "provider": self.provider.name,
            "model": model,
            "tier": str(tier),
            "purpose": str(purpose),
            "prompt_version": prompt_version,
            "status": status,
            "input_tokens": usage.input_tokens,
            "output_tokens": usage.output_tokens,
            "cache_read_tokens": usage.cache_read_tokens,
            "cache_write_tokens": usage.cache_write_tokens,
            "web_search_requests": usage.web_search_requests,
            "cost_usd": cost,
            "cost_basis": cost_basis,
            "latency_ms": latency,
            "related": related,
            "error": error,
            "request_redacted": (request_text or "")[:100_000],
            "response_text": (response_text or "")[:100_000] or None,
        }
        ledger = get_ledger()
        # Before the write: the cost counts for the budget whether or not the audit row reaches the database (#78).
        ledger.record_spend(created_at, cost)
        row = await ledger.write(values, config=self._ledger_config())
        return row.id


_gateway: LLMGateway | None = None


def get_gateway() -> LLMGateway:
    global _gateway
    if _gateway is None:
        _gateway = LLMGateway()
    return _gateway


def set_gateway(gw: LLMGateway | None) -> None:
    """Tests / settings changes: replace (or reset with None) the process-wide gateway."""
    global _gateway
    _gateway = gw
    if (
        gw is None
    ):  # a reset (tests, eval harness); replacing the gateway after a settings change keeps the buffer
        reset_ledger()


async def budget_status() -> BudgetStatus:
    """The process-wide gateway's :meth:`LLMGateway.budget_status` (what the budget notifications call)."""
    return await get_gateway().budget_status()
