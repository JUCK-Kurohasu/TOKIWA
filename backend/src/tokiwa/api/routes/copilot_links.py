"""Which external domains Copilot answers may link to (issue #237; wiki: Copilot).

GET is open to every signed-in user (the chat page needs it to decide what is clickable); PUT / DELETE are admin
only and audit-logged with the before / after lists. The list is the effective policy: the runtime override when an
admin saved one, else ``copilot.link_allowed_domains``. Format = ``notify.allowed_hosts``: ``example.com`` matches
that host only, ``.example.com`` the domain and every subdomain; nothing else is accepted.
"""

from __future__ import annotations

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from tokiwa.api.deps import AdminUser, CurrentUser
from tokiwa.audit import record_audit
from tokiwa.config import get_settings
from tokiwa.copilot import linkpolicy

router = APIRouter(prefix="/api/v1/copilot/link-policy", tags=["copilot"])


class LinkPolicy(BaseModel):
    allowed_domains: list[str]
    default_domains: list[str]  # copilot.link_allowed_domains (what DELETE goes back to)
    source: str  # "config" | "runtime"
    block_tool_result_urls: bool  # copilot.block_tool_result_urls (read-only here; set in the config)
    updated_at: str | None = None
    updated_by: str | None = None


class LinkPolicyUpdate(BaseModel):
    allowed_domains: list[str] = Field(max_length=linkpolicy.MAX_ALLOWED_DOMAINS)


def _out(view: linkpolicy.LinkPolicyView) -> LinkPolicy:
    return LinkPolicy(
        allowed_domains=view.allowed_domains,
        default_domains=view.default_domains,
        source=view.source,
        block_tool_result_urls=get_settings().copilot.block_tool_result_urls,
        updated_at=view.updated_at,
        updated_by=view.updated_by,
    )


@router.get("", response_model=LinkPolicy)
async def get_link_policy(_: CurrentUser) -> LinkPolicy:
    return _out(await linkpolicy.effective_allowed_domains())


@router.put("", response_model=LinkPolicy)
async def put_link_policy(body: LinkPolicyUpdate, user: AdminUser) -> LinkPolicy:
    errors: list[str] = []
    cleaned: list[str] = []
    for raw in body.allowed_domains:
        try:
            cleaned.append(linkpolicy.normalize_domain(raw))
        except linkpolicy.DomainError as exc:
            errors.append(str(exc))
    if errors:
        raise HTTPException(422, "; ".join(errors[:10]))
    cleaned = list(dict.fromkeys(cleaned))
    before = await linkpolicy.effective_allowed_domains()
    view = await linkpolicy.set_allowed_domains(cleaned, actor=user.username)
    await record_audit(
        user.username,
        "copilot.link_policy.update",
        linkpolicy.SETTINGS_KEY,
        {"before": before.allowed_domains, "after": view.allowed_domains},
    )
    return _out(view)


@router.delete("", response_model=LinkPolicy)
async def reset_link_policy(user: AdminUser) -> LinkPolicy:
    """Drop the override: the config's ``copilot.link_allowed_domains`` applies again."""
    before = await linkpolicy.effective_allowed_domains()
    view = await linkpolicy.reset_allowed_domains()
    await record_audit(
        user.username,
        "copilot.link_policy.reset",
        linkpolicy.SETTINGS_KEY,
        {"before": before.allowed_domains, "after": view.allowed_domains},
    )
    return _out(view)
