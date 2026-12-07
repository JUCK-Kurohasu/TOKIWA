"""Notifications that did not reach a channel (admin only; issue #199).

Approval requests are retried in the background (``notify.outbox_*``); this lists what is still being retried and what
was given up, so an admin knows when a request never arrived and has to be looked at in the UI. No URL, header or
password is included in any item.
"""

from __future__ import annotations

from typing import Annotated, Literal

from fastapi import APIRouter, Query

from tokiwa.api.deps import AdminUser, DbSession
from tokiwa.api.pagination import PageParams, paginate
from tokiwa.notify import outbox
from tokiwa.schemas.common import Page
from tokiwa.schemas.notify_outbox import OutboxItem

router = APIRouter(prefix="/api/v1/notify", tags=["notify"])


@router.get("/outbox", response_model=Page[OutboxItem])
async def list_outbox(
    session: DbSession,
    admin: AdminUser,
    page: PageParams,
    status: Annotated[
        Literal["unreached", "pending", "failed", "sent", "cancelled", "all"],
        Query(description="unreached = pending + failed (default)"),
    ] = "unreached",
) -> Page[OutboxItem]:
    return await paginate(session, outbox.list_statement(status), page, outbox.to_item)
