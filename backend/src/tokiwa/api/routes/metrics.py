"""``GET /api/v1/metrics``: Prometheus text for TOKIWA's own health (audit #79).

Authentication: an API token with the **``metrics``** scope, created by an admin (``tokiwa token create <name> --scope
metrics`` or ``POST /api/v1/tokens``). Prometheus cannot hold a session cookie, and the ``read`` scope or an admin
login would put far more than monitoring access into its configuration; a metrics token can read this one page and
nothing else. Without a token: 401. A token without the scope (an ingest token, say): 403. The path sits under
``/api/v1`` on purpose (the UI catch-all answers unknown ``/api/*`` paths with a JSON 404, and the reverse-proxy
examples already forward it), so set ``metrics_path: /api/v1/metrics`` in the Prometheus job.

This module also imports :mod:`tokiwa.selfmon.jobs` so the self-monitoring job is registered whenever the API is
built (``runtime.SERVICE_PACKAGES`` is not extended).
"""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Response

from tokiwa.api.deps import require_token_scope
from tokiwa.schemas.system import ApiToken
from tokiwa.selfmon import jobs, metrics

router = APIRouter(prefix="/api/v1", tags=["system"])

MetricsToken = Annotated[ApiToken, Depends(require_token_scope("metrics"))]
_ = jobs  # imported for its @periodic registration


@router.get("/metrics", include_in_schema=True, response_class=Response)
async def get_metrics(token: MetricsToken) -> Response:
    return Response(
        content=await metrics.render(),
        media_type=metrics.CONTENT_TYPE,
        headers={"Cache-Control": "no-store"},
    )
