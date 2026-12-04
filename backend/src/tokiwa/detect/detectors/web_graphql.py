"""web.graphql_abuse - GraphQL batching and alias flooding (audit #50 d).

Two ways to put many operations into one HTTP request, both used to get around per-request rate limits and
per-request lockouts: a JSON **array** of operations (``[{"query":...}, {"query":...}, ...]``) and **aliases** of one
field inside a single operation (``mutation{a1:login(u:"admin",p:"p1"){t} a2:login(u:"admin",p:"p2"){t} ...}``). A
login brute force of 50 guesses is then one request, one 200 and no 401 for ``web.credential_stuffing`` to count.

What it counts:

* ``batch``   - operations in an array body (items that are objects with ``query`` / ``operationName`` /
  ``extensions`` / ``id``), against ``graphql_max_batch`` (default 20; Apollo's batching link sends at most 10 by
  default).
* ``aliases`` - the largest number of aliases of the *same* field in one operation (``a1: login`` ... ``a50: login``),
  against ``graphql_max_aliases`` (default 15). Counting per field rather than in total keeps a normal page query
  that aliases a handful of different fields quiet. Only aliases followed by ``(``, ``{`` or ``@`` are counted (a
  scalar ``a: id`` is not), so scalar-field alias floods are not seen.

Severity: medium when a threshold is exceeded; high when, in addition, the request mentions an authentication or
one-time-code operation (login, signin, authenticate, token, password, otp, 2fa, verify, reset, redeem, coupon ...),
which is the brute-force shape. Confidence 0.6 (0.65 when both thresholds are exceeded).

Limits: the Gate captures about 4 KiB of body by default, so a large batch is usually cut and no longer valid JSON;
the detector then counts ``"query"`` keys in the text it has (a lower bound, ``details.body_truncated``). Operations
sent as persisted-query IDs have no text to count aliases in. GraphQL introspection is covered by the Sigma rule
``ai_graphql_introspection`` and ``web.recon``; this detector does not repeat it.
TODO(verify): the two thresholds are conservative guesses, not measured on real client traffic.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from typing import Any

from tokiwa.detect.base import register_detector
from tokiwa.detect.context import DetectionContext
from tokiwa.detect.web_api_common import note_signal
from tokiwa.detect.web_common import (
    BODY,
    QUERY,
    Hit,
    WebSignatureDetector,
    clean_label,
    get_view,
    rx,
    sig,
    web_settings,
)
from tokiwa.schemas.alerts import AlertDraft
from tokiwa.schemas.common import Severity
from tokiwa.schemas.events import Event

_M, _H = Severity.MEDIUM, Severity.HIGH
_LOC = frozenset({BODY, QUERY})

_PATH = rx(r"(?:^|/)(?:graph[-_]?ql|gql)(?:$|[/.?_-])", "graphql.path")
# ``alias: field`` followed by arguments, a selection set or a directive. ``$`` before the name (variable
# definitions ``$id: ID``), ``.`` (spread) and word characters (middle of a name) are excluded by the lookbehind.
_ALIAS = rx(
    r"(?<![\w$.\"])([A-Za-z_][A-Za-z0-9_]{0,63})[ \t\r\n,]{0,8}:[ \t\r\n]{0,8}([A-Za-z_][A-Za-z0-9_]{0,63})"
    r"(?=[ \t\r\n,]{0,8}[({@])",
    "graphql.alias",
)
# A ``"query":"<GraphQL document>"`` member (the text starts with an operation keyword or a selection set), as opposed
# to the search APIs that batch ``{"query": "some words"}`` items.
_GQL_QUERY_KEY = rx(
    r'"query"[ \t\r\n]{0,8}:[ \t\r\n]{0,8}"[ \t\r\n]{0,8}(?:query|mutation|subscription|fragment|\{)',
    "graphql.query_key",
)
_GQL_DOC = rx(r"[ \t\r\n]{0,64}(?:query|mutation|subscription|fragment|\{)", "graphql.document")
_AUTH_WORDS = rx(
    r"login|log_in|signin|sign_in|authenticate|token|password|passcode|otp|2fa|mfa|verify|verification|reset"
    r"|redeem|coupon|voucher|promo|giftcard|checkcode",
    "graphql.auth_words",
)
_ESCAPES = re.compile(r"\\[nrt]")
MAX_ITEMS = 5000

_S_BATCH = sig(
    "graphql.batch",
    r'\[\s{0,8}\{\s{0,8}"query"',
    _M,
    confidence=0.6,
    view="raw",
    locations=_LOC,
    description="GraphQL operations batched in one array request",
)
_S_ALIASES = sig(
    "graphql.aliases",
    r"[a-z_]\w{0,63}\s{0,4}:\s{0,4}[a-z_]\w{0,63}\s{0,4}\(",
    _M,
    confidence=0.6,
    view="raw",
    locations=_LOC,
    description="many aliases of one GraphQL field in one operation",
)


def _is_operation(item: dict[str, Any]) -> bool:
    """A GraphQL-over-HTTP request object: a document, a named operation, or a persisted query."""
    query = item.get("query")
    if isinstance(query, str) and _GQL_DOC.match(query):
        return True
    ext = item.get("extensions")
    if isinstance(ext, dict) and "persistedQuery" in ext:
        return True
    return "operationName" in item or ("id" in item and "variables" in item)


def _query_texts(body: str, content_type: str) -> tuple[list[str], int, bool, bool]:
    """(operation texts, batch size, body cut, looks like GraphQL) of a JSON / GraphQL body."""
    if content_type.startswith("application/graphql"):
        return [body], 1, False, True
    head = body.lstrip()[:1]
    if head not in ("{", "["):
        return [], 0, False, False
    try:
        data: Any = json.loads(body)
    except ValueError:
        count = len(_GQL_QUERY_KEY.findall(body)[:MAX_ITEMS])
        texts = [_ESCAPES.sub(" ", body)] if count else []
        return texts, count if head == "[" else min(count, 1), True, count > 0
    items = data if isinstance(data, list) else [data]
    ops = [i for i in items[:MAX_ITEMS] if isinstance(i, dict)]
    graphql_ops = [i for i in ops if _is_operation(i)]
    if not graphql_ops or (isinstance(data, list) and len(graphql_ops) * 2 < len(ops)):
        return [], 0, False, False
    texts = [i["query"] for i in graphql_ops if isinstance(i.get("query"), str)]
    return texts, len(graphql_ops) if isinstance(data, list) else 1, False, True


def _alias_peak(text: str) -> tuple[int, str]:
    """(largest number of aliases of one field, that field) in one operation text."""
    counts: Counter[str] = Counter(m.group(2) for m in _ALIAS.finditer(text[:20000]))
    if not counts:
        return 0, ""
    field, n = counts.most_common(1)[0]
    return n, field


@register_detector
class GraphqlAbuseDetector(WebSignatureDetector):
    id = "web.graphql_abuse"
    name = "GraphQL batching / alias flooding"
    description = (
        "A GraphQL request carries a large array of operations or many aliases of one field: many login or "
        "one-time-code guesses (or expensive lookups) in one HTTP request, past per-request rate limits."
    )
    family = "graphql"
    mitre = ("T1110", "T1499.003")
    default_severity = _M
    locations = _LOC

    async def process(self, event: Event, ctx: DetectionContext) -> list[AlertDraft]:
        view = get_view(event, ctx)
        http = event.http
        if view is None or http is None:
            return []
        cfg = web_settings(ctx.settings)
        graphql_path = _PATH.search(view.path_clean[:512]) is not None
        texts: list[str] = []
        batch = 0
        cut = False
        looks = False
        body = http.request_body
        if body and view.method in ("POST", "PUT", "PATCH"):
            texts, batch, cut, looks = _query_texts(body[: cfg.max_inspect_chars], view.content_type)
            if http.request_body_size and http.request_body_size > len(body):
                cut = True
        if not looks and graphql_path:
            for t in view.targets:  # GET ?query=... or a form body
                if t.location in _LOC and t.param == "query" and t.decoded:
                    texts.append(t.decoded)
                    looks = True
        if not looks:
            return []
        peak, peak_field = 0, ""
        for text in texts[:50]:
            n, f = _alias_peak(text)
            if n > peak:
                peak, peak_field = n, f
        hits: list[Hit] = []
        if batch > cfg.graphql_max_batch:
            hits.append(Hit(_S_BATCH, BODY, None, f"batch of {batch} operations"))
        if peak > cfg.graphql_max_aliases:
            hits.append(Hit(_S_ALIASES, BODY, None, f"{peak} aliases of {clean_label(peak_field, 40)}"))
        if not hits:
            return []
        auth_like = any(_AUTH_WORDS.search(t[:20000].lower()) for t in texts[:50])
        severity = _H if auth_like else _M
        note_signal(ctx, event, cfg.api_signal_window_seconds)
        return self.build_alert(
            event,
            view,
            hits,
            severity=severity,
            title=f"{self.name}: {hits[0].fragment}" + (" (authentication operation)" if auth_like else ""),
            extra_details={
                "batch_size": batch,
                "max_same_field_aliases": peak,
                "aliased_field": clean_label(peak_field, 64) if peak > cfg.graphql_max_aliases else None,
                "authentication_operation": auth_like,
                "body_truncated": cut,
                "thresholds": {"batch": cfg.graphql_max_batch, "aliases": cfg.graphql_max_aliases},
            },
        )
