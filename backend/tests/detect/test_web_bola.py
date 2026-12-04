"""web.bola (audit #50 a): object-ID enumeration, state bounds and the false-positive shapes.

Most cases send a (masked) session cookie: BOLA needs a logged-in caller, and a Gate request without any credential
header is capped at low (audit L16 benign corpus: a crawler walking a catalogue came out high).
"""

from __future__ import annotations

import random
import uuid
from collections.abc import Callable
from datetime import datetime, timedelta
from typing import Any

import pytest

from tokiwa.config import Settings
from tokiwa.detect.base import Detector
from tokiwa.detect.context import DetectionContext
from tokiwa.schemas.common import Severity
from tokiwa.schemas.events import Event
from tokiwa.util import utcnow

T0 = utcnow().replace(microsecond=0)
UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/130.0 Safari/537.36"
# What the Gate records for a logged-in browser: the header name with the value masked.
LOGGED_IN = {"user-agent": UA, "cookie": "[REDACTED:cookie]"}


async def feed(
    det: Detector,
    ctx: DetectionContext,
    make_http_event: Callable[..., Event],
    reqs: list[tuple[str, int]],
    *,
    step: float = 2.0,
    start: datetime = T0,
    **kw: Any,
) -> list[Any]:
    out: list[Any] = []
    for i, (path, status) in enumerate(reqs):
        ev = make_http_event(path, status=status, ts=start + timedelta(seconds=i * step), **kw)
        out.extend(await det.process(ev, ctx))
    return out


async def test_sequential_walk_fires_once_at_the_threshold(
    det: Callable[[str], Detector], settings: Settings, make_http_event: Callable[..., Event]
) -> None:
    out = await feed(
        det("web.bola"),
        DetectionContext(settings),
        make_http_event,
        [(f"/api/orders/{1000 + i}", 200) for i in range(60)],
        headers=LOGGED_IN,
    )
    assert len(out) == 1
    d = out[0]
    assert d.severity == Severity.MEDIUM and d.details["signatures"] == ["bola.enumeration_sequential"]
    assert d.details["distinct_ids"] == 30 and d.details["id_range"] == [1000, 1029]
    assert d.details["denied"] == 0 and d.details["sequential_ratio"] == 1.0
    assert d.fingerprint == "web.bola|203.0.113.10|GET /api/orders/{n}"
    assert d.details["actor_unit"] == "ip" and d.details["credentials"] == "present"
    assert len(d.evidence_event_ids) == 20


async def test_mixed_403_and_200_fires_early_then_escalates_to_high(
    det: Callable[[str], Detector], settings: Settings, make_http_event: Callable[..., Event]
) -> None:
    reqs = [(f"/api/users/{i}/profile", 200 if i % 3 else 403) for i in range(1, 61)]
    out = await feed(det("web.bola"), DetectionContext(settings), make_http_event, reqs, headers=LOGGED_IN)
    assert [d.severity for d in out] == [Severity.MEDIUM, Severity.HIGH]
    first, second = out
    assert first.details["signatures"] == ["bola.enumeration_mixed"] and first.details["distinct_ids"] == 12
    assert second.details["distinct_ids"] == 30 and second.details["denied"] >= 5
    assert (
        first.fingerprint == second.fingerprint
    )  # the engine folds them into one alert (count / severity rise)


async def test_an_anonymous_crawler_stays_low(
    det: Callable[[str], Detector], settings: Settings, make_http_event: Callable[..., Event]
) -> None:
    """The L16 benign corpus shape: a crawler without cookies walks a catalogue, 404 past the last product."""
    rng = random.Random(3)
    ids = list(range(1, 60))
    rng.shuffle(ids)
    reqs = [(f"/products/{i}", 200 if i <= 40 else 404) for i in ids]
    out = await feed(
        det("web.bola"),
        DetectionContext(settings),
        make_http_event,
        reqs,
        ua="Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
    )
    assert out and {d.severity for d in out} == {Severity.LOW}  # visible, never a proposal
    assert all("bola.unauthenticated" in d.details["signatures"] for d in out)
    assert all(d.details["credentials"] == "absent" for d in out)
    # the same walk behind a login is the attack shape
    logged_in = await feed(
        det("web.bola"), DetectionContext(settings), make_http_event, reqs, headers=LOGGED_IN
    )
    assert Severity.HIGH in {d.severity for d in logged_in}


@pytest.mark.parametrize(
    ("setting", "severity", "confidence"),
    [("info", Severity.INFO, 0.4), ("low", Severity.LOW, 0.4), ("medium", Severity.MEDIUM, 0.55)],
)
async def test_unauthenticated_severity_is_a_setting_and_never_high(
    det: Callable[[str], Detector],
    settings: Settings,
    make_http_event: Callable[..., Event],
    setting: str,
    severity: Severity,
    confidence: float,
) -> None:
    """Decision 5C: public catalogues pick info, APIs that answer without a login (unauthenticated IDOR) pick medium."""
    assert settings.detection.web.bola_unauthenticated_severity == "low"  # the default
    settings.detection.web.bola_unauthenticated_severity = setting  # type: ignore[assignment]
    # the mixed shape (403 next to 200) and a long sequential walk with denials: the two that reach high with a login
    reqs = [(f"/api/invoices/{i}", 200 if i % 3 else 403) for i in range(1000, 1060)]
    out = await feed(det("web.bola"), DetectionContext(settings), make_http_event, reqs, ua=UA)
    assert out
    assert {d.severity for d in out} == {severity}
    assert {d.confidence for d in out} == {confidence}
    assert all(d.details["credentials"] == "absent" for d in out)
    assert all("bola.unauthenticated" in d.details["signatures"] for d in out)
    assert Severity.HIGH not in {d.severity for d in out}
    # the setting is only for callers without a credential: the same walk behind a login is unchanged
    logged_in = await feed(
        det("web.bola"), DetectionContext(settings), make_http_event, reqs, headers=LOGGED_IN
    )
    assert Severity.HIGH in {d.severity for d in logged_in}


async def test_any_credential_header_counts(
    det: Callable[[str], Detector], settings: Settings, make_http_event: Callable[..., Event]
) -> None:
    reqs = [(f"/api/users/{i}/profile", 200 if i % 3 else 403) for i in range(1, 61)]
    for name in ("authorization", "proxy-authorization", "cookie", "x-api-key", "x-auth-token"):
        out = await feed(
            det("web.bola"),
            DetectionContext(settings),
            make_http_event,
            reqs,
            headers={"user-agent": UA, name: f"[REDACTED:{name}]"},
        )
        assert out[-1].severity == Severity.HIGH, name
    # an empty value is no credential
    out = await feed(
        det("web.bola"),
        DetectionContext(settings),
        make_http_event,
        reqs,
        headers={"user-agent": UA, "cookie": ""},
    )
    assert {d.severity for d in out} == {Severity.LOW}


async def test_dropping_the_cookie_on_one_request_does_not_lower_it(
    det: Callable[[str], Detector], settings: Settings, make_http_event: Callable[..., Event]
) -> None:
    """A credential on any request of the window counts: the request that crosses a threshold decides nothing alone."""
    d = det("web.bola")
    ctx = DetectionContext(settings)
    out: list[Any] = []
    for i in range(1, 61):
        status = 200 if i % 3 else 403
        headers = {"user-agent": UA} if i in (12, 30) else LOGGED_IN  # the threshold-crossing requests
        ev = make_http_event(
            f"/api/users/{i}/profile", status=status, ts=T0 + timedelta(seconds=2 * i), headers=headers
        )
        out.extend(await d.process(ev, ctx))
    assert [a.severity for a in out] == [Severity.MEDIUM, Severity.HIGH]
    assert all(a.details["credentials"] == "present" for a in out)


async def test_a_source_without_request_headers_is_capped_at_medium(
    det: Callable[[str], Detector], settings: Settings, make_http_event: Callable[..., Event]
) -> None:
    """nginx / Zeek access logs do not record cookies: nothing shows a principal, so never high."""
    d = det("web.bola")
    ctx = DetectionContext(settings)
    out: list[Any] = []
    for i in range(1, 61):
        ev = make_http_event(
            f"/api/users/{i}/profile", status=200 if i % 3 else 403, ts=T0 + timedelta(seconds=2 * i)
        ).model_copy(update={"dataset": "nginx.access"})
        out.extend(await d.process(ev, ctx))
    assert [a.severity for a in out] == [Severity.MEDIUM]
    assert out[0].details["credentials"] == "unknown"
    assert "bola.unauthenticated" not in out[0].details["signatures"]


async def test_uuid_ids_need_twice_the_count(
    det: Callable[[str], Detector], settings: Settings, make_http_event: Callable[..., Event]
) -> None:
    rng = random.Random(1)
    reqs = [(f"/api/docs/{uuid.UUID(int=rng.getrandbits(128))}", 200) for _ in range(70)]
    out = await feed(det("web.bola"), DetectionContext(settings), make_http_event, reqs)
    assert (
        len(out) == 1 and out[0].details["distinct_ids"] == 60 and out[0].details["sequential_ratio"] is None
    )


async def test_query_id_parameter_is_an_id(
    det: Callable[[str], Detector], settings: Settings, make_http_event: Callable[..., Event]
) -> None:
    ctx = DetectionContext(settings)
    d = det("web.bola")
    out: list[Any] = []
    for i in range(40):
        ev = make_http_event(
            "/api/orders", query=f"order_id={500 + i}", ts=T0 + timedelta(seconds=i), status=200
        )
        out.extend(await d.process(ev, ctx))
    assert len(out) == 1 and out[0].details["route"] == "GET /api/orders?order_id={n}"


async def test_campaign_groups_rotating_addresses(
    det: Callable[[str], Detector], settings: Settings, make_http_event: Callable[..., Event]
) -> None:
    d = det("web.bola")
    ctx = DetectionContext(settings)
    out: list[Any] = []
    for i in range(40):
        ev = make_http_event(
            f"/api/orders/{i}",
            ip=f"203.0.113.{i + 1}",
            ts=T0 + timedelta(seconds=i),
            campaign_id="cabc",
        )
        out.extend(await d.process(ev, ctx))
    assert len(out) == 1 and out[0].details["actor_unit"] == "campaign"
    assert out[0].fingerprint.startswith("web.bola|campaign:cabc|")
    # the same traffic without a campaign is 40 actors with one request each
    ctx2 = DetectionContext(settings)
    out2: list[Any] = []
    for i in range(40):
        ev = make_http_event(f"/api/orders/{i}", ip=f"203.0.113.{i + 1}", ts=T0 + timedelta(seconds=i))
        out2.extend(await d.process(ev, ctx2))
    assert out2 == []


async def test_session_is_the_key_when_there_is_no_campaign(
    det: Callable[[str], Detector], settings: Settings, make_http_event: Callable[..., Event]
) -> None:
    d = det("web.bola")
    ctx = DetectionContext(settings)
    out: list[Any] = []
    for i in range(40):
        # two sessions from one address interleave; each walks only half of the counter
        ev = make_http_event(
            f"/api/orders/{i}", ts=T0 + timedelta(seconds=i), session_id="s1" if i % 2 else "s2"
        )
        out.extend(await d.process(ev, ctx))
    assert out == []


async def test_quiet_shapes(
    det: Callable[[str], Detector], settings: Settings, make_http_event: Callable[..., Event]
) -> None:
    d = det("web.bola")
    rng = random.Random(7)

    async def quiet(reqs: list[tuple[str, int]], **kw: Any) -> bool:
        return await feed(d, DetectionContext(settings), make_http_event, reqs, **kw) == []

    # below the thresholds
    assert await quiet([(f"/api/orders/{i}", 200) for i in range(29)])
    # one object read over and over
    assert await quiet([("/api/orders/42", 200)] * 300)
    # 80 scattered (non-sequential) IDs, all 200: a user's own history, not a walk
    assert await quiet([(f"/api/orders/{rng.randrange(1, 10**7)}", 200) for _ in range(80)])
    # IDs spread over more than the window: only ~5 are inside it at any time
    assert await quiet([(f"/api/orders/{i}", 200) for i in range(60)], step=60.0)
    # 11 mixed IDs (below the mixed threshold)
    assert await quiet([(f"/api/users/{i}/profile", 200 if i % 3 else 403) for i in range(11)])
    # mixed but denied only twice
    assert await quiet([(f"/api/users/{i}/x", 403 if i < 2 else 200) for i in range(30)][:20])
    # no ID in the route / static assets / OPTIONS
    assert await quiet([(f"/static/app.{i}.js", 200) for i in range(100)])
    assert await quiet([(f"/api/search?q={i}", 200) for i in range(100)])
    assert await quiet([("/api/orders", 200)] * 100)


async def test_other_methods_are_other_routes(
    det: Callable[[str], Detector], settings: Settings, make_http_event: Callable[..., Event]
) -> None:
    d = det("web.bola")
    ctx = DetectionContext(settings)
    out = []
    for i in range(40):
        method = "GET" if i % 2 else "DELETE"
        out.extend(
            await d.process(
                make_http_event(f"/api/orders/{i}", method=method, ts=T0 + timedelta(seconds=i)), ctx
            )
        )
    assert out == []  # 20 IDs per method, 10 apart in the counter: neither reaches the threshold


async def test_exclude_regex_and_thresholds_are_configurable(
    det: Callable[[str], Detector], settings: Settings, make_http_event: Callable[..., Event]
) -> None:
    d = det("web.bola")
    reqs = [(f"/product/{i}", 200) for i in range(40)]
    assert len(await feed(d, DetectionContext(settings), make_http_event, reqs)) == 1
    settings.detection.web.bola_exclude_path_regex = r"^/product/"
    assert await feed(d, DetectionContext(settings), make_http_event, reqs) == []
    settings.detection.web.bola_exclude_path_regex = "("  # invalid: ignored, nothing is excluded by mistake
    assert len(await feed(d, DetectionContext(settings), make_http_event, reqs)) == 1
    settings.detection.web.bola_exclude_path_regex = ""
    settings.detection.web.bola_min_ids = 50
    assert await feed(d, DetectionContext(settings), make_http_event, reqs) == []


async def test_state_is_bounded(
    det: Callable[[str], Detector], settings: Settings, make_http_event: Callable[..., Event]
) -> None:
    settings.detection.web.bola_max_tracked = 16
    d = det("web.bola")
    ctx = DetectionContext(settings)
    for i in range(500):  # 500 different actors x routes
        await d.process(make_http_event(f"/api/r{i}/{i}", ip=f"198.51.100.{i % 250}", ts=T0), ctx)
    tracker = ctx.state.get("web.bola", "tracker")
    assert len(tracker.tracks) <= 16
    # IDs per key are capped too
    ctx2 = DetectionContext(settings)
    for i in range(1000):
        await d.process(make_http_event(f"/api/o/{i * 100}", ts=T0 + timedelta(milliseconds=i)), ctx2)
    [track] = ctx2.state.get("web.bola", "tracker").tracks.values()
    assert len(track.ids) <= 256
