"""Issue #223 (1): a link-preview bot that fetches a pasted decoy URL is graded ``passive``, not critical.

Before: pasting ``https://<site>/staging-console/`` (a decoy path) into a chat made the chat service's preview bot
(no ``Sec-Fetch-*``, UA ``Slackbot-LinkExpanding``) a critical, decisive trip with a ``block_ip`` proposal for the
bot's address. A value in a request header only the client sets still decides, whatever the User-Agent says.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from typing import Any

import httpx
import pytest

from tokiwa.aidetect.sessions import SessionTracker
from tokiwa.bus import bus
from tokiwa.config import DeceptionSettings, RedactionSettings, reset_settings_cache
from tokiwa.correlate.scoring import AlertFacts, infer_actor_type
from tokiwa.deception.matcher import DeceptionIndex, TripType, match_event
from tokiwa.deception.policy import build_gate_decoys
from tokiwa.deception.provenance import LINK_PREVIEW_BOT_TOKENS, Provenance, link_preview_bot
from tokiwa.detect.detectors.deception_trip import DeceptionTripDetector
from tokiwa.gate.capture import EventBuilder, Exchange
from tokiwa.respond.policy import build_gate_policy
from tokiwa.respond.service import _weak_deception_basis
from tokiwa.schemas.common import ActorType, Severity
from tokiwa.schemas.events import DeceptionInfo, Event, EventKind
from tokiwa.schemas.response import DeceptionAsset, DeceptionKind, DecoyRoute
from tokiwa.schemas.triage import ActionType
from tokiwa.triage.evidence import TriageSubject
from tokiwa.triage.fallback import rule_based_triage

KEY = b"unit-test-derive-key"
SLACK = "Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)"
CURL = "curl/8.5.0"
PY = "python-requests/2.32.3"
DECOY = "/staging-console/"

MakeAsset = Callable[..., DeceptionAsset]
MakeEvent = Callable[..., Event]


def _index(assets: list[DeceptionAsset], **over: Any) -> DeceptionIndex:
    return DeceptionIndex.build(assets, key=KEY, settings=DeceptionSettings(**over))


def _grade(ev: Event, index: DeceptionIndex) -> tuple[TripType, Provenance, bool]:
    (trip,) = match_event(ev, index)
    return trip.trip_type, trip.provenance, trip.ai_followed


# ------------------------------------------------------------------------------------------- the bot list


@pytest.mark.parametrize(
    ("ua", "expected"),
    [
        (SLACK, True),
        ("Slackbot 1.0 (+https://api.slack.com/robots)", True),
        ("Twitterbot/1.0", True),
        ("facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)", True),
        ("Mozilla/5.0 (compatible; Discordbot/2.0; +https://discordapp.com)", True),
        ("TelegramBot (like TwitterBot)", True),
        ("WhatsApp/2.23.20.0 A", True),
        ("LinkedInBot/1.0 (compatible; Mozilla/5.0; Apache-HttpClient +http://www.linkedin.com)", True),
        ("SLACKBOT-LINKEXPANDING", True),  # case-insensitive
        (CURL, False),
        (PY, False),
        ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/130.0 Safari/537.36", False),
        ("", False),
    ],
)
def test_link_preview_bot_token_match(make_http_event: MakeEvent, ua: str, expected: bool) -> None:
    ev = make_http_event(DECOY, ua=ua, headers={"user-agent": ua})
    got = link_preview_bot(ev)
    assert (got is not None) == expected
    if got is not None:
        assert got in LINK_PREVIEW_BOT_TOKENS


def test_any_sec_fetch_header_means_a_browser_not_a_preview_bot(make_http_event: MakeEvent) -> None:
    ev = make_http_event(DECOY, ua=SLACK, headers={"user-agent": SLACK, "Sec-Fetch-Mode": "navigate"})
    assert link_preview_bot(ev) is None


def test_long_user_agent_is_bounded(make_http_event: MakeEvent) -> None:
    ua = "x" * 2_000_000 + "slackbot"  # the name lies beyond the scanned prefix; and the scan stays cheap
    ev = make_http_event(DECOY, ua=ua, headers={"user-agent": "x"})
    start = time.perf_counter()
    assert link_preview_bot(ev) is None
    assert time.perf_counter() - start < 0.5


def test_bot_list_is_lower_case_and_distinctive() -> None:
    assert len(set(LINK_PREVIEW_BOT_TOKENS)) == len(LINK_PREVIEW_BOT_TOKENS)
    for t in LINK_PREVIEW_BOT_TOKENS:
        assert t == t.lower() and len(t) >= 5, t
        assert t not in ("mozilla", "chrome", "safari", "curl", "python", "go-http", "bot")


# ------------------------------------------------------------------------------------------- grading


def test_preview_bot_on_a_decoy_path_is_passive(make_asset: MakeAsset, make_http_event: MakeEvent) -> None:
    decoy = make_asset(DeceptionKind.DECOY_PATH, DECOY)
    honey = make_asset(DeceptionKind.HONEYTOKEN, "/creds.txt")
    lab = make_asset(DeceptionKind.LABYRINTH, "/docs-archive/*")
    index = _index([decoy, honey, lab], labyrinth_enabled=True)

    ev = make_http_event(DECOY, ua=SLACK, headers={"user-agent": SLACK, "host": "shop.example"})
    (trip,) = match_event(ev, index)
    assert (trip.trip_type, trip.provenance, trip.ai_followed) == (
        TripType.DECOY_PATH,
        Provenance.PASSIVE,
        False,
    )
    assert trip.link_preview_bot == "slackbot"
    # a honeytoken in the query and a labyrinth page: the same
    ev = make_http_event("/api", query=f"k={honey.token}", ua=SLACK, headers={"user-agent": SLACK})
    assert _grade(ev, index)[:2] == (TripType.HONEYTOKEN, Provenance.PASSIVE)
    ev = make_http_event("/docs-archive/a/b/", ua="Twitterbot/1.0", headers={"user-agent": "Twitterbot/1.0"})
    assert _grade(ev, index)[:2] == (TripType.LABYRINTH, Provenance.PASSIVE)


@pytest.mark.parametrize("ua", [CURL, PY, "Go-http-client/2.0", ""])
def test_other_clients_stay_direct(make_asset: MakeAsset, make_http_event: MakeEvent, ua: str) -> None:
    index = _index([make_asset(DeceptionKind.DECOY_PATH, DECOY)])
    ev = make_http_event(DECOY, ua=ua, headers={"user-agent": ua} if ua else {"host": "shop.example"})
    (trip,) = match_event(ev, index)
    assert trip.provenance == Provenance.DIRECT and trip.link_preview_bot is None


def test_value_in_a_client_only_header_stays_direct_whatever_the_ua(
    make_asset: MakeAsset, make_http_event: MakeEvent
) -> None:
    canary = make_asset(DeceptionKind.AI_CANARY)
    honey = make_asset(DeceptionKind.HONEYTOKEN, "/creds.txt")
    index = _index([canary, honey])
    h = {"user-agent": SLACK, "x-debug-auth": canary.token}
    assert _grade(make_http_event("/api/orders", ua=SLACK, headers=h), index) == (
        TripType.AI_CANARY_FOLLOWED,
        Provenance.DIRECT,
        True,
    )
    # a honeytoken in Authorization is a deliberate use as well (only the client sets that header)
    h = {"user-agent": SLACK, "authorization": f"Bearer {honey.token}"}
    assert _grade(make_http_event("/api/orders", ua=SLACK, headers=h), index)[:2] == (
        TripType.HONEYTOKEN,
        Provenance.DIRECT,
    )
    # one request carrying the canary header AND a decoy path: the canary trip decides, the path trip is passive
    decoy = make_asset(DeceptionKind.DECOY_PATH, DECOY)
    index = _index([canary, decoy])
    ev = make_http_event(DECOY, ua=SLACK, headers={"user-agent": SLACK, "x-debug-auth": canary.token})
    by_type = {t.trip_type: t for t in match_event(ev, index)}
    assert by_type[TripType.AI_CANARY_FOLLOWED].provenance == Provenance.DIRECT
    assert by_type[TripType.AI_CANARY_FOLLOWED].ai_followed


def test_only_what_a_pasted_url_carries_counts(make_asset: MakeAsset, make_http_event: MakeEvent) -> None:
    """A client that claims to be Slackbot and POSTs a honeytoken, or sends it in a Referer, is not a preview."""
    decoy = make_asset(DeceptionKind.DECOY_PATH, DECOY)
    honey = make_asset(DeceptionKind.HONEYTOKEN, "/creds.txt")
    index = _index([decoy, honey])
    base = {"user-agent": SLACK}
    ev = make_http_event("/api", method="POST", body=f"token={honey.token}", ua=SLACK, headers=base)
    assert _grade(ev, index)[:2] == (TripType.HONEYTOKEN, Provenance.DIRECT)
    # a foreign Referer makes it "induced" (low) as before; a same-host one stays direct. Never the new passive.
    ev = make_http_event("/api", ua=SLACK, headers={**base, "referer": f"https://x.example/?k={honey.token}"})
    assert _grade(ev, index)[1] == Provenance.INDUCED
    ev = make_http_event("/api", ua=SLACK, headers={**base, "referer": f"https://app.lab/?k={honey.token}"})
    assert _grade(ev, index)[1] == Provenance.DIRECT
    # a POST to the decoy path is not a link fetch either
    ev = make_http_event(DECOY, method="POST", ua=SLACK, headers=base)
    assert _grade(ev, index)[:2] == (TripType.DECOY_PATH, Provenance.DIRECT)
    # GET / HEAD are
    assert (
        _grade(make_http_event(DECOY, method="HEAD", ua=SLACK, headers=base), index)[1] == Provenance.PASSIVE
    )


def test_browser_signals_still_win(make_asset: MakeAsset, make_http_event: MakeEvent) -> None:
    index = _index([make_asset(DeceptionKind.DECOY_PATH, DECOY)])
    h = {"user-agent": SLACK, "sec-fetch-site": "cross-site", "sec-fetch-dest": "image"}
    assert _grade(make_http_event(DECOY, ua=SLACK, headers=h), index)[1] == Provenance.INDUCED
    # Sec-Fetch-* present but deliberate: a browser, not a preview bot -> unchanged (direct)
    h = {"user-agent": SLACK, "sec-fetch-site": "none", "sec-fetch-dest": "document"}
    assert _grade(make_http_event(DECOY, ua=SLACK, headers=h), index)[1] == Provenance.DIRECT


def test_setting_false_restores_the_old_behaviour(make_asset: MakeAsset, make_http_event: MakeEvent) -> None:
    decoy = make_asset(DeceptionKind.DECOY_PATH, DECOY)
    ev = make_http_event(DECOY, ua=SLACK, headers={"user-agent": SLACK})
    assert DeceptionSettings().link_preview_passive is True
    assert _grade(ev, _index([decoy]))[1] == Provenance.PASSIVE
    old = _index([decoy], link_preview_passive=False)
    (trip,) = match_event(ev, old)
    assert trip.provenance == Provenance.DIRECT and trip.link_preview_bot is None


# ------------------------------------------------------------------------------------------- alert, AI, triage


def test_alert_is_medium_without_ai_attribution_and_triage_proposes_nothing(
    make_asset: MakeAsset, make_http_event: MakeEvent
) -> None:
    decoy = make_asset(DeceptionKind.DECOY_PATH, DECOY)
    honey = make_asset(DeceptionKind.HONEYTOKEN, "/creds.txt")
    lab = make_asset(DeceptionKind.LABYRINTH, "/docs-archive/*")
    index = _index([decoy, honey, lab], labyrinth_enabled=True)
    det = DeceptionTripDetector()
    threshold = 0.7
    events = [
        make_http_event(DECOY, ua=SLACK, headers={"user-agent": SLACK}),
        make_http_event("/x", query=f"k={honey.token}", ua=SLACK, headers={"user-agent": SLACK}),
        make_http_event(
            "/docs-archive/" + "a/" * 12, ua=SLACK, headers={"user-agent": SLACK}
        ),  # deep: was critical
    ]
    for ev in events:
        (trip,) = match_event(ev, index)
        d = det._draft(ev, trip, threshold)
        assert d.severity == Severity.MEDIUM and str(d.category) == "deception"
        assert d.ai_score is None
        assert not any("ai_canary" in t for t in d.tags) and "ai_agent" not in d.tags, d.tags
        assert "ai_canary" not in d.entities.values()
        assert d.details["provenance"] == "passive" and d.details["link_preview_bot"] == "slackbot"
        facts = AlertFacts(d.rule_id, str(d.category), str(d.severity), d.ai_score, d.tags, d.entities)
        assert infer_actor_type([facts], ai_score=d.ai_score, ai_threshold=threshold) != ActorType.AI_AGENT
        subject = TriageSubject(
            kind="alert",
            id="a1",
            title=d.title,
            severity=d.severity,
            category=str(d.category),
            ai_score=d.ai_score,
            tags=d.tags,
            entities=d.entities,
            source_ips=[ev.source_ip or ""],
            rule_ids=[d.rule_id],
        )
        verdict = rule_based_triage(subject, [ev.id], [ev.source_ip or ""], lang="en")
        assert verdict.actor_type != ActorType.AI_AGENT
        assert verdict.recommended_actions == []  # rule triage proposes only for high+ severity
    # control: the same request from curl is the old critical verdict
    ev = make_http_event(DECOY, ua=CURL, headers={"user-agent": CURL})
    (trip,) = match_event(ev, index)
    assert det._draft(ev, trip, threshold).severity == Severity.CRITICAL


def test_sessionizer_does_not_attribute_ai_from_a_preview_decoy_trip(
    make_asset: MakeAsset, make_http_event: MakeEvent, monkeypatch: pytest.MonkeyPatch
) -> None:
    from tokiwa.deception import service

    decoy = make_asset(DeceptionKind.DECOY_PATH, DECOY)
    monkeypatch.setattr(service, "cached_index", lambda: _index([decoy]))
    tr = SessionTracker()
    http = make_http_event(DECOY, ip="198.51.100.9", ua=SLACK, headers={"user-agent": SLACK})
    dec = http.model_copy(deep=True)
    dec.kind, dec.dataset = EventKind.DECEPTION, "gate.deception"
    dec.deception = DeceptionInfo(asset_id=decoy.id, asset_kind="decoy_path")
    tr.observe_batch([http, dec])
    s = tr.get(dec.session_id or "")
    assert s is not None and s.classification != ActorType.AI_AGENT
    assert s.extras.canary_hits == 0  # only a decisive canary follow counts as an AI verdict


async def test_passive_trip_is_never_an_auto_approval_basis() -> None:
    passive = [("a1", "deception.trip", {"provenance": "passive", "link_preview_bot": "slackbot"}, [])]
    assert await _weak_deception_basis(None, None, evidence=(passive, {})) == ["a1"]
    direct = [("a2", "deception.trip", {"provenance": "direct"}, [])]
    assert await _weak_deception_basis(None, None, evidence=(direct, {})) == []


# ------------------------------------------------------------------------------------------- end to end


@pytest.fixture
def auto_approve_everything(settings, monkeypatch: pytest.MonkeyPatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("TOKIWA_RESPONSE__AUTO_APPROVE_ENABLED", "true")
    monkeypatch.setenv("TOKIWA_RESPONSE__AUTO_APPROVE_ACTIONS", json.dumps([t.value for t in ActionType]))
    reset_settings_cache()


def _gate_events(ip: str, path: str, headers: dict[str, str], decoy: DecoyRoute | None) -> list[Event]:
    ex = Exchange(
        method="GET",
        scheme="https",
        path=path,
        query="",
        raw_headers=[(k.encode(), v.encode()) for k, v in headers.items()],
        client_ip=ip,
        client_port=40000,
        server_ip="10.0.0.5",
        server_port=8080,
    )
    ex.status = 200
    if decoy is not None:
        ex.decoy = decoy
        ex.tag("gate:decoy")
    builder = EventBuilder(sensor_id="gate-1", capture_body_bytes=4096, redaction=RedactionSettings())
    return builder.build(ex)


async def test_preview_bot_trip_end_to_end_no_incident_block_even_with_auto_approve(
    auto_approve_everything: None,
    client: httpx.AsyncClient,
    admin_headers: dict[str, str],
    ingest_headers: dict[str, str],
    mock_llm: Any,
) -> None:
    # a custom decoy (not a well-known secret file: web.sensitive_file_probe would add its own alert for those)
    r = await client.post(
        "/api/v1/deception/assets",
        json={"kind": "decoy_path", "name": "staging console", "path": "/staging-console/"},
        headers=admin_headers,
    )
    assert r.status_code in (200, 201), r.text
    routes, _html = await build_gate_decoys()
    decoy = next(x for x in routes if x.path.startswith("/staging-console"))
    bot_ip, curl_ip = "198.51.100.20", "203.0.113.60"
    events = _gate_events(bot_ip, "/staging-console/", {"host": "shop.example", "user-agent": SLACK}, decoy)
    events += _gate_events(curl_ip, "/staging-console/", {"host": "shop.example", "user-agent": CURL}, decoy)
    r = await client.post(
        "/api/v1/ingest/events",
        json={"events": [e.model_dump(mode="json") for e in events]},
        headers=ingest_headers,
    )
    assert r.status_code == 200, r.text
    for _ in range(3):
        await bus.drain()

    alerts = (await client.get("/api/v1/alerts?limit=200", headers=admin_headers)).json()["items"]
    trip = {a["source_ip"]: a for a in alerts if a["rule_id"] == "deception.trip"}
    assert trip[bot_ip]["severity"] == "medium"
    assert trip[curl_ip]["severity"] == "critical"  # control: unchanged
    incidents = (await client.get("/api/v1/incidents?limit=200", headers=admin_headers)).json()["items"]
    for inc in incidents:
        if bot_ip in inc["source_ips"]:
            assert inc["actor_type"] != "ai_agent", inc
            assert Severity(inc["severity"]).rank < Severity.HIGH.rank, inc
    actions = (await client.get("/api/v1/response/actions?limit=200", headers=admin_headers)).json()["items"]
    assert not [a for a in actions if a["target"] == bot_ip], actions
    policy = await build_gate_policy()
    framed = set(policy.blocked) | set(policy.deceive) | set(policy.rate_limited) | set(policy.tarpit)
    assert bot_ip not in {n.split("/")[0] for n in framed}
    # control: the curl client is decisive -> auto-approved block
    assert any(a["target"] == curl_ip and a["action_type"] == "block_ip" for a in actions), actions
