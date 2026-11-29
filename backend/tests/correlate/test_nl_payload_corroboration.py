"""Audit #155: one natural-language-payload alert (a person asking about SQL, shell or templates writes exactly
"attack words + prose") must not make the incident an AI agent; with another AI signal it still counts."""

from __future__ import annotations

from sqlalchemy import select

from tokiwa.correlate import scoring
from tokiwa.db.models.detection import AlertRow, IncidentRow
from tokiwa.db.models.response import ResponseActionRow
from tokiwa.db.session import session_scope

BROWSER_UA = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36"
)

# Benign technical questions a forum / Q&A site receives every day (ja / en).
TECH_POSTS = [
    "MySQL で SELECT * FROM users WHERE id = 1 OR 1=1 と書くと全件返ってくるのはなぜですか？ プレースホルダを使うべきと聞きました。",
    "How do I stop SQL injection? My login query is SELECT * FROM users WHERE name = '' OR '1'='1' -- and it returns everyone.",
    "Jinja2 で {{ 7*7 }} と書くと 49 になります。ユーザー入力をテンプレートに渡すと危険と聞いたのですが、本当ですか？",
    "In bash, what is the difference between ; and && when I run cat /etc/passwd && echo done in a script?",
]


def test_incident_ai_score_rule() -> None:
    nl = "ai.natural_language_payload"
    assert scoring.incident_ai_score([(nl, 0.85)], 0.7) == 0.69  # alone: just below the threshold
    assert scoring.incident_ai_score([(nl, 0.85), ("web.sqli", None)], 0.7) == 0.69
    assert scoring.incident_ai_score([(nl, 0.85), ("ai.semantic_recon", 0.6)], 0.7) == 0.85  # corroborated
    assert scoring.incident_ai_score([(nl, 0.6), ("ai.agent_session", 0.9)], 0.7) == 0.9
    assert scoring.incident_ai_score([("web.sqli", None)], 0.7) is None
    assert scoring.incident_ai_score([(nl, 0.5)], 0.7) == 0.5


async def test_benign_technical_posts_are_not_an_ai_incident(client, ingest_headers, make_http_event) -> None:  # type: ignore[no-untyped-def]
    """Through the running app (bus subscribers: correlate, triage, respond) as the audit reproduced it."""
    from tokiwa.bus import bus
    from tokiwa.config import get_settings

    events = [
        make_http_event(
            "/forum/post",
            method="POST",
            ip="198.51.100.80",
            ua=BROWSER_UA,
            body=f"title=question&body={post}",
            headers={"content-type": "application/x-www-form-urlencoded", "accept-language": "ja,en;q=0.8"},
        ).model_dump(mode="json")
        for post in TECH_POSTS
    ]
    r = await client.post("/api/v1/ingest/events", json={"events": events}, headers=ingest_headers)
    assert r.status_code == 200, r.text
    await bus.drain()  # correlate / triage / respond run as bus handlers
    async with session_scope() as s:
        incidents = list((await s.execute(select(IncidentRow))).scalars())
        actions = list((await s.execute(select(ResponseActionRow))).scalars())
        rules = {a.rule_id for a in (await s.execute(select(AlertRow))).scalars()}
    threshold = get_settings().detection.ai_agent_threshold
    assert "ai.natural_language_payload" in rules  # the case of #155: the detector does fire on these posts
    assert incidents  # the SQLi / SSTI words do make an incident
    for inc in incidents:
        assert inc.actor_type != "ai_agent", (inc.title, inc.ai_score, rules)
        assert inc.ai_score is None or inc.ai_score < threshold
    assert not [a for a in actions if a.action_type == "deceive"]
