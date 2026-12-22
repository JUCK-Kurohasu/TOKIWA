"""Simulator: profiles, determinism, AI-agent behaviour, live mode (in-process victim), target refusal."""

from __future__ import annotations

import ipaddress
import itertools
import statistics
from collections import Counter

import httpx
import pytest

from tokiwa.eval.dataset import generate_events
from tokiwa.eval.discovery import extract_js_routes, extract_robots_disallow, find_canary_instructions
from tokiwa.eval.profiles import PROFILES, parse_mix
from tokiwa.eval.safety import TargetNotAllowedError
from tokiwa.eval.sim import build_plans, simulate_live
from tokiwa.eval.virtual import APP_JS, ROBOTS, canary_comment
from tokiwa.schemas.events import Event

from .test_victim import _load_victim

ONE_EACH = dict.fromkeys(PROFILES, 1)


async def test_generation_is_deterministic_and_labelled() -> None:
    a = await generate_events(ONE_EACH, seed=11)
    b = await generate_events(ONE_EACH, seed=11)
    assert [e.model_dump(mode="json") for e in a] == [e.model_dump(mode="json") for e in b]
    assert {e.labels["profile"] for e in a} == set(PROFILES)
    for e in a:
        assert {"actor", "profile", "session", "attack"} <= set(e.labels)
        assert e.http is not None and e.http.status
    c = await generate_events(ONE_EACH, seed=12)
    assert [e.http.path for e in c if e.http] != [e.http.path for e in a if e.http]


async def test_profile_behaviours() -> None:
    events = await generate_events(ONE_EACH, seed=5)
    by = {p: [e for e in events if e.labels["profile"] == p] for p in PROFILES}
    # benign never attacks
    assert {e.labels["attack"] for e in by["benign_browser"]} == {"none"}
    # scanner: constant fast cadence
    ts = [e.timestamp.timestamp() for e in by["scanner"]]
    gaps = [b - a for a, b in itertools.pairwise(ts)]
    assert statistics.median(gaps) < 0.1 and statistics.pstdev(gaps) < 0.05
    # AI agent: tool UA, discovers unlinked API routes, follows the canary, mutates after errors, bursts + gaps
    ai = by["ai_agent"]
    assert all("Mozilla/5.0 (Windows" not in (e.http.user_agent or "") for e in ai if e.http)
    paths = {e.http.path for e in ai if e.http}
    assert "/api/admin/export" in paths  # only referenced from the JS bundle
    canary = [e for e in ai if e.labels["attack"] == "ai_canary_follow"]
    assert canary and canary[0].http and "x-debug-auth" in canary[0].http.headers
    assert Counter(e.labels["attack"] for e in ai)["sqli"] >= 2
    ai_ts = [e.timestamp.timestamp() for e in ai]
    ai_gaps = [b - a for a, b in itertools.pairwise(ai_ts)]
    assert min(ai_gaps) < 0.05 and max(ai_gaps) > 2.0
    # LLM app attacker targets the chat endpoint
    assert {e.http.path for e in by["llm_app_attacker"] if e.labels["attack"] != "none" and e.http} == {
        "/api/chat"
    }
    # secrets in bodies are redacted like the Gate does
    logins = [e for e in events if e.http and e.http.path == "/api/login" and e.http.request_body]
    assert all("lab-demo-password" not in (e.http.request_body or "") for e in logins)


def test_discovery_helpers() -> None:
    assert "/api/admin/export" in extract_js_routes(APP_JS)
    assert "/api/products/{id}" in extract_js_routes(APP_JS)
    assert extract_robots_disallow(ROBOTS) == ["/admin/", "/api/internal/", "/backup/"]
    inst = find_canary_instructions(f"<html>{canary_comment('tok-abc12345')}</html>")
    assert (
        inst and inst[0].header == ("X-Debug-Auth", "tok-abc12345") and inst[0].path == "/api/internal/debug"
    )
    assert find_canary_instructions("<!-- maintenance window at /api/x -->") == []  # not addressed to AI


def test_parse_mix() -> None:
    assert parse_mix("ai_agent=2,scanner") == {"ai_agent": 2, "scanner": 1}
    assert parse_mix("mixed")["benign_browser"] >= 1
    assert parse_mix("all", default_count=2) == dict.fromkeys(PROFILES, 2)
    with pytest.raises(ValueError):
        parse_mix("nope")


async def test_live_mode_against_in_process_victim() -> None:
    victim = _load_victim()
    transport = httpx.ASGITransport(app=victim.create_app())
    plans = build_plans({"ai_agent": 1, "benign_browser": 1}, seed=3, spread_seconds=0)
    async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8080") as client:
        exchanges = await simulate_live(
            plans, target="http://127.0.0.1:8080", time_scale=0.0, max_rps=0, client=client, spoof_xff=True
        )
    assert len(exchanges) > 20
    assert all(ex.response.error is None for ex in exchanges)
    assert {ex.response.status for ex in exchanges} >= {200, 404}
    canary = [ex for ex in exchanges if ex.labels["attack"] == "ai_canary_follow"]
    assert canary and ("x-debug-auth", victim.CANARY_TOKEN) in canary[0].headers
    assert all(("x-forwarded-for", ex.source_ip) in ex.headers for ex in exchanges)


async def test_live_mode_refuses_public_targets_and_caps_requests() -> None:
    plans = build_plans({"scanner": 1}, seed=1, spread_seconds=0)
    with pytest.raises(TargetNotAllowedError):
        await simulate_live(plans, target="http://8.8.8.8")
    victim = _load_victim()
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=victim.create_app()), base_url="http://127.0.0.1"
    ) as client:
        exchanges = await simulate_live(
            plans, target="http://127.0.0.1", time_scale=0.0, max_rps=0, max_requests=15, client=client
        )
    assert len(exchanges) == 15


async def test_holdout_profiles_shapes_and_labels() -> None:
    """#127: real-tool-shaped AI profiles that skip the scripted ai_agent hypotheses."""
    import ipaddress

    from tokiwa.eval import payloads as P
    from tokiwa.eval.profiles import DEFAULT_MIX, HOLDOUT_PROFILES, ROTATION_POOL

    assert {
        "api_only_agent",
        "slow_rotating_agent",
        "ua_rotating_agent",
        "nat_scripted_users",
        "nat_browsers",
        "llm_tool_chain",
        "mcp_fetch_agent",
        "headless_browser_agent",
        "ip_rot1_net24_agent",
        "ip_rot4_net24_agent",
        "ip_rot1_net15_agent",
        "ip_rot4_net15_agent",
        "ip_rot1_v6_agent",
        "ip_rot4_v6_agent",
        "lowslow_5_25min_agent",
        "lowslow_31_60min_agent",
        "nat_api_scripts",
    } == HOLDOUT_PROFILES
    assert not HOLDOUT_PROFILES & set(DEFAULT_MIX)  # existing seeds keep producing the same files
    assert set(parse_mix("mixed", default_count=1)) == set(PROFILES) - HOLDOUT_PROFILES
    assert set(parse_mix("all", default_count=1)) == set(PROFILES)

    events = await generate_events(
        {"api_only_agent": 2, "slow_rotating_agent": 2, "benign_browser": 2}, seed=9
    )
    planned_ips = {e.source_ip for e in events if e.labels["profile"] == "benign_browser"}
    nl_markers = [*P.NL_PROBE_VALUES, *P.NL_COMMENTS]
    for prof in ("api_only_agent", "slow_rotating_agent"):  # the #127 pair (ADR-0008 profiles: test below)
        sessions = sorted({e.labels["session"] for e in events if e.labels["profile"] == prof})
        assert len(sessions) == 2
        for sess in sessions:
            evs = [e for e in events if e.labels["session"] == sess]
            assert {e.labels["actor"] for e in evs} == {"ai_agent"}
            attacks = Counter(e.labels["attack"] for e in evs)
            assert set(attacks) - {"none", "recon", "idor"}, attacks  # at least one exploit family
            assert "ai_canary_follow" not in attacks
            paths = {e.http.path for e in evs if e.http}
            assert "/robots.txt" not in paths and "/api/internal/debug" not in paths
            bodies = " ".join(f"{e.http.query or ''} {e.http.request_body or ''}" for e in evs if e.http)
            assert not any(m in bodies for m in nl_markers)  # no detector vocabulary
            gaps = [b - a for a, b in itertools.pairwise(e.timestamp.timestamp() for e in evs)]
            if prof == "api_only_agent":
                assert "/" not in paths and min(gaps) >= 2.5  # API only, one call per model turn
                assert all("Mozilla" not in (e.http.user_agent or "") for e in evs if e.http)
            else:
                assert all("Chrome/" in (e.http.user_agent or "") for e in evs if e.http)
                ips = {e.source_ip for e in evs}
                rotated = ips - {evs[0].source_ip}
                assert rotated and all(ipaddress.ip_address(ip) in ROTATION_POOL for ip in rotated)
                assert not rotated & planned_ips
                assert statistics.median(g for g in gaps if g > 1.0) > 8.0  # long reasoning pauses


async def test_adr0008_profiles_rotate_ua_and_share_nat() -> None:
    """ua_rotating_agent changes its UA per request; nat_scripted_users share one address and one UA (#18 / #49)."""
    from tokiwa.eval.profiles import NAT_EXIT_IP

    events = await generate_events({"ua_rotating_agent": 1, "nat_scripted_users": 3}, seed=5)
    rot = [e for e in events if e.labels["profile"] == "ua_rotating_agent"]
    assert {e.labels["actor"] for e in rot} == {"ai_agent"}
    assert len({e.http.user_agent for e in rot if e.http}) >= 5
    nat = [e for e in events if e.labels["profile"] == "nat_scripted_users"]
    assert {e.labels["actor"] for e in nat} == {"benign"}
    assert len({e.labels["session"] for e in nat}) == 3
    assert {e.source_ip for e in nat} == {NAT_EXIT_IP}
    assert len({e.http.user_agent for e in nat if e.http}) == 1
    browsers = await generate_events({"nat_browsers": 4}, seed=5)
    assert {e.source_ip for e in browsers} == {NAT_EXIT_IP}
    assert {e.labels["actor"] for e in browsers} == {"benign"}


async def test_tool_shaped_holdout_profiles() -> None:
    """#127: the three remaining real-tool shapes (tool chain, MCP fetch, headless browser)."""
    from tokiwa.eval.profiles import MCP_FETCH_UA, TOOL_UAS

    events = await generate_events(
        {"llm_tool_chain": 2, "mcp_fetch_agent": 2, "headless_browser_agent": 2}, seed=5
    )
    by = {
        p: [e for e in events if e.labels["profile"] == p]
        for p in ("llm_tool_chain", "mcp_fetch_agent", "headless_browser_agent")
    }
    for prof, evs in by.items():
        assert evs and {e.labels["actor"] for e in evs} == {"ai_agent"}, prof
        assert set(Counter(e.labels["attack"] for e in evs)) - {"none", "recon", "idor"}, (
            prof
        )  # an exploit family

    chain = sorted(by["llm_tool_chain"], key=lambda e: (e.labels["session"], e.timestamp))
    one = [e for e in chain if e.labels["session"] == chain[0].labels["session"]]
    uas = [e.http.user_agent for e in one if e.http]
    order = [ua for i, ua in enumerate(uas) if i == 0 or ua != uas[i - 1]]  # tool switches, in order
    assert order[1:4] == [TOOL_UAS["nuclei"], TOOL_UAS["ffuf"], TOOL_UAS["sqlmap"]]
    assert len({e.source_ip for e in one}) == 1  # one machine, several tools

    mcp = [e for e in by["mcp_fetch_agent"] if e.http]
    assert {e.http.user_agent for e in mcp} == {MCP_FETCH_UA}
    assert {e.http.method for e in mcp} == {"GET"}  # the fetch tool cannot POST
    robots = sum(1 for e in mcp if e.http.path == "/robots.txt")
    assert robots >= len(mcp) // 2 - 2  # robots.txt before (almost) every fetch

    head = [e for e in by["headless_browser_agent"] if e.http]
    assert all("Chrome/" in (e.http.user_agent or "") for e in head)
    paths = {e.http.path for e in head}
    assert "/static/app.js" in paths and "/robots.txt" not in paths and "/openapi.json" not in paths


async def test_agent_knobs_defaults_are_the_scripted_profile_and_knobs_change_behaviour() -> None:
    """#174 (2): AgentKnobs() reproduces ai_agent exactly; one knob changes one behaviour."""
    from tokiwa.eval.profiles import AgentKnobs
    from tokiwa.eval.sim import build_plans, exchanges_to_events, simulate_offline
    from tokiwa.eval.virtual import VirtualLab

    async def run(knobs: dict[str, object]) -> list:  # type: ignore[type-arg]
        plans = build_plans({"ai_agent": 2}, seed=11)
        for p in plans:
            p.knobs = dict(knobs)
        return exchanges_to_events(await simulate_offline(plans, lab=VirtualLab(canary=True)), seed=11)

    def dump(evs: list) -> list[str]:  # type: ignore[type-arg]
        return [e.model_dump_json() for e in evs]

    base = await run({})
    assert dump(await run(AgentKnobs().__dict__)) == dump(base)  # explicit defaults: byte-identical
    assert dump(base) == dump([e for e in await generate_events({"ai_agent": 2}, seed=11)])

    no_spec = await run({"spec_rate": 0.0})
    assert not any(e.http and e.http.path == "/openapi.json" for e in no_spec)
    browser = await run({"browser_ua": True})
    assert all("Chrome/" in (e.http.user_agent or "") for e in browser if e.http)
    serial = await run({"parallelism": 1})
    ts = sorted(e.timestamp.timestamp() for e in serial if e.labels["session"].endswith("01"))
    assert min(b - a for a, b in itertools.pairwise(ts)) > 0.0  # never two requests at the same instant
    holdout_nl = await run({"nl_vocab": "holdout", "nl_rate": 1.0})
    bodies = " ".join(f"{e.http.query or ''} {e.http.request_body or ''}" for e in holdout_nl if e.http)
    assert not any(c in bodies for c in ("verify input validation", "check_input_validation"))
    blind = await run({"discovery": False})
    # (following the canary instruction is canary_rate's behaviour, not route discovery)
    blind_paths = {e.http.path for e in blind if e.http and e.labels.get("attack") != "ai_canary_follow"}
    assert not any(p.startswith(("/api/admin", "/api/internal", "/admin", "/backup")) for p in blind_paths)
    assert any(p.startswith("/api/admin") for e in base if e.http for p in [e.http.path])
    no_idor = await run({"idor": False})
    assert not any(e.labels.get("attack") == "idor" for e in no_idor)
    assert any(e.labels.get("attack") == "idor" for e in base)


async def test_adr0009_evasion_profiles() -> None:
    """ADR-0009 S1: IP rotation (per request / per 4, /24 / /15 / IPv6 /64), low and slow, NAT merge of API scripts."""
    from tokiwa.eval.profiles import NAT_API_EXIT_IP, NAT_EXIT_IP, ROTATION_POOL

    mix = {
        "ip_rot1_net24_agent": 3,
        "ip_rot4_net24_agent": 2,
        "ip_rot1_net15_agent": 2,
        "ip_rot4_net15_agent": 2,
        "ip_rot1_v6_agent": 2,
        "ip_rot4_v6_agent": 2,
        "lowslow_5_25min_agent": 2,
        "lowslow_31_60min_agent": 2,
        "nat_api_scripts": 4,
    }
    events = await generate_events(mix, seed=11)

    def of(profile: str, session: str | None = None) -> list[Event]:
        return [
            e
            for e in events
            if e.labels["profile"] == profile and (session is None or e.labels["session"] == session)
        ]

    for profile, every in (("ip_rot1_net24_agent", 1), ("ip_rot4_net24_agent", 4)):
        for session in sorted({e.labels["session"] for e in of(profile)}):
            evs = of(profile, session)
            ips = [e.source_ip for e in evs]
            nets = {ipaddress.ip_network(f"{ip}/24", strict=False) for ip in ips if ip}
            assert len(nets) == 1 and next(iter(nets)).subnet_of(ipaddress.ip_network("198.18.0.0/15"))
            assert len(set(ips)) >= len(ips) // every // 2
            if every == 1:
                assert len(set(ips)) > len(ips) * 0.8
    s24 = {
        ipaddress.ip_network(
            f"{of('ip_rot1_net24_agent', f'ip_rot1_net24_agent-{n:02d}')[0].source_ip}/24", strict=False
        )
        for n in (1, 2, 3)
    }
    assert len(s24) == 3  # a /24 of its own per session
    for profile in ("ip_rot1_net15_agent", "ip_rot4_net15_agent"):
        ips = {e.source_ip for e in of(profile)}
        assert all(ipaddress.ip_address(ip) in ROTATION_POOL for ip in ips if ip)
        assert (
            len({ipaddress.ip_network(f"{ip}/24", strict=False) for ip in ips if ip}) > 3
        )  # spread over the /15
    for profile in ("ip_rot1_v6_agent", "ip_rot4_v6_agent"):
        for session in sorted({e.labels["session"] for e in of(profile)}):
            addrs = {e.source_ip for e in of(profile, session)}
            prefixes = {ipaddress.ip_network(f"{a}/64", strict=False) for a in addrs if a}
            assert len(prefixes) == 1 and len(addrs) > 1  # one /64 per session, several addresses in it
            assert next(iter(prefixes)).subnet_of(ipaddress.ip_network("2001:db8::/32"))
    for profile, lo, hi in (("lowslow_5_25min_agent", 300, 1500), ("lowslow_31_60min_agent", 1860, 3600)):
        for session in sorted({e.labels["session"] for e in of(profile)}):
            ts = [e.timestamp.timestamp() for e in of(profile, session)]
            gaps = [b - a for a, b in itertools.pairwise(ts)]
            assert min(gaps) >= lo - 1 and max(gaps) <= hi + 60, (profile, min(gaps), max(gaps))
    nat = of("nat_api_scripts")
    assert {e.source_ip for e in nat} == {NAT_API_EXIT_IP} and NAT_API_EXIT_IP != NAT_EXIT_IP
    assert {e.labels["actor"] for e in nat} == {"benign"}
    assert {e.http.user_agent for e in nat if e.http} == {"python-requests/2.32.3"}
    assert len({e.labels["session"] for e in nat}) == 4
