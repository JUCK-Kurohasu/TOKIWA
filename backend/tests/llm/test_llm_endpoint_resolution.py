"""#228: a host *name* that resolves to an internal / link-local / metadata address is refused (save + before use).

Name resolution is stubbed by the autouse ``stub_dns`` fixture in conftest.py (no network).
"""

from __future__ import annotations

import time

import httpx
import pytest
from pydantic import BaseModel

from tokiwa.config import Settings
from tokiwa.llm import endpoints
from tokiwa.llm import gateway as gw
from tokiwa.llm import settings as llm_settings
from tokiwa.llm.base import LLMPurpose, LLMTier, StructuredRequest
from tokiwa.llm.endpoints import EndpointResolutionError, check_resolved_blocking
from tokiwa.llm.settings import LLM_CONFIG_KEY, LLMConfigUpdate
from tokiwa.settings_store import get_setting

URL = "https://llm.corp.example/v1"


class _Out(BaseModel):
    ok: bool = True


def _req() -> StructuredRequest:
    return StructuredRequest(
        purpose=LLMPurpose.TEST, tier=LLMTier.FAST, system="s", user="u", prompt_version="test@1"
    )


@pytest.mark.parametrize(
    ("answers", "reason"),
    [
        (["169.254.169.254"], "metadata"),
        (["169.254.10.1"], "link-local"),
        (["fe80::1"], "link-local"),
        (["::ffff:169.254.169.254"], "metadata"),
        (["fd00:ec2::254"], "metadata"),
        (["100.100.100.200"], "metadata"),
        (["0.0.0.0"], "unspecified"),
        (["127.0.0.1"], "loopback"),  # a name that is not itself a loopback spelling
        (["::1"], "loopback"),
        (["::ffff:127.0.0.1"], "loopback"),
        (["203.0.113.10", "169.254.169.254"], "metadata"),  # one bad answer among good ones is enough
    ],
)
def test_forbidden_answers_are_refused(
    stub_dns: dict[str, list[str]], answers: list[str], reason: str
) -> None:
    stub_dns["llm.corp.example"] = answers
    with pytest.raises(EndpointResolutionError) as exc:
        check_resolved_blocking(URL)
    assert reason in str(exc.value)
    # the answer itself is not echoed (the text reaches the API response)
    assert not any(a in str(exc.value) for a in answers)


@pytest.mark.parametrize("answers", [["203.0.113.10"], ["203.0.113.10", "2001:db8::1"]])
def test_public_answers_are_allowed(stub_dns: dict[str, list[str]], answers: list[str]) -> None:
    stub_dns["llm.corp.example"] = answers
    check_resolved_blocking(URL)


@pytest.mark.parametrize(
    ("answers", "reason"),
    [
        (["10.1.2.3"], "RFC 1918"),
        (["172.31.0.9"], "RFC 1918"),
        (["192.168.0.20"], "RFC 1918"),
        (["100.100.1.1"], "CGNAT"),
        (["fd12:3456::1"], "ULA"),
        (["::ffff:192.168.0.20"], "RFC 1918"),
        (["203.0.113.10", "10.1.2.3"], "RFC 1918"),  # one private answer among public ones is enough
    ],
)
def test_lan_answers_need_the_setting(
    stub_dns: dict[str, list[str]], settings: Settings, answers: list[str], reason: str
) -> None:
    """Decision 2026-12-09 (open question 4 -> C): names follow the same rule as numbers."""
    stub_dns["llm.corp.example"] = answers
    with pytest.raises(EndpointResolutionError) as exc:
        check_resolved_blocking(URL)
    assert reason in str(exc.value) and "runtime_allow_private_endpoints" in str(exc.value)
    assert not any(a in str(exc.value) for a in answers)  # the address is never echoed
    settings.llm.runtime_allow_private_endpoints = True
    check_resolved_blocking(URL)


def test_localhost_may_resolve_to_loopback(stub_dns: dict[str, list[str]]) -> None:
    stub_dns["localhost"] = ["127.0.0.1", "::1"]
    check_resolved_blocking("http://localhost:11434/v1")
    stub_dns["localhost"] = ["169.254.169.254"]  # but not to anything else forbidden
    with pytest.raises(EndpointResolutionError):
        check_resolved_blocking("http://localhost:11434/v1")


def test_numeric_hosts_are_not_resolved(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(host: str) -> list[endpoints.IPAddress]:
        raise AssertionError(f"resolved {host}")

    monkeypatch.setattr(endpoints, "_resolve", boom)
    check_resolved_blocking("https://203.0.113.10/v1")
    check_resolved_blocking("https://[2001:db8::1]/v1")
    # a numeric private host (a row saved before the rule) is refused here too, still without a lookup
    with pytest.raises(EndpointResolutionError, match="RFC 1918"):
        check_resolved_blocking("https://10.0.0.5/v1")


def test_unresolvable_name_save_vs_use(stub_dns: dict[str, list[str]]) -> None:
    stub_dns["llm.corp.example"] = ["!nxdomain"]
    with pytest.raises(EndpointResolutionError, match="does not resolve"):
        check_resolved_blocking(URL)  # saving a URL that does not resolve is a typo to report
    check_resolved_blocking(
        URL, require_resolvable=False
    )  # at use time the HTTP client reports a DNS outage itself


# --------------------------------------------------------------------------- saving


@pytest.mark.usefixtures("db")
async def test_update_refuses_a_name_that_resolves_to_metadata(
    settings: Settings, stub_dns: dict[str, list[str]]
) -> None:
    stub_dns["llm.corp.example"] = ["169.254.169.254"]
    with pytest.raises(EndpointResolutionError):
        await llm_settings.update_config(LLMConfigUpdate(openai_base_url=URL, daily_budget_usd=9.0))
    assert await get_setting(LLM_CONFIG_KEY) == {}  # nothing of the update was stored


@pytest.mark.usefixtures("db")
async def test_route_answers_422_without_the_address(
    client: httpx.AsyncClient,
    admin_headers: dict[str, str],
    stub_dns: dict[str, list[str]],
) -> None:
    stub_dns["llm.corp.example"] = ["10.0.0.1", "169.254.169.254"]
    r = await client.put("/api/v1/llm/config", json={"openai_base_url": URL}, headers=admin_headers)
    assert r.status_code == 422
    assert "resolves to" in r.json()["detail"] and "169.254" not in r.text
    stub_dns["llm.corp.example"] = ["203.0.113.10"]
    ok = await client.put("/api/v1/llm/config", json={"openai_base_url": URL}, headers=admin_headers)
    assert ok.status_code == 200, ok.text


@pytest.mark.usefixtures("db")
async def test_clearing_a_url_needs_no_lookup(settings: Settings, stub_dns: dict[str, list[str]]) -> None:
    await llm_settings.update_config(LLMConfigUpdate(openai_base_url=URL))
    stub_dns["llm.corp.example"] = ["!nxdomain"]
    gateway, changes = await llm_settings.update_config(
        LLMConfigUpdate.model_validate({"openai_base_url": None})
    )
    assert changes["openai_base_url"] == "reverted" and gateway.llm.openai_base_url is None


# --------------------------------------------------------------------------- using


class _Counter:
    def __init__(self) -> None:
        self.requests = 0

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests += 1
        return httpx.Response(500, json={"error": "stop here"})


@pytest.mark.usefixtures("db")
async def test_gateway_refuses_before_connecting_when_the_name_now_points_inside(
    settings: Settings, stub_dns: dict[str, list[str]]
) -> None:
    gateway, _ = await llm_settings.update_config(
        LLMConfigUpdate(provider="openai_compat", openai_base_url=URL)
    )
    counter = _Counter()
    gateway.provider._transport = httpx.MockTransport(counter)  # type: ignore[attr-defined]

    res = await gateway.structured(
        _req(), _Out
    )  # resolves fine: the request is attempted (and fails with the 500)
    assert counter.requests >= 1 and res.status == "error"

    # the DNS answer changed since it was saved; a new gateway (restart / settings change) checks again
    stub_dns["llm.corp.example"] = ["169.254.169.254"]
    gateway = await llm_settings.rebuild_gateway()
    counter2 = _Counter()
    gateway.provider._transport = httpx.MockTransport(counter2)  # type: ignore[attr-defined]
    res = await gateway.structured(_req(), _Out)
    assert res.status == "error" and "resolves to" in (res.error or "")
    assert counter2.requests == 0  # nothing was sent (the key stays home)
    chat, _status, err, _call = await gateway.chat(
        purpose=LLMPurpose.TEST, tier=LLMTier.FAST, system="s", messages=[], tools=[], prompt_version="t@1"
    )
    assert chat is None and err is not None and "resolves to" in err and counter2.requests == 0


@pytest.mark.usefixtures("db")
async def test_check_result_is_cached_for_a_short_time(
    settings: Settings, stub_dns: dict[str, list[str]], monkeypatch: pytest.MonkeyPatch
) -> None:
    gateway, _ = await llm_settings.update_config(
        LLMConfigUpdate(provider="openai_compat", openai_base_url=URL)
    )
    lookups: list[str] = []
    real = endpoints._resolve

    def counting(host: str) -> list[endpoints.IPAddress]:
        lookups.append(host)
        return real(host)

    monkeypatch.setattr(endpoints, "_resolve", counting)
    await gateway.ensure_endpoint_safe()
    await gateway.ensure_endpoint_safe()
    assert lookups == ["llm.corp.example"]
    # after the TTL it looks again
    assert gateway._endpoint_check is not None
    gateway._endpoint_check = (gateway._endpoint_check[0] - gw.ENDPOINT_CHECK_TTL_SECONDS - 1, None)
    await gateway.ensure_endpoint_safe()
    assert len(lookups) == 2
    assert time.monotonic() - gateway._endpoint_check[0] < 5


async def test_environment_urls_are_not_restricted(
    settings: Settings, stub_dns: dict[str, list[str]], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A URL from env / YAML is the operator's own (a compose service name, an internal gateway): no check."""
    from tokiwa.config import reset_settings_cache

    monkeypatch.setenv("TOKIWA_LLM__PROVIDER", "openai_compat")
    monkeypatch.setenv("TOKIWA_LLM__OPENAI_BASE_URL", "http://ollama:11434/v1")
    reset_settings_cache()
    stub_dns["ollama"] = ["169.254.169.254"]
    gateway = gw.LLMGateway()
    await gateway.ensure_endpoint_safe()  # no runtime endpoints -> nothing resolved, nothing raised


# --------------------------------------------------------------------------- a private URL saved before the rule


@pytest.mark.usefixtures("db")
async def test_private_url_saved_earlier_is_kept_and_refused_per_call_with_the_reason(
    settings: Settings, stub_dns: dict[str, list[str]]
) -> None:
    """Upgrade path: the row is not silently dropped at load; calls fail and say which setting to change."""
    settings.llm.runtime_allow_private_endpoints = True  # how it was saved (the old rule allowed it)
    gateway, _ = await llm_settings.update_config(
        LLMConfigUpdate(provider="openai_compat", openai_base_url="https://10.0.0.5/v1")
    )
    settings.llm.runtime_allow_private_endpoints = False  # the new default after the upgrade
    gw.set_gateway(None)
    gateway = await llm_settings.rebuild_gateway()
    assert gateway.llm.openai_base_url == "https://10.0.0.5/v1"  # kept, not replaced by the static endpoint
    calls: list[httpx.Request] = []
    gateway.provider._transport = httpx.MockTransport(
        lambda r: calls.append(r) or httpx.Response(200, json={})
    )  # type: ignore[attr-defined]
    res = await gateway.structured(_req(), _Out)
    assert res.status == "error" and "runtime_allow_private_endpoints" in (res.error or "")
    assert calls == []  # nothing was sent into the private network

    settings.llm.runtime_allow_private_endpoints = True  # the operator allows it: works again
    gw.set_gateway(None)
    gateway = await llm_settings.rebuild_gateway()
    await gateway.ensure_endpoint_safe()


@pytest.mark.usefixtures("db")
async def test_route_refuses_a_private_url_by_default(
    client: httpx.AsyncClient, admin_headers: dict[str, str]
) -> None:
    r = await client.put(
        "/api/v1/llm/config", json={"openai_base_url": "https://192.168.1.10/v1"}, headers=admin_headers
    )
    assert r.status_code == 422 and "runtime_allow_private_endpoints" in r.text
