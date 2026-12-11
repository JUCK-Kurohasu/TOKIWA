"""``deception.html_injection_exclude_paths``: validation and delivery to the Gate (#223, part 2)."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from tokiwa.config import DeceptionSettings, Settings, reset_settings_cache
from tokiwa.respond.policy import build_gate_policy, policy_version


def test_default_is_empty() -> None:
    assert DeceptionSettings().html_injection_exclude_paths == []


def test_valid_entries_are_kept_trimmed_and_deduplicated() -> None:
    s = DeceptionSettings(html_injection_exclude_paths=["/docs/", " /feed ", "/docs/", "/a/b.html"])
    assert s.html_injection_exclude_paths == ["/docs/", "/feed", "/a/b.html"]


@pytest.mark.parametrize(
    "entry",
    [
        "docs",
        "",
        "  ",
        "/",
        "//",
        "/a*",
        "/*",
        "/a?x=1",
        "/a#frag",
        "/a b",
        "/a\tb",
        "/a\nb",
        "/a\x00b",
        "/" + "x" * 600,
    ],
)
def test_invalid_entries_are_refused(entry: str) -> None:
    with pytest.raises(ValidationError):
        DeceptionSettings(html_injection_exclude_paths=[entry])


def test_too_many_entries_are_refused() -> None:
    with pytest.raises(ValidationError):
        DeceptionSettings(html_injection_exclude_paths=[f"/p{i}/" for i in range(201)])


def test_env_json_list(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TOKIWA_DECEPTION__HTML_INJECTION_EXCLUDE_PATHS", '["/docs/", "/feed"]')
    assert Settings().deception.html_injection_exclude_paths == ["/docs/", "/feed"]


def test_env_with_a_bad_entry_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TOKIWA_DECEPTION__HTML_INJECTION_EXCLUDE_PATHS", '["docs"]')
    with pytest.raises(ValidationError):
        Settings()


def test_version_changes_with_the_list_and_is_unchanged_when_empty() -> None:
    args = ([], {}, {}, [], [], "<i>x</i>")
    base = policy_version(*args)
    assert (
        policy_version(*args, html_injection_exclude_paths=[]) == base
    )  # existing deployments keep their hash
    one = policy_version(*args, html_injection_exclude_paths=["/docs/"])
    two = policy_version(*args, html_injection_exclude_paths=["/docs/", "/feed"])
    assert len({base, one, two}) == 3


@pytest.mark.usefixtures("db")
async def test_server_sends_the_list_only_with_an_injection(
    monkeypatch: pytest.MonkeyPatch,
    settings,  # type: ignore[no-untyped-def]
) -> None:
    from tokiwa.deception import service

    await service.seed_defaults()
    service.invalidate()
    plain = await build_gate_policy()
    assert plain.html_injection and plain.html_injection_exclude_paths == []

    monkeypatch.setenv("TOKIWA_DECEPTION__HTML_INJECTION_EXCLUDE_PATHS", '["/docs/", "/feed", "/docs/"]')
    reset_settings_cache()
    service.invalidate()
    excluded = await build_gate_policy()
    assert excluded.html_injection_exclude_paths == ["/docs/", "/feed"]
    assert excluded.version != plain.version  # a changed list reaches running gates

    monkeypatch.setenv("TOKIWA_DECEPTION__HTML_INJECTION", "false")
    reset_settings_cache()
    service.invalidate()
    off = await build_gate_policy()
    assert off.html_injection is None and off.html_injection_exclude_paths == []  # nothing to exclude from
