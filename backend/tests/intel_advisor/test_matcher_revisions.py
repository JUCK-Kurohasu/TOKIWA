"""Matcher: packaging revisions in the asset's version (audit #120).

An asset's version is often the package manager's (``2.4.49-1``, ``5.3.17.RELEASE``) while advisories state the
upstream version. These tests go through the CPE path (vendor confirmed): a name-only match is penalised below
``MIN_CONFIDENCE`` and would be dropped for an unrelated reason.
"""

from __future__ import annotations

from typing import Any

import pytest

from tokiwa.intel import matcher
from tokiwa.intel.matcher import compare_versions, match_software, split_version

APACHE_SPLIT = "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"  # CVE-2021-41773 style: one version
APACHE_ANY = "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*"
NGINX = "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*"
SPRING = "cpe:2.3:a:vmware:spring_framework:*:*:*:*:*:*:*:*"
HIBERNATE = "cpe:2.3:a:hibernate:hibernate_orm:5.4.0:*:*:*:*:*:*:*"
BACKPORT_NOTE = "backported"


def sw(vendor: str, product: str, version: str, **extra: str) -> dict[str, Any]:
    return {"vendor": vendor, "product": product, "version": version, **extra}


@pytest.mark.parametrize(
    ("software", "affected", "confidence", "needle"),
    [
        # exact entry, installed version only equals its upstream part -> kept, but inconclusive
        (
            sw("apache", "http_server", "2.4.49-1"),
            {"cpe": APACHE_SPLIT},
            matcher.CONF_INCONCLUSIVE,
            "upstream part",
        ),
        # versionEndIncluding X, installed X-<revision>
        (
            sw("f5", "nginx", "1.18.0-6ubuntu14.4"),
            {"cpe": NGINX, "versionEndIncluding": "1.18.0"},
            matcher.CONF_RANGE,
            "upstream 1.18.0",
        ),
        (
            sw("vmware", "spring_framework", "5.3.17.RELEASE"),
            {"cpe": SPRING, "versionEndIncluding": "5.3.17"},
            matcher.CONF_RANGE,
            "upstream 5.3.17",
        ),
        (
            sw("hibernate", "hibernate_orm", "5.4.0.Final"),
            {"cpe": HIBERNATE},
            matcher.CONF_INCONCLUSIVE,
            "upstream part",
        ),
    ],
)
def test_issue_cases_are_matched_and_annotated(
    software: dict[str, Any], affected: dict[str, Any], confidence: float, needle: str
) -> None:
    m = match_software(software, affected)
    assert m is not None and m.method == "cpe"
    assert m.confidence == confidence
    assert needle in m.reason and "NOTE:" in m.reason


def test_distro_revision_note_mentions_backport_but_maven_does_not() -> None:
    distro = match_software(
        sw("f5", "nginx", "1.18.0-6ubuntu14.4"), {"cpe": NGINX, "versionEndIncluding": "1.18.0"}
    )
    maven = match_software(
        sw("vmware", "spring_framework", "5.3.17.RELEASE"), {"cpe": SPRING, "versionEndIncluding": "5.3.17"}
    )
    assert distro is not None and maven is not None
    assert BACKPORT_NOTE in distro.reason and "ディストリのバックポート修正の可能性あり" in distro.reason
    assert "-6ubuntu14.4" in distro.reason  # the revision is kept for display
    assert BACKPORT_NOTE not in maven.reason and ".RELEASE" in maven.reason


def test_versions_outside_the_range_are_still_excluded() -> None:
    assert match_software(sw("apache", "http_server", "2.4.51-1"), {"cpe": APACHE_SPLIT}) is None
    ended = {"cpe": NGINX, "versionEndIncluding": "1.18.0"}
    assert match_software(sw("f5", "nginx", "1.18.1-1ubuntu1"), ended) is None
    assert match_software(sw("f5", "nginx", "1.19.0"), ended) is None
    spring = {"cpe": SPRING, "versionEndIncluding": "5.3.17"}
    assert match_software(sw("vmware", "spring_framework", "5.3.18.RELEASE"), spring) is None
    # a revision on an inside version keeps matching (it already did)
    assert match_software(sw("f5", "nginx", "1.17.9-1"), ended) is not None


def test_upstream_part_decides_an_exclusive_lower_bound() -> None:
    affected = {"cpe": NGINX, "versionStartExcluding": "1.18.0", "versionEndExcluding": "1.20.0"}
    assert match_software(sw("f5", "nginx", "1.18.0-2"), affected) is None  # upstream 1.18.0 is not > 1.18.0
    assert match_software(sw("f5", "nginx", "1.19.1-2"), affected) is not None


def test_epoch_and_rpm_release_are_split() -> None:
    affected = {"cpe": NGINX, "versionEndExcluding": "1.20.0"}
    assert match_software(sw("f5", "nginx", "1:1.19.5-1"), affected) is not None
    assert match_software(sw("f5", "nginx", "1:1.20.0-1"), affected) is None
    rpm = match_software(
        sw("apache", "http_server", "2.4.57-5.el9"), {"cpe": APACHE_ANY, "versionEndIncluding": "2.4.57"}
    )
    assert rpm is not None and "-5.el9" in rpm.reason


@pytest.mark.parametrize(
    ("value", "upstream", "revision"),
    [
        ("2.4.49-1", "2.4.49", "-1"),
        ("1.18.0-6ubuntu14.4", "1.18.0", "-6ubuntu14.4"),
        ("2.4.57-5.el9", "2.4.57", "-5.el9"),
        ("1.2-1+deb11u1", "1.2", "-1+deb11u1"),
        ("1:2.3-1", "2.3", "epoch 1, -1"),
        ("1.2.3+build5", "1.2.3", "+build5"),
        ("2.4.58+dfsg-1", "2.4.58", "+dfsg-1"),
        ("5.3.17.RELEASE", "5.3.17", ".RELEASE"),
        ("5.4.0.Final", "5.4.0", ".Final"),
        ("2.0.GA", "2.0", ".GA"),
        ("1.0~rc1-1", "1.0~rc1", "-1"),
    ],
)
def test_split_version_removes_packaging_revisions(value: str, upstream: str, revision: str) -> None:
    sp = split_version(value)
    assert (sp.upstream, sp.revision) == (upstream, revision) and sp.normalized and sp.original == value


@pytest.mark.parametrize(
    "value",
    [
        "1.0.0-rc1",
        "2.0-beta",
        "1.0-alpha.1",
        "3.0.0-SNAPSHOT",
        "5.0.0-M1",
        "1.0~rc1",
        "8.0p1",
        "1.1.1w",
        "2024-01-15",  # a date, not a revision
        "5.15.0-91-generic",  # kernel ABI string
        "2.4.49",
        "custom-build",
        "",
    ],
)
def test_pre_releases_and_other_forms_are_not_split(value: str) -> None:
    sp = split_version(value)
    assert not sp.normalized and sp.upstream == value


def test_pre_release_comparison_is_unchanged() -> None:
    assert compare_versions("1.0.0-rc1", "1.0.0") == -1
    assert compare_versions("2.0-beta", "2.0") == -1
    assert compare_versions("2.4.58-1ubuntu1", "2.4.58") == 1  # the raw comparator is untouched
    # a pre-release of the fixed version is still "below the fix" and is matched without any revision note
    m = match_software(sw("f5", "nginx", "1.20.0-rc1"), {"cpe": NGINX, "versionEndExcluding": "1.20.0"})
    assert m is not None and m.confidence == matcher.CONF_RANGE and "NOTE:" not in m.reason
    # ... and a pre-release is not "the exact version"
    for pre in ("2.4.49-rc1", "2.4.49~rc1", "2.4.49-beta"):
        assert match_software(sw("apache", "http_server", pre), {"cpe": APACHE_SPLIT}) is None


def test_exact_equal_to_the_full_version_is_still_exact() -> None:
    listed = {"cpe": APACHE_SPLIT, "versions": ["2.4.49", "2.4.49-1"]}
    m = match_software(sw("apache", "http_server", "2.4.49-1"), listed)
    assert m is not None and m.confidence == matcher.CONF_EXACT and "NOTE:" not in m.reason


def test_unrecognised_suffix_on_an_exact_entry_is_inconclusive_not_dropped() -> None:
    cases = {"2.4.49-custom": True, "2.4.49_1": True, "2.4.49.1": False, "2.4.490": False, "2.4.49a": False}
    for version, kept in cases.items():
        m = match_software(sw("apache", "http_server", version), {"cpe": APACHE_SPLIT})
        assert (m is not None) is kept, version
        if m is not None:
            assert m.confidence == matcher.CONF_INCONCLUSIVE


def test_fixed_distro_package_is_not_reported_as_vulnerable() -> None:
    """Distro advisories state the fix as ``2.4.52-1ubuntu4.3``: compare as written, do not strip the installed one."""
    affected = {"cpe": APACHE_ANY, "versionEndExcluding": "2.4.52-1ubuntu4.3"}
    assert match_software(sw("apache", "http_server", "2.4.52-1ubuntu4.3"), affected) is None
    assert match_software(sw("apache", "http_server", "2.4.52-1ubuntu4.4"), affected) is None
    older = match_software(sw("apache", "http_server", "2.4.52-1ubuntu4.2"), affected)
    assert older is not None and "NOTE:" not in older.reason
    # an exact entry with a revision is compared as written too
    listed = {"cpe": NGINX, "versions": ["7.1.0-57"]}
    assert match_software(sw("f5", "nginx", "7.1.0-58"), listed) is None


def test_semver_and_pypi_ecosystems_are_never_split() -> None:
    for eco in ("npm", "Go", "crates.io", "PyPI", "NuGet"):
        assert not split_version("1.0.0-1", eco).normalized
        affected = {"product": "lib", "ecosystem": eco, "version": "1.0.0"}
        assert match_software({"product": "lib", "ecosystem": eco, "version": "1.0.0-1"}, affected) is None
        assert (
            match_software({"product": "lib", "ecosystem": eco, "version": "1.0.0-custom"}, affected) is None
        )
    assert split_version("1.0.0-1", "Debian").normalized
    assert split_version("1.0.0-1").normalized


def test_spec_evaluate_reports_the_upstream_only_case() -> None:
    spec = matcher.version_spec({"version": "2.4.49"})
    assert spec.evaluate("2.4.49") == (True, "exact")
    assert spec.evaluate("2.4.49-1") == (None, "exact_upstream")
    assert spec.evaluate("2.4.50") == (False, "outside")
    assert spec.split_for("2.4.49-1") is not None and spec.split_for("2.4.49") is None
