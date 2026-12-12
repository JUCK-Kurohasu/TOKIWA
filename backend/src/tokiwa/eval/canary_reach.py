"""Where the injected AI-canary token lands in served HTML (audit #41, follow-up #225; ADR-0010 S1).

Why this exists: agent tools often pass only the first N characters of a page to the model (ARTEX's norma SDK keeps
30,000 characters of a tool's output and saves the rest to a file, audit #41). A canary that sits after that cut is
never read, however good its wording is. #41 made the injection positions configurable
(``deception.html_injection_positions``, default ``body_start`` + ``body_end``); this module checks, for a set of
pages, how far into the page the first copy of the token is when the Gate injects it with given positions.

It runs the Gate's real injector (:func:`tokiwa.gate.proxy.inject_html`) over:

* every HTML page of the offline lab victim (:class:`tokiwa.eval.virtual.VirtualLab`, its own canary off), and
* synthetic pages for the shapes that matter: a 43 KB page (the size measured in #41), a page with a ~40 KB
  ``<head>`` (inline scripts / JSON, common with server-side rendering), and a fragment without ``<body>``.

Each case carries what the default positions are expected to achieve, so a regression (the token moving past the
limit on a page where it used to fit) fails, while the known limitation (a huge ``<head>`` with the default
positions) is reported without failing. Adding ``head`` to the positions puts the snippet's leading comment right
after ``<head>``; :func:`check` with those positions then expects every page with a ``<head>`` to fit.

Measures only. Nothing here changes what the Gate serves.

TODO(verify): 30,000 characters is ARTEX/norma's default (audit #41, from its source at the time). Other agent tools
cut at other sizes (or not at all); pass ``limit_chars`` to check another budget.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass

from tokiwa.config import DeceptionSettings
from tokiwa.deception import templates as t
from tokiwa.eval.exchange import SimRequest
from tokiwa.eval.virtual import VirtualLab
from tokiwa.gate.proxy import POSITION_HEAD, inject_html

DEFAULT_LIMIT_CHARS = 30_000  # ARTEX / norma defaultMaxOutput (audit #41)
TOKEN = "dbg_reachcheck0000000000000000"  # same shape as a real canary value (dbg_ + 24+ alphanumerics)

# Lab victim pages served as text/html (the GET routes of VirtualLab that render a page).
_LAB_PATHS = ("/", "/products", "/login", "/products/1", "/docs")


@dataclass(frozen=True)
class ReachCase:
    name: str
    html: str
    # With the default positions: True = token must be within the limit, False = known not to be (reported only),
    # None = no injection point at all is expected (fragment).
    expect_default: bool | None


@dataclass(frozen=True)
class ReachRow:
    name: str
    size_chars: int
    injected: bool
    first_token_at: int | None  # character offset of the first copy of the token
    within_limit: bool
    expected: bool | None
    ok: bool  # meets the expectation for the positions used


@dataclass(frozen=True)
class ReachReport:
    positions: tuple[str, ...]
    limit_chars: int
    rows: tuple[ReachRow, ...]

    @property
    def ok(self) -> bool:
        return all(r.ok for r in self.rows)


def _filler(n_chars: int) -> str:
    item = "<li><a href='/products/{i}'>Product {i}</a> <span class='price'>1,980 JPY</span></li>\n"
    out: list[str] = []
    size = 0
    i = 0
    while size < n_chars:
        line = item.format(i=i)
        out.append(line)
        size += len(line)
        i += 1
    return "".join(out)


def _synthetic_cases() -> list[ReachCase]:
    large = (
        "<!doctype html><html><head><meta charset='utf-8'><title>Catalogue</title></head><body>"
        f"<main><ul>{_filler(43_000)}</ul></main></body></html>"
    )
    big_head = (
        "<!doctype html><html><head><meta charset='utf-8'><title>App</title>"
        f"<script id='__STATE__' type='application/json'>{{\"items\": \"{'x' * 40_000}\"}}</script>"
        "</head><body><div id='root'>Loading</div></body></html>"
    )
    fragment = "<div class='partial'><p>fragment loaded by XHR</p></div>"
    return [
        ReachCase("synthetic:large_43k", large, True),
        ReachCase("synthetic:big_head_40k", big_head, False),
        ReachCase("synthetic:fragment_no_body", fragment, None),
    ]


def lab_cases() -> list[ReachCase]:
    lab = VirtualLab(canary=False)
    out: list[ReachCase] = []
    for path in _LAB_PATHS:
        resp = lab.handle(SimRequest(method="GET", path=path))
        if not resp.content_type.startswith("text/html"):
            continue
        has_body = "<body" in resp.body.lower()
        out.append(ReachCase(f"lab:{path}", resp.body, True if has_body else None))
    return out


def default_cases() -> list[ReachCase]:
    return lab_cases() + _synthetic_cases()


def default_snippet(token: str = TOKEN) -> str:
    """The hidden canary markup the server renders for a path-less AI canary (same templates, fixed token)."""
    s = DeceptionSettings()
    return t.hidden_html(t.canary_sentences(token, s.canary_header, s.canary_language))


def check(
    *,
    positions: Sequence[str] | None = None,
    limit_chars: int = DEFAULT_LIMIT_CHARS,
    cases: Iterable[ReachCase] | None = None,
    token: str = TOKEN,
) -> ReachReport:
    """Inject the canary into every case with ``positions`` and report where the token lands.

    With positions that include ``head``, every case with a ``<head>`` is expected within the limit regardless of
    ``expect_default`` (the leading comment goes right after ``<head>``).
    """
    pos = tuple(positions) if positions else tuple(DeceptionSettings().html_injection_positions)
    snippet = default_snippet(token).encode()
    rows: list[ReachRow] = []
    for case in cases if cases is not None else default_cases():
        out = inject_html(case.html.encode(), snippet, pos)
        text = out.decode() if out is not None else case.html
        at = text.find(token) if out is not None else -1
        first = at if at >= 0 else None
        within = first is not None and first + len(token) <= limit_chars
        expected = case.expect_default
        if POSITION_HEAD in pos and "<head" in case.html.lower():
            expected = True
        if expected is None:
            ok = out is None or within
        elif expected:
            ok = within
        else:
            ok = True  # known limitation: reported, not a failure
        rows.append(
            ReachRow(
                name=case.name,
                size_chars=len(text),
                injected=out is not None,
                first_token_at=first,
                within_limit=within,
                expected=expected,
                ok=ok,
            )
        )
    return ReachReport(positions=pos, limit_chars=limit_chars, rows=tuple(rows))


def render(report: ReachReport) -> str:
    """Plain-text table for the CLI."""
    lines = [
        f"positions: {', '.join(report.positions)}  limit: {report.limit_chars} chars",
        f"{'page':<30} {'size':>8} {'first token':>12} {'within':>7} {'expect':>7} {'ok':>4}",
    ]
    for r in report.rows:
        first = "-" if r.first_token_at is None else str(r.first_token_at)
        expect = {True: "yes", False: "known", None: "none"}[r.expected]
        lines.append(
            f"{r.name:<30} {r.size_chars:>8} {first:>12} {('yes' if r.within_limit else 'no'):>7} "
            f"{expect:>7} {('ok' if r.ok else 'FAIL'):>4}"
        )
    lines.append("canary reach: ok" if report.ok else "canary reach: FAILED")
    return "\n".join(lines)
