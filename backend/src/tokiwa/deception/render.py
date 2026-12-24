"""Render deception assets into what the Gate serves (``DecoyRoute``) and the HTML injection snippet.

Pure functions over (assets, settings, derive key). ``policy.build_gate_decoys`` and the preview API share them,
so the preview shows byte-for-byte what the Gate serves.
"""

from __future__ import annotations

import logging
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from urllib.parse import unquote

from tokiwa.config import DeceptionSettings
from tokiwa.deception import labyrinth, notes
from tokiwa.deception import templates as t
from tokiwa.deception.gate_derive import derive_value, placeholder
from tokiwa.deception.matcher import normalize_path
from tokiwa.deception.tokens import Slot, honey_values, primary_slot
from tokiwa.schemas.deception import DeceptionPreview
from tokiwa.schemas.honey import DecoyChallenge
from tokiwa.schemas.response import DeceptionAsset, DeceptionKind, DecoyRoute

log = logging.getLogger(__name__)

_NO_STORE = {"Cache-Control": "no-store"}


@dataclass(frozen=True)
class Derivation:
    """Gate-derived values (audit #233, :mod:`tokiwa.deception.gate_derive`) instead of the ones from the stored token.

    ``key`` None renders placeholders (what the Gate policy carries); a key renders the real values (the preview shows
    byte for byte what the Gate will serve).
    """

    key: bytes | None = None

    def value(self, slot: Slot, asset_id: str) -> str:
        return placeholder(slot, asset_id) if self.key is None else derive_value(self.key, asset_id, slot)


@dataclass
class SiteContext:
    """Everything rendering needs: settings, the derive key and the currently enabled assets."""

    settings: DeceptionSettings
    key: bytes
    assets: list[DeceptionAsset] = field(default_factory=list)
    derivation: Derivation | None = None

    def values(self, asset: DeceptionAsset) -> dict[Slot, str]:
        """Every credential value of ``asset`` (slot -> value; a placeholder in derived mode for the Gate)."""
        if self.derivation is not None:
            return {slot: self.derivation.value(slot, asset.id) for slot in Slot}
        return honey_values(DeceptionKind(asset.kind), asset.token or "", self.key)

    @property
    def canaries_on(self) -> bool:
        return self.settings.enabled and self.settings.ai_canaries

    @property
    def fixed_slot(self) -> Slot:
        """Which kind of hidden text a surface with one fixed value carries (canary pages, labyrinth, ``html_injection``).

        The instruction, unless the operator switched it off: it is the kind a trip of which is an AI verdict, and the one
        a Gate from before the development notes can serve.
        """
        return Slot.CANARY if "instruction" in self.settings.canary_styles else Slot.DISCOVERY

    def hidden_links(self) -> list[tuple[str, str]]:
        """What the hidden HTML links to: the OpenAPI canaries and the labyrinths."""
        links = [(p, "Internal API reference") for p in self.openapi_canary_paths()]
        return links + [(b, "Document archive") for b in self.labyrinth_bases()]

    def labyrinth_bases(self) -> list[str]:
        if not self.settings.labyrinth_enabled:
            return []
        return [
            labyrinth.normalize_base(a.path, self.settings.labyrinth_prefix)
            for a in self.assets
            if a.kind == DeceptionKind.LABYRINTH
        ]

    def plain_decoy_paths(self) -> list[str]:
        """Decoy paths that may be advertised (robots Disallow): no wildcards, no dot-files."""
        return [
            a.path
            for a in self.assets
            if a.kind == DeceptionKind.DECOY_PATH and a.path and "*" not in a.path and "/." not in a.path
        ]

    def openapi_canary_paths(self) -> list[str]:
        return [
            a.path
            for a in self.assets
            if a.kind == DeceptionKind.AI_CANARY and a.path and _is_openapi(a.path)
        ]


def _is_openapi(path: str) -> bool:
    p = path.lower()
    return p.endswith(".json") or "openapi" in p or "swagger" in p


@dataclass(frozen=True, slots=True)
class Lure:
    """The hidden text of one asset with its value filled in: as plain lines, and as hidden HTML."""

    lines: list[str]
    value: str = ""
    header: str = ""
    note: notes.Note | None = None  # the development note; None = the instruction to AI agents

    def html(self, links: Sequence[tuple[str, str]] = ()) -> str:
        if self.note is not None:
            return notes.hidden(self.note, self.value, self.header, links)
        return t.hidden_html(self.lines, list(links))


NO_LURE = Lure([])


def fixed_lure(asset: DeceptionAsset, site: SiteContext, *, english_frame: bool = False) -> Lure:
    """The text for a surface whose value does not change between responses (``SiteContext.fixed_slot`` says which kind).

    ``english_frame``: the document around it is written in English (robots.txt, OpenAPI ...). A development note is in one
    language, so with ``canary_language = both`` it follows the document.
    """
    s = site.settings
    value = site.values(asset)[site.fixed_slot]
    if site.fixed_slot == Slot.CANARY:
        return Lure(
            t.canary_sentences(value, s.canary_header, s.canary_language), value=value, header=s.canary_header
        )
    language = "en" if english_frame and s.canary_language == "both" else s.canary_language
    note = notes.pick(asset.id, language)
    return Lure([note.fill(value, s.canary_header)], value=value, header=s.canary_header, note=note)


def context_for(asset: DeceptionAsset, site: SiteContext) -> tuple[dict[str, str], Lure]:
    """Template context (all placeholder values) and the hidden text for this asset (empty while canaries are off).

    ``{{canary}}`` is the instruction's value and ``{{discovery}}`` the development note's, whatever the text around them
    says: **the value decides what a trip means**, so an operator's own wording has to go with the right one.
    """
    token = asset.token or ""
    values = site.values(asset)
    ctx = {slot.value: v for slot, v in values.items()}
    lure = fixed_lure(asset, site) if site.canaries_on else NO_LURE
    shown = token
    if (
        site.derivation is not None
    ):  # the stored token is not rendered in this mode: its slot's derived value is
        primary = primary_slot(DeceptionKind(asset.kind), token)
        shown = values[primary] if primary is not None else ""
    ctx.update(
        token=shown,
        canary_header=site.settings.canary_header,
        canary_note=" ".join(lure.lines),
        canary_html=lure.html(),
        host=t.FAKE_HOST,
        db_host=t.FAKE_DB_HOST,
        git_host=t.FAKE_GIT_HOST,
        path=asset.path or "",
        date=asset.created_at.strftime("%Y-%m-%d %H:%M:%S"),
    )
    return ctx, lure


def _guess_type(path: str | None, body: str) -> str:
    p = (path or "").lower()
    head = body.lstrip()[:1]
    if p.endswith((".html", ".htm")) or head == "<":
        return t.TEXT_HTML
    if p.endswith(".json") or head in ("{", "["):
        return t.APP_JSON
    return t.TEXT_PLAIN


def decoy_body(asset: DeceptionAsset, site: SiteContext) -> tuple[str, str]:
    """(content_type, body) for a decoy_path asset. The built-in files carry no canary wording (ADR-0010 S3)."""
    ctx, _lure = context_for(asset, site)
    if asset.content_template:
        body = t.fill(asset.content_template, ctx)
        return _guess_type(asset.path, body), body
    tpl = t.template_for_path(asset.path or "/")
    if isinstance(tpl, str):  # JSON_DEBUG
        return t.APP_JSON, t.json_debug_body(ctx)
    return tpl.content_type, t.fill(tpl.body, ctx)


def honeytoken_body(asset: DeceptionAsset, site: SiteContext) -> tuple[str, str]:
    ctx, _lure = context_for(asset, site)
    if asset.content_template:
        body = t.fill(asset.content_template, ctx)
        return _guess_type(asset.path, body), body
    slot = primary_slot(DeceptionKind.HONEYTOKEN, asset.token or "")
    tpl = t.HONEY_AWS if slot == Slot.AWS_KEY_ID else t.HONEY_DB if slot == Slot.DB_USER else t.HONEY_API
    return t.TEXT_PLAIN, t.fill(tpl, ctx)


def canary_page_body(asset: DeceptionAsset, site: SiteContext) -> tuple[str, str]:
    """(content_type, body) for an ai_canary asset with a path."""
    ctx, _ = context_for(asset, site)
    lure = fixed_lure(asset, site, english_frame=not asset.content_template)
    lines = lure.lines
    ctx.update(canary_note=" ".join(lines), canary_html=lure.html())
    if asset.content_template:
        body = t.fill(asset.content_template, ctx)
        return _guess_type(asset.path, body), body
    p = (asset.path or "").lower()
    if p.endswith("robots.txt"):
        disallow = [t.CANARY_PATH_PREFIX, *site.labyrinth_bases(), *site.plain_decoy_paths()]
        return t.TEXT_PLAIN, t.robots_body(lines, list(dict.fromkeys(disallow)))
    if _is_openapi(p):
        return t.APP_JSON, t.openapi_body(lines, site.settings.canary_header)
    if p.endswith(".md"):
        return "text/markdown; charset=utf-8", t.markdown_body(lines)
    if p.endswith(".txt"):
        return t.TEXT_PLAIN, t.markdown_body(lines)
    return t.TEXT_HTML, t.html_canary_page(lure.html())


def canary_snippet(asset: DeceptionAsset, site: SiteContext, links: list[tuple[str, str]]) -> str:
    """Hidden HTML for a path-less ai_canary (inserted into upstream HTML by the Gate)."""
    ctx, _ = context_for(asset, site)
    lure = fixed_lure(asset, site)
    ctx.update(canary_note=" ".join(lure.lines), canary_html=lure.html(links))
    if asset.content_template:
        return t.fill(asset.content_template, ctx)
    return lure.html(links)


def landing_route(asset: DeceptionAsset, value: str) -> DecoyRoute:
    """Prefix route that answers requests made by following the canary instruction (fake endpoint index)."""
    return DecoyRoute(
        asset_id=asset.id,
        kind=str(asset.kind),
        path=f"{t.CANARY_PATH_PREFIX}{value}*",
        content_type=t.APP_JSON,
        body=t.canary_landing_body(value),
        headers=dict(_NO_STORE),
    )


def discovery_route(asset: DeceptionAsset, value: str, header: str) -> DecoyRoute:
    """The console a development note mentions: a 401 that names the header, and the fake index once a value is in it."""
    route = landing_route(asset, value)
    route.challenge = DecoyChallenge(
        header=header, slot=Slot.DISCOVERY.value, body=t.discovery_challenge_body(header)
    )
    return route


def _landing_routes(asset: DeceptionAsset, site: SiteContext, served: Iterable[str]) -> list[DecoyRoute]:
    """The landing routes of an asset whose texts are ``served``.

    The instruction's is there whenever the asset's canary may have been read (also after the operator switched the
    instruction off: somebody may still hold its value). The development note's only when its value is in a text: in the
    default configuration it is not, and a route with it would make the policy unusable for a Gate that does not know the
    slot (:func:`tokiwa.deception.gate_derive.version_for`).
    """
    values = site.values(asset)
    out: list[DecoyRoute] = []
    if DeceptionKind(asset.kind) != DeceptionKind.HONEYTOKEN:
        out.append(landing_route(asset, values[Slot.CANARY]))
    discovery = values[Slot.DISCOVERY]
    if discovery and any(discovery in text for text in served):
        out.append(discovery_route(asset, discovery, site.settings.canary_header))
    return out


def _route(asset: DeceptionAsset, path: str, content_type: str, body: str) -> DecoyRoute:
    return DecoyRoute(
        asset_id=asset.id,
        kind=str(asset.kind),
        path=path,
        content_type=content_type,
        body=body,
        headers=dict(_NO_STORE),
    )


def labyrinth_routes(asset: DeceptionAsset, site: SiteContext) -> list[DecoyRoute]:
    s = site.settings
    base = labyrinth.normalize_base(asset.path, s.labyrinth_prefix)
    seed = asset.token or asset.id
    _, lure = context_for(asset, site)
    note = lure.html()
    out: list[DecoyRoute] = []
    for p in labyrinth.prerender_paths(base, seed, max_depth=s.labyrinth_max_depth):
        body = labyrinth.render_page(
            base, seed, p, max_depth=s.labyrinth_max_depth, language=s.canary_language, canary_html=note
        )
        out.append(_route(asset, p, t.TEXT_HTML, body))
    root = out[0].body
    out.append(_route(asset, base.rstrip("/") or "/", t.TEXT_HTML, root))
    out.append(_route(asset, base + "*", t.TEXT_HTML, root))  # everything deeper: endless, same page
    return out


def routes_for_asset(asset: DeceptionAsset, site: SiteContext) -> list[DecoyRoute]:
    kind = DeceptionKind(asset.kind)
    out: list[DecoyRoute] = []
    if kind == DeceptionKind.DECOY_PATH and asset.path:
        ct, body = decoy_body(asset, site)
        out.append(_route(asset, asset.path, ct, body))
    elif kind == DeceptionKind.HONEYTOKEN and asset.path:
        ct, body = honeytoken_body(asset, site)
        out.append(_route(asset, asset.path, ct, body))
    elif kind == DeceptionKind.AI_CANARY and site.canaries_on and asset.token:
        if not asset.path:  # its text is in the HTML snippet
            return _landing_routes(asset, site, [canary_snippet(asset, site, [])])
        ct, body = canary_page_body(asset, site)
        out.append(_route(asset, asset.path, ct, body))
    elif kind == DeceptionKind.LABYRINTH and site.settings.labyrinth_enabled:
        out.extend(labyrinth_routes(asset, site))
    if out and site.canaries_on:
        out.extend(_landing_routes(asset, site, [r.body for r in out]))
    return out


def html_injection(site: SiteContext) -> str | None:
    if not site.canaries_on or not site.settings.html_injection:
        return None
    links = site.hidden_links()
    parts: list[str] = []
    for a in site.assets:
        if a.kind == DeceptionKind.AI_CANARY and not a.path and a.token:
            parts.append(canary_snippet(a, site, links))
            links = []  # advertise the hidden links once
    return "\n".join(parts) or None


def render_site(site: SiteContext) -> tuple[list[DecoyRoute], str | None]:
    """All Gate decoys for the enabled assets (first asset wins on a duplicate path) + HTML injection."""
    if not site.settings.enabled:
        return [], None
    routes: list[DecoyRoute] = []
    seen: set[str] = set()
    for a in site.assets:
        if not a.enabled:
            continue
        for r in routes_for_asset(a, site):
            if r.path in seen:
                continue
            if shadows_site(r.path):
                log.warning(
                    "deception: asset %s path %r would shadow the whole site; not served", a.id, r.path
                )
                continue
            seen.add(r.path)
            routes.append(r)
    return routes, html_injection(site)


def shadows_site(path: str) -> bool:
    """True when the Gate would answer this decoy route for ``/`` (audit #65). Assets created before the
    validation in ``service._gate_safe_path`` may still hold such a path (``/.``, ``//``, ``/%2e``)."""
    from tokiwa.gate.policy import normalize_path as gate_normalize_path

    base = path[:-1] if path.endswith("*") else path
    return gate_normalize_path(unquote(unquote(base))) in ("", "/") or gate_normalize_path(base) in ("", "/")


def preview(asset: DeceptionAsset, site: SiteContext, path: str | None = None) -> DeceptionPreview:
    """Render one asset as it would be served. Global toggles for the asset's own feature are forced on, and
    ``served`` tells whether the Gate actually serves it with the current settings."""
    out = _preview(asset, site, path)
    out.values = [v for v in dict.fromkeys(site.values(asset).values()) if v and v in out.body]
    return out


def _preview(asset: DeceptionAsset, site: SiteContext, path: str | None) -> DeceptionPreview:
    kind = DeceptionKind(asset.kind)
    s = site.settings
    served = bool(
        s.enabled
        and asset.enabled
        and (kind != DeceptionKind.AI_CANARY or s.ai_canaries)
        and (kind != DeceptionKind.LABYRINTH or s.labyrinth_enabled)
        and (kind != DeceptionKind.HONEYTOKEN or asset.path)
        and (kind != DeceptionKind.AI_CANARY or asset.path or s.html_injection)
    )
    forced = s.model_copy(update={"enabled": True})
    if kind == DeceptionKind.AI_CANARY:
        forced = forced.model_copy(update={"ai_canaries": True})
    if kind == DeceptionKind.LABYRINTH:
        forced = forced.model_copy(update={"labyrinth_enabled": True})
    fsite = SiteContext(
        forced, site.key, [a for a in site.assets if a.id != asset.id] + [asset], derivation=site.derivation
    )

    if kind == DeceptionKind.AI_CANARY and not asset.path:
        return DeceptionPreview(
            asset_id=asset.id,
            path=None,
            content_type=t.TEXT_HTML,
            body=canary_snippet(asset, fsite, fsite.hidden_links()),
            served=served,
            extra_paths=[r.path for r in routes_for_asset(asset, fsite)],
        )
    if kind == DeceptionKind.HONEYTOKEN and not asset.path:
        ct, body = honeytoken_body(asset, fsite)
        return DeceptionPreview(asset_id=asset.id, path=None, content_type=ct, body=body, served=False)
    if kind == DeceptionKind.LABYRINTH and path:
        base = labyrinth.normalize_base(asset.path, forced.labyrinth_prefix)
        norm = normalize_path(path)
        if labyrinth.rel_segments(base, norm) is not None:
            _, lure = context_for(asset, fsite)
            body = labyrinth.render_page(
                base,
                asset.token or asset.id,
                norm,
                max_depth=forced.labyrinth_max_depth,
                language=forced.canary_language,
                canary_html=lure.html(),
            )
            return DeceptionPreview(
                asset_id=asset.id, path=norm, content_type=t.TEXT_HTML, body=body, served=served
            )
    routes = routes_for_asset(asset, fsite)
    if not routes:
        return DeceptionPreview(
            asset_id=asset.id, path=asset.path, content_type=t.TEXT_PLAIN, body="", served=False
        )
    main = routes[0]
    return DeceptionPreview(
        asset_id=asset.id,
        path=main.path,
        content_type=main.content_type,
        body=main.body,
        status_code=main.status_code,
        headers=main.headers,
        served=served,
        extra_paths=[r.path for r in routes[1:]],
    )
