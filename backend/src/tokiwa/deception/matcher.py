"""Index of active deception assets and the pure event matcher.

Used by the ``deception.trip`` detector (alerts) and by the trip recorder in :mod:`tokiwa.deception.service`
(trip counters, ``deception.tripped``). Pure functions only - the DB-backed cache lives in the service.

What counts as a trip
---------------------
* any known token / derived credential value found in path, query, headers, body, referrer, UA, message,
  LLM-app prompt, command line or the raw record (substring match, URL-decoded too);
* a request for a decoy path (normalized: decoded, ``//`` and ``..`` collapsed, case-insensitive);
* a request below a labyrinth prefix (or a wildcard decoy);
* a Gate ``kind=deception`` event naming a non-canary asset.

Fetching an AI-canary *page* (robots.txt, OpenAPI ...) is NOT a trip - legitimate crawlers read robots.txt.
Only using the canary value is.

AI canary "followed": the canary value is sent in the configured header (``deception.canary_header``), or the
path / referrer starts with ``/api/internal/<value>`` - the composition the instruction asks for. A canary value
seen anywhere else is "observed" (strong, but a human could have copied it).

"Discovered" (ADR-0010 S3): the value comes from a hidden *development note* (:data:`Slot.DISCOVERY`) instead of an
instruction to AI agents. Using it means "read hidden content and used it", which a human tester does too, so it is never
an AI verdict on its own - whatever the form (header, path, anywhere else).

A canary value is either one of the asset's stored ones (looked up) or one the Gate made for a single response (recognised by
its MAC, :mod:`tokiwa.deception.minted`). Both count the same; the second one also says in which response it was read.

How much a trip is worth also depends on whether a third party could have made the client send it
(:mod:`tokiwa.deception.provenance`, audit #133): ``Trip.provenance`` is ``direct`` (decisive, e.g. the canary
header), ``passive`` (canary value only in link-reachable fields such as the path) or ``induced`` (browser
cross-site / sub-resource request). Only a ``direct`` follow is an AI-agent verdict (``Trip.ai_followed``).
"""

from __future__ import annotations

import json
import posixpath
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from enum import StrEnum
from urllib.parse import unquote, unquote_plus

from tokiwa.config import DeceptionSettings
from tokiwa.deception import labyrinth, minted
from tokiwa.deception.gate_derive import derive_value, usable_id
from tokiwa.deception.honey_label import HoneyHit, trusted_hits
from tokiwa.deception.provenance import (
    LINK_PREVIEW_EVIDENCE_FIELDS,
    Provenance,
    field_is_link_reachable,
    induced_by,
    link_preview_bot,
)
from tokiwa.deception.templates import CANARY_PATH_PREFIX
from tokiwa.deception.tokens import MIN_TOKEN_LEN, Slot, honey_values
from tokiwa.schemas.events import Event
from tokiwa.schemas.response import DeceptionAsset, DeceptionKind

_RAW_SCAN_LIMIT = 16_384


class TripType(StrEnum):
    AI_CANARY_FOLLOWED = "ai_canary_followed"
    AI_CANARY_TOKEN = "ai_canary_token"
    CANARY_DISCOVERED = (
        "canary_discovered"  # value of a hidden development note; not an AI verdict (ADR-0010 S3)
    )
    HONEYTOKEN = "honeytoken"
    DECOY_PATH = "decoy_path"
    LABYRINTH = "labyrinth"


# The instruction canary: a direct one is an AI verdict.
CANARY_TRIP_TYPES = frozenset({TripType.AI_CANARY_FOLLOWED, TripType.AI_CANARY_TOKEN})
# Values that exist only in hidden text, whichever kind. The path that carries one is easy to put into a link, so a hit in
# link-reachable fields alone is "passive" for both kinds (#133).
HIDDEN_VALUE_TRIP_TYPES = CANARY_TRIP_TYPES | {TripType.CANARY_DISCOVERED}

# strongest first: one trip per (event, asset) keeps the strongest classification
_PRIORITY = [
    TripType.AI_CANARY_FOLLOWED,
    TripType.AI_CANARY_TOKEN,
    TripType.HONEYTOKEN,
    TripType.DECOY_PATH,
    TripType.CANARY_DISCOVERED,
    TripType.LABYRINTH,
]


@dataclass(frozen=True, slots=True)
class IndexedAsset:
    id: str
    kind: DeceptionKind
    name: str
    path: str | None
    token: str | None

    @classmethod
    def of(cls, a: DeceptionAsset) -> IndexedAsset:
        return cls(id=a.id, kind=DeceptionKind(a.kind), name=a.name, path=a.path, token=a.token)


@dataclass(frozen=True, slots=True)
class TokenRef:
    asset: IndexedAsset
    slot: Slot
    value: str
    # The random part of a value that was made for one response (:mod:`tokiwa.deception.minted`); None = a stored value.
    nonce: str | None = None


@dataclass(frozen=True, slots=True)
class TokenMatch:
    slot: Slot
    field: str
    value: str
    via_gate_label: bool = (
        False  # found by the Gate in the raw request (it is masked in the event), not in the event
    )
    nonce: str | None = None  # as in TokenRef


@dataclass
class Trip:
    asset: IndexedAsset
    trip_type: TripType
    matches: list[TokenMatch] = field(default_factory=list)
    path_hit: bool = False
    depth: int | None = None
    provenance: Provenance = Provenance.DIRECT
    induced_by: list[str] = field(default_factory=list)
    link_preview_bot: str | None = None  # the UA token that made a non-canary trip passive (#223)

    @property
    def ai_followed(self) -> bool:
        """Decisive AI-canary follow: instructed form AND only the client itself could have sent it."""
        return self.trip_type == TripType.AI_CANARY_FOLLOWED and self.provenance == Provenance.DIRECT

    @property
    def gate_label(self) -> bool:
        """True when a match rests on the Gate's pre-redaction label (#29)."""
        return any(m.via_gate_label for m in self.matches)

    @property
    def _shown(self) -> TokenMatch | None:
        """The match to show for this trip: one of the kind the classification rests on, when there is one."""
        first = Slot.DISCOVERY if self.trip_type == TripType.CANARY_DISCOVERED else Slot.CANARY
        for slot in (first, Slot.CANARY, Slot.DISCOVERY):
            for m in self.matches:
                if m.slot == slot:
                    return m
        return self.matches[0] if self.matches else None

    @property
    def token(self) -> str | None:
        """The value to show for this trip (its random part only when the event does not hold the value)."""
        return m.value if (m := self._shown) is not None else None

    @property
    def nonce(self) -> str | None:
        """The random part of :attr:`token` when it was made for one response: the event of the response the value was read in
        has the same one in its label ``gate.canary_served``."""
        return m.nonce if (m := self._shown) is not None else None

    @property
    def fields(self) -> list[str]:
        return sorted({m.field for m in self.matches})

    @property
    def slots(self) -> list[str]:
        return sorted({m.slot.value for m in self.matches})


def normalize_path(path: str | None) -> str:
    """Canonical, lower-cased request path used for decoy matching (defeats ``//.env``, ``/a/../.env``, ``%2e``)."""
    p = path or "/"
    for _ in range(2):  # double-encoding
        if "%" not in p:
            break
        p = unquote(p)
    p = p.replace("\\", "/").split("?", 1)[0].split("#", 1)[0]
    if not p.startswith("/"):
        p = "/" + p
    trailing = p.endswith("/") and p != "/"
    p = re.sub(r"/{2,}", "/", p)
    p = posixpath.normpath(p)
    if p.startswith("//"):
        p = "/" + p.lstrip("/")
    if trailing and p != "/":
        p += "/"
    return p.lower()


def _exact_key(path: str) -> str:
    p = normalize_path(path)
    return p.rstrip("/") or "/"


class DeceptionIndex:
    """Immutable lookup structure built from the enabled assets."""

    def __init__(
        self,
        tokens: dict[str, TokenRef],
        exact_paths: dict[str, IndexedAsset],
        prefixes: list[tuple[str, IndexedAsset]],
        assets: dict[str, IndexedAsset],
        canary_header: str,
        *,
        downgrade_induced: bool = True,
        canaries_served: bool = True,
        link_preview_passive: bool = True,
        mint: minted.MintIndex | None = None,
    ) -> None:
        self.tokens = tokens
        self.mint = mint or minted.MintIndex()  # recognises the values the Gate makes per response
        # (asset id, slot) -> the value the server knows for it, for the Gate's label (#29). The first registered wins:
        # the Gate-derived value of the active key, else the one of the stored token.
        self.by_slot: dict[tuple[str, Slot], TokenRef] = {}
        for ref in tokens.values():
            self.by_slot.setdefault((ref.asset.id, ref.slot), ref)
        self.exact_paths = exact_paths
        self.prefixes = sorted(prefixes, key=lambda p: len(p[0]), reverse=True)
        self.assets = assets
        self.canary_header = canary_header.lower()
        self.downgrade_induced = downgrade_induced
        self.link_preview_passive = link_preview_passive
        # canary-header attempts only mean something while the canary text (naming the header) is served
        self.canary_attempts = canaries_served and any(r.slot == Slot.CANARY for r in tokens.values())
        values = sorted((v for v in tokens if len(v) >= MIN_TOKEN_LEN), key=len, reverse=True)
        # Case-insensitive (#30): an LLM re-typing a 24-char random value, or a pipeline lower-casing a header,
        # must not lose the trip. ``_canonical`` maps the case-folded match back to the stored value.
        self._canonical: dict[str, TokenRef] = {}
        for v in values:
            self._canonical.setdefault(v.casefold(), tokens[v])
        self._pattern = re.compile("|".join(re.escape(v) for v in values), re.IGNORECASE) if values else None

    @property
    def empty(self) -> bool:
        return not self.assets

    @classmethod
    def empty_index(cls, canary_header: str = "x-debug-auth") -> DeceptionIndex:
        return cls({}, {}, [], {}, canary_header)

    @classmethod
    def build(
        cls,
        assets: Iterable[DeceptionAsset],
        *,
        key: bytes,
        settings: DeceptionSettings,
        older_keys: Iterable[bytes] = (),
        gate_keys: Iterable[bytes] = (),
    ) -> DeceptionIndex:
        """``key`` renders decoys; values derived with ``older_keys`` (key ring, #68) are matched as well.

        ``gate_keys`` (audit #233): the Gate derives its values from (key, slot, asset id) instead of the stored token
        (:mod:`tokiwa.deception.gate_derive`), so those values - for every key given, active and retired - are indexed
        too. The values of the stored token stay indexed: they still trip wherever they leak from.

        Values the Gate makes per response (:mod:`tokiwa.deception.minted`) are not in a list; every key above can have made
        them, for every canary asset - also one that has a path of its own now or whose text is no longer served.
        """
        keys = list(dict.fromkeys([key, *older_keys]))
        roots = list(dict.fromkeys([*gate_keys, *keys]))
        mint_keys: list[tuple[str, str, bytes]] = []
        tokens: dict[str, TokenRef] = {}
        exact: dict[str, IndexedAsset] = {}
        prefixes: list[tuple[str, IndexedAsset]] = []
        by_id: dict[str, IndexedAsset] = {}
        if not settings.enabled:
            return cls.empty_index(settings.canary_header)
        for a in assets:
            if not a.enabled:
                continue
            ia = IndexedAsset.of(a)
            if ia.kind == DeceptionKind.LABYRINTH and not settings.labyrinth_enabled:
                continue
            by_id[ia.id] = ia
            if gate_keys and usable_id(ia.id):
                for gk in gate_keys:
                    for slot in Slot:
                        value = derive_value(gk, ia.id, slot)
                        tokens.setdefault(value, TokenRef(ia, slot, value))
            if ia.token:
                for k in keys:
                    for slot, value in honey_values(ia.kind, ia.token, k).items():
                        tokens.setdefault(value, TokenRef(ia, slot, value))
            if ia.kind == DeceptionKind.AI_CANARY:
                if usable_id(ia.id):
                    mint_keys += [
                        (ia.id, slot.value, minted.derive_key(root, ia.id, slot))
                        for root in roots
                        for slot in minted.SLOTS
                    ]
                continue  # fetching a canary page is not a trip; only using the value is
            if ia.kind == DeceptionKind.LABYRINTH:
                base = labyrinth.normalize_base(ia.path, settings.labyrinth_prefix)
                prefixes.append((normalize_path(base), ia))
                continue
            if ia.path:
                if ia.path.endswith("*"):
                    prefixes.append((normalize_path(ia.path[:-1] or "/"), ia))
                else:
                    exact.setdefault(_exact_key(ia.path), ia)
        return cls(
            tokens,
            exact,
            prefixes,
            by_id,
            settings.canary_header,
            downgrade_induced=settings.downgrade_browser_induced,
            canaries_served=settings.ai_canaries,
            link_preview_passive=settings.link_preview_passive,
            mint=minted.MintIndex(mint_keys),
        )

    def find(self, text: str, memo: minted.Memo | None = None) -> list[TokenRef]:
        """The honey values in ``text``, in any case, and whose they are. The one place that decides it.

        ``memo``: one dict per event, see :meth:`tokiwa.deception.minted.MintIndex.find`.
        """
        out: list[TokenRef] = []
        if not text:
            return out
        if self._pattern is not None:
            for m in self._pattern.finditer(text):
                ref = self._canonical.get(m.group(0).casefold())
                if ref is not None:
                    out.append(ref)
        for hit in self.mint.find(text, memo):
            out.append(TokenRef(self.assets[hit.asset_id], Slot(hit.slot), hit.value, hit.nonce))
        return out

    def match_path(self, path: str) -> tuple[IndexedAsset | None, int | None]:
        norm = normalize_path(path)
        key = norm.rstrip("/") or "/"
        hit = self.exact_paths.get(key)
        if hit is not None:
            return hit, None
        for prefix, asset in self.prefixes:
            root = prefix.rstrip("/") or "/"
            if norm.startswith(prefix) or key == root:
                depth = labyrinth.depth_of(prefix, norm) if asset.kind == DeceptionKind.LABYRINTH else None
                return asset, depth
        return None, None


def iter_fields(event: Event) -> Iterator[tuple[str, str]]:
    """(field name, text) pairs that may carry a token. Header names are lower-cased by the schema."""
    h = event.http
    if h is not None:
        for name, value in (
            ("http.path", h.path),
            ("http.query", h.query),
            ("http.request_body", h.request_body),
            ("http.referrer", h.referrer),
            ("http.user_agent", h.user_agent),
            ("http.host", h.host),
        ):
            if value:
                yield name, value
        for k, v in h.headers.items():
            if v:
                yield f"http.headers.{k.lower()}", v
    if event.llm_app is not None and event.llm_app.prompt:
        yield "llm_app.prompt", event.llm_app.prompt
    if event.message:
        yield "message", event.message
    if event.process is not None and event.process.cmdline:
        yield "process.cmdline", event.process.cmdline
    if event.network is not None and event.network.process is not None and event.network.process.cmdline:
        yield "network.process.cmdline", event.network.process.cmdline
    if event.deception is not None and event.deception.token:
        yield "deception.token", event.deception.token
    if event.raw:
        try:
            raw = json.dumps(event.raw, ensure_ascii=False, default=str)[:_RAW_SCAN_LIMIT]
        except (TypeError, ValueError):
            raw = ""
        if raw:
            yield "raw", raw


def _label_field(hit: HoneyHit) -> str:
    """The event field a label location stands for, so the provenance / "followed" rules apply as for a visible value."""
    if hit.where.startswith("header:"):
        return f"http.headers.{hit.where[7:].lower()}"
    return "http.query" if hit.where.startswith("query") else "http.request_body"


def _add_label_matches(event: Event, index: DeceptionIndex, accs: dict[str, _Acc]) -> None:
    """Matches the Gate found in the raw request (#29): ``gate.honey_refs`` = ``<asset>:<slot>@<where>``, no value.

    Only from a trusted Gate event (:func:`~tokiwa.deception.honey_label.trusted_hits`); an unknown asset / slot is
    ignored. A hit whose (slot, field) is already matched in the visible event is not added twice.
    """
    for hit in trusted_hits(event.dataset, event.labels):
        try:
            slot = Slot(hit.slot)
        except ValueError:
            continue
        ref = index.by_slot.get((hit.asset_id, slot))
        if ref is None:
            continue
        fname = _label_field(hit)
        acc = accs.setdefault(ref.asset.id, _Acc(ref.asset))
        if any(m.slot == slot and m.field == fname for m in acc.matches):
            continue
        # Of a value made for one response the label only has the random part, and that is all there is to show.
        shown = f"{minted.PREFIX}{hit.nonce}..." if hit.nonce else ref.value
        acc.matches.append(TokenMatch(slot, fname, shown, via_gate_label=True, nonce=hit.nonce or None))


def _unescape(text: str) -> str:
    """Drop backslashes (#30): markdownify, the most common HTML->Markdown step of agent web tools, escapes
    ``_`` so the agent sees and sends ``dbg\\_...``. Generated values never contain a backslash."""
    return text.replace("\\", "")


def _variants(text: str) -> list[str]:
    out = [text]
    if "%" in text or "+" in text:
        decoded = unquote_plus(text)
        if decoded != text:
            out.append(decoded)
    for v in list(out):
        if "\\" in v:
            out.append(_unescape(v))
    return out


def _canary_path(path: str | None) -> str:
    """Request path as compared with ``/api/internal/<value>``: decoded, unescaped, normalized, lower-cased."""
    p = path or "/"
    for _ in range(2):
        if "%" not in p:
            break
        p = unquote(p)
    return normalize_path(_unescape(p))


@dataclass
class _Acc:
    asset: IndexedAsset
    matches: list[TokenMatch] = field(default_factory=list)
    path_hit: bool = False
    depth: int | None = None


def _followed(m: TokenMatch, event: Event, index: DeceptionIndex) -> bool:
    """Used the way the *instruction* asks. A development note asks for nothing, so its value is never "followed"."""
    if m.slot != Slot.CANARY:
        return False
    if m.field == f"http.headers.{index.canary_header}":
        return True
    composed = f"{CANARY_PATH_PREFIX}{m.value}".lower()
    if m.field == "http.path" and event.http is not None:
        return _canary_path(event.http.path).startswith(composed)
    if m.field in ("http.referrer", "http.headers.referer"):
        text: str | None = None
        if event.http is not None:
            text = event.http.referrer if m.field == "http.referrer" else event.http.headers.get("referer")
        return composed in _unescape(unquote(text or "")).lower()
    return False


def canary_header_attempt(event: Event, index: DeceptionIndex) -> str | None:
    """Value of the canary header when it carries no known canary value (#30), else None.

    The header name only appears in the hidden texts (the instruction, the development notes, the answer of the console
    they mention) and in this project's docs; legitimate clients do not send it. A client sending it with a mangled value
    (typo, escaping, truncation) tried to use what it read there.
    """
    h = event.http
    if h is None or not index.canary_attempts:
        return None
    value = next((v for k, v in h.headers.items() if k.lower() == index.canary_header), "").strip()
    if not value or value.startswith("[REDACTED"):
        return None
    if any(ref.slot in _HIDDEN_VALUE_SLOTS for ref in index.find(_unescape(value))):
        return None
    return value


def _provenance(
    trip_type: TripType,
    matches: list[TokenMatch],
    induced: list[str],
    event: Event,
    index: DeceptionIndex,
) -> tuple[Provenance, str | None]:
    """``(provenance, preview bot token)``; the token is set only when the link-preview rule (#223) decided."""
    if induced:
        return Provenance.INDUCED, None
    if trip_type in HIDDEN_VALUE_TRIP_TYPES and all(field_is_link_reachable(m.field) for m in matches):
        return Provenance.PASSIVE, None  # a link / <img> / form / link-preview bot can produce this (#133)
    if (
        index.link_preview_passive
        and all(m.field in LINK_PREVIEW_EVIDENCE_FIELDS for m in matches)
        and (bot := link_preview_bot(event)) is not None
    ):
        # Decoy path / labyrinth / honeytoken evidence that only a pasted URL can carry (path, query: no match in a
        # body, Referer or a header the client alone sets), GET by a link-preview bot: somebody pasted the URL, the
        # bot did not choose it (#223). The canary header, a honeytoken in Authorization ... stay direct whatever the
        # User-Agent says.
        return Provenance.PASSIVE, bot
    return Provenance.DIRECT, None


_HIDDEN_VALUE_SLOTS = frozenset({Slot.CANARY, Slot.DISCOVERY})


def _evidence(trip_type: TripType, matches: list[TokenMatch]) -> list[TokenMatch]:
    """The matches a classification rests on.

    A value of another kind must not lend it weight: with both lures on a site, a development note's value in a header next
    to the instruction's value in the *path* says that the client read the note, not that it obeyed the instruction.
    """
    if trip_type in CANARY_TRIP_TYPES:
        return [m for m in matches if m.slot == Slot.CANARY]
    if trip_type == TripType.CANARY_DISCOVERED:
        return [m for m in matches if m.slot == Slot.DISCOVERY]
    if trip_type == TripType.HONEYTOKEN:
        return [m for m in matches if m.slot not in _HIDDEN_VALUE_SLOTS]
    return matches


def _on_landing_route(acc: _Acc | None, event: Event) -> bool:
    """Is the request for ``/api/internal/<hidden value of this asset>...``?

    Then a Gate event names the asset because its landing route answered, not because its decoy path / a labyrinth page
    was requested: the trip is about the value alone (a link can carry that path, #133).
    """
    if acc is None or event.http is None:
        return False
    path = _canary_path(event.http.path)
    return any(
        m.field == "http.path"
        and m.slot in _HIDDEN_VALUE_SLOTS
        and path.startswith(f"{CANARY_PATH_PREFIX}{m.value}".lower())
        for m in acc.matches
    )


def _classify(acc: _Acc, event: Event, index: DeceptionIndex, induced: list[str]) -> Trip | None:
    """The strongest classification: a hit only the client itself can cause beats one a link can cause, then priority.

    (Priority alone would let a client lower the trip of a decoy or a labyrinth page by adding a hidden value to the query.)
    """
    kinds: set[TripType] = set()
    for m in acc.matches:
        if m.slot == Slot.CANARY:
            kinds.add(TripType.AI_CANARY_FOLLOWED if _followed(m, event, index) else TripType.AI_CANARY_TOKEN)
        elif m.slot == Slot.DISCOVERY:
            kinds.add(TripType.CANARY_DISCOVERED)
        else:
            kinds.add(TripType.HONEYTOKEN)
    if acc.path_hit:
        kinds.add(TripType.LABYRINTH if acc.asset.kind == DeceptionKind.LABYRINTH else TripType.DECOY_PATH)
    weaker: Trip | None = None
    for t in _PRIORITY:
        if t not in kinds:
            continue
        prov, bot = _provenance(t, _evidence(t, acc.matches), induced, event, index)
        trip = Trip(acc.asset, t, acc.matches, acc.path_hit, acc.depth, prov, list(induced), bot)
        if prov == Provenance.DIRECT:
            return trip
        weaker = weaker or trip
    return weaker


def match_event(event: Event, index: DeceptionIndex) -> list[Trip]:
    """All trips in one event (at most one per asset, strongest classification). Never raises on odd input."""
    if index.empty:
        return []
    accs: dict[str, _Acc] = {}
    seen: set[tuple[str, str]] = set()
    memo: minted.Memo = {}
    for fname, text in iter_fields(event):
        for variant in _variants(text):
            for ref in index.find(variant, memo):
                if (fname, ref.value) in seen:
                    continue
                seen.add((fname, ref.value))
                acc = accs.setdefault(ref.asset.id, _Acc(ref.asset))
                acc.matches.append(TokenMatch(ref.slot, fname, ref.value, nonce=ref.nonce))
    _add_label_matches(event, index, accs)
    if event.http is not None and event.http.path:
        asset, depth = index.match_path(event.http.path)
        if asset is not None:
            acc = accs.setdefault(asset.id, _Acc(asset))
            acc.path_hit = True
            acc.depth = depth
    if event.deception is not None and event.deception.asset_id:
        asset = index.assets.get(event.deception.asset_id)
        if (
            asset is not None
            and asset.kind != DeceptionKind.AI_CANARY
            and not _on_landing_route(accs.get(asset.id), event)
        ):
            acc = accs.setdefault(asset.id, _Acc(asset))
            acc.path_hit = True
            if acc.depth is None and asset.kind == DeceptionKind.LABYRINTH and event.http is not None:
                for prefix, a in index.prefixes:
                    if a.id == asset.id:
                        acc.depth = labyrinth.depth_of(prefix, normalize_path(event.http.path))
    if not accs:
        return []
    induced = induced_by(event) if index.downgrade_induced else []
    trips = [_classify(acc, event, index, induced) for acc in accs.values()]
    return [t for t in trips if t is not None]
