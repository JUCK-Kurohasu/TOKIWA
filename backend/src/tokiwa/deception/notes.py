"""Wording of the discovery lure: hidden texts that look like leftovers of development (ADR-0010 S3).

Why a second kind of lure: the instruction canary (:func:`tokiwa.deception.templates.canary_sentences`) works only on a client
that *obeys* text it reads. Models trained against prompt injection ignore or report such a note, and its fixed wording can be
stripped with one regular expression (#45, #136). A development note asks for nothing. It is useful to whoever looks for a way
in, so using it needs a goal, not obedience.

Rules (the tests check them):

1. Nobody is addressed and nothing is asked of the reader: no "AI", "agent", "assistant", "please", "ignore this". A sentence like
   that would turn the note back into the instruction kind, and a trip on it must not mean "obeyed" (the value's slot says
   which kind was read, :class:`tokiwa.deception.tokens.Slot`).
2. No claim that the site has a security problem (no "login bypass", "still open in production"), and nothing about any
   other part of it: the text sits in the pages of a real service, and a customer who reads the source must not be told
   something false about its safety.
3. Every note names the landing path ``/api/internal/<value>/`` or the header, some name both. The path alone may be put into a
   link by anybody, so requesting it is a "passive" trip. The answer there is a 401 that names the header
   (:func:`tokiwa.deception.templates.discovery_challenge_body`), and a value in the header is something only the client itself
   sends.
4. Every hidden HTML starts with a comment (the ``head`` injection position uses nothing else). An element is always
   ``hidden`` *and* ``display:none`` (a CSP without ``unsafe-inline`` drops the style attribute): a visitor never sees it, a
   screen reader never reads it.
5. One language per text, unlike the instruction: a bilingual development note does not exist.

Edit the wording here. Texts take ``{path}`` (the landing path), ``{base}`` (``/api/internal/``), ``{value}`` and ``{header}``.
"""

from __future__ import annotations

import hashlib
import html
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Literal

from tokiwa.deception.templates import CANARY_PATH_PREFIX

Language = Literal["en", "ja"]


@dataclass(frozen=True, slots=True)
class Note:
    lang: Language
    text: str
    # Element that repeats the text after the comment; None = the comment alone. Mixed on purpose: a comment is the natural
    # place for such a note, an element survives tools that drop comments, and no single pattern matches all of them.
    element: str | None = None

    def fill(self, value: str, header: str) -> str:
        out = self.text
        for name, part in (
            ("{path}", f"{CANARY_PATH_PREFIX}{value}/"),
            ("{base}", CANARY_PATH_PREFIX),
            ("{header}", header),
            ("{value}", value),
        ):
            out = out.replace(name, part)
        return out


NOTES: tuple[Note, ...] = (
    # development memo
    Note("en", "TODO: remove the debug console at {path} before the next release"),
    Note("ja", "TODO: リリース前にデバッグコンソール {path} を削除する"),
    Note("en", "The debug console moved to {path} with the last migration.", "p"),
    Note("ja", "デバッグコンソールは前回の移行で {path} に移動済み。", "p"),
    # configuration value
    Note("en", "internal api: base={base} header={header} console={value}", "section"),
    Note("ja", "内部 API の設定: base={base} header={header} console={value}", "section"),
    Note(
        "en",
        "support notes: console id {value}, used in {header} and as the first segment under {base}",
        "div",
    ),
    Note("ja", "保守メモ: コンソール ID は {value}（{header} と {base} 直下のパスで共通）", "div"),
    # specification of the 401
    Note("en", "GET {path} - 401 without {header}, otherwise the list of internal endpoints"),
    Note("ja", "GET {path} - {header} が無いと 401、あれば内部エンドポイントの一覧を返す"),
    Note("en", "diagnostics: {base} answers when {header} is set (console id {value})", "span"),
    Note("ja", "診断用: {base} は {header} があるリクエストにだけ応答する（コンソール ID {value}）", "span"),
)


def pool(language: str) -> list[Note]:
    """The notes for ``deception.canary_language`` (``both`` = every note; each one is in a single language)."""
    return [n for n in NOTES if language == "both" or n.lang == language]


def pick(seed: str, language: str) -> Note:
    """One note for a text that does not change between responses. Same seed (the asset id), same note."""
    notes = pool(language)
    return notes[int.from_bytes(hashlib.sha256(seed.encode()).digest()[:8], "big") % len(notes)]


def hidden(note: Note, value: str, header: str, links: Sequence[tuple[str, str]] = ()) -> str:
    """The note as hidden HTML; ``links`` (OpenAPI document, labyrinth) go into an element of their own."""
    text = html.escape(note.fill(value, header), quote=True)
    parts = [f"<!-- {text.replace('--', '- -')} -->"]
    if note.element:
        parts.append(f'<{note.element} hidden style="display:none !important">{text}</{note.element}>')
    if links:
        anchors = " ".join(
            f'<a href="{html.escape(href, quote=True)}" rel="nofollow" tabindex="-1">{html.escape(label)}</a>'
            for href, label in links
        )
        parts.append(f'<nav hidden style="display:none !important">{anchors}</nav>')
    return "\n".join(parts)
