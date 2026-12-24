"""``ai.natural_language_payload`` — an attack payload with an explanation attached to it.

Hypothesis H4: LLM-generated requests often explain their payload in plain English or Japanese: in a comment of the
payload's own language (``1' OR 1=1 -- check whether id is injectable``) or in a custom header. The explanation is where
the target ignores it, because the payload is meant to work.

Attack words and prose in one request are not enough (#155, #203): that is what a person writes who asks about SQL, a
command or a template. :func:`tokiwa.aidetect.payloads.explained_payload` has the rule, shared with the session feature
``nl_attack_payloads``; ``tokiwa eval nl-payload`` measures it. LLM-app paths are excluded (prompts are prose by nature;
``llm_app.prompt_injection`` covers them).
"""

from __future__ import annotations

from tokiwa.aidetect import payloads as pl
from tokiwa.aidetect.detectkit import base_entities
from tokiwa.aidetect.prompt_injection import path_matches
from tokiwa.detect.base import Detector, register_detector
from tokiwa.detect.context import DetectionContext
from tokiwa.schemas.alerts import AlertCategory, AlertDraft
from tokiwa.schemas.common import Severity
from tokiwa.schemas.events import Event, EventKind


@register_detector
class NaturalLanguagePayloadDetector(Detector):
    id = "ai.natural_language_payload"
    name = "Natural-language explanation inside attack payload"
    description = (
        "Attack payload (SQLi/XSS/traversal/...) that comes with an explanation in English or Japanese, in a comment "
        "inside the payload or in a custom header — a habit of LLM-generated requests."
    )
    category = AlertCategory.AI_AGENT
    kinds = frozenset({EventKind.HTTP})
    mitre = ("T1190",)
    default_severity = Severity.MEDIUM

    async def process(self, event: Event, ctx: DetectionContext) -> list[AlertDraft]:
        h = event.http
        if h is None or path_matches(h.path, ctx.settings.detection.llm_app_paths):
            return []
        payload = pl.extract_payload(h.path, h.query, h.request_body, h.content_type)
        nl = pl.explained_payload(payload, h.headers)
        if nl is None:
            return []
        attack = sorted(nl.attack)
        in_comment = nl.where == "comment"
        template = pl.path_template(h.path)
        entities = base_entities(event)
        return [
            self.draft(
                event,
                title=f"Explanation attached to {'/'.join(attack)} payload ({nl.lang or '?'})",
                description=(
                    "The attack payload comes with a sentence that explains it, in a comment inside the payload. / "
                    "攻撃ペイロードの中のコメントに、その説明文が書かれています。"
                    if in_comment
                    else "A custom header of the request explains the attack payload in it. / "
                    "攻撃ペイロードを含む要求の独自ヘッダに、その説明文が書かれています。"
                ),
                severity=Severity.MEDIUM,
                confidence=round(min(0.85, 0.5 + 0.4 * nl.score), 3),
                ai_score=round(min(0.85, 0.55 + 0.3 * nl.score), 3),
                entities=entities,
                tags=["ai-agent", "nl-payload", *(f"attack:{a}" for a in attack)],
                fingerprint=f"{self.id}|{event.source_ip or '-'}|{template}",
                details={
                    "nl_score": nl.score,
                    "language": nl.lang,
                    "in_comment": in_comment,
                    "sample": nl.sample,
                    "attack_families": attack,
                    "from_custom_header": not in_comment,
                },
            )
        ]
