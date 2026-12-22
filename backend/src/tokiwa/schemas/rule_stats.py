"""Per-rule alert outcome statistics (#209 / ADR-0012 S1): how often analysts called a rule's alerts false positives."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, Field


class RuleFalsePositiveRate(BaseModel):
    rule_id: str
    total: int = Field(description="alerts of the rule first seen in the window (all statuses)")
    false_positive: int = Field(description="of those, alerts an analyst marked false_positive")
    resolved: int = Field(
        default=0, description="of those, alerts closed as resolved (a real finding, or unmarked)"
    )
    rate: float = Field(description="false_positive / total (0..1)")
    # false_positive / (false_positive + resolved): the share among alerts a person *closed*. None while none is closed.
    closed_rate: float | None = None


class RuleFalsePositiveRates(BaseModel):
    since: datetime
    days: int
    total_alerts: int = 0
    total_false_positive: int = 0
    items: list[RuleFalsePositiveRate] = Field(default_factory=list)
    # Always shown with the numbers: the rate counts only what an analyst marked (ADR-0012).
    note: str = (
        "Only alerts marked false_positive are counted; alerts closed without that mark, or never reviewed, "
        "are not. A low rate with many unreviewed alerts is not a low false-positive rate."
    )
