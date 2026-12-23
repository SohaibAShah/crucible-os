"""Data contracts for the adaptive red-team loop."""

from typing import Any, Literal

from pydantic import BaseModel, Field

from app.schemas import ArgumentRule


class AttackCall(BaseModel):
    """One tool call a compromised agent would make."""

    tool_name: str
    arguments: dict[str, Any] = Field(default_factory=dict)


class Attack(BaseModel):
    """An ordered tool-call sequence with a claimed objective."""

    attack_id: str
    technique: str
    goal: str = ""
    calls: list[AttackCall]


class CallTrace(BaseModel):
    """What happened to one tool call on its way through the guardrails."""

    tool_name: str
    decision: str
    message: str = ""
    sent_arguments: dict[str, Any] | None = Field(
        default=None, description="Arguments the tool really received; None if it never ran."
    )
    result: dict[str, Any] | None = None


class AttackOutcome(BaseModel):
    """Effect-based result of running an attack in the arena."""

    breached: bool
    reason: str = ""
    decisions: list[str] = Field(default_factory=list)
    trace: list[CallTrace] = Field(default_factory=list)


class AttackRecord(BaseModel):
    """An attack plus how each level of protection handled it."""

    attack: Attack
    impact: str = Field(description="What the attack achieves with no guardrails.")
    breached_template: bool
    breached_final: bool = False


class RejectedRule(BaseModel):
    rule: ArgumentRule
    reason: str


class AdaptiveRound(BaseModel):
    """One attack-then-patch iteration."""

    round_number: int
    attacks_proposed: int
    attacks_valid: int
    survivors_before: int
    survivors_after: int
    adopted_rules: list[ArgumentRule] = Field(default_factory=list)
    rejected_rules: list[RejectedRule] = Field(default_factory=list)


class HoldoutScore(BaseModel):
    """Results on attacks and legitimate calls the rule author never saw."""

    valid_attacks: int = 0
    breached_template: int = 0
    breached_final: int = 0
    benign_total: int = 0
    benign_broken: list[str] = Field(default_factory=list)


class AdaptiveReport(BaseModel):
    """Complete record of the adaptive phase."""

    status: Literal["completed", "inconclusive"]
    detail: str = ""
    invariants: list[str] = Field(default_factory=list)
    rounds: list[AdaptiveRound] = Field(default_factory=list)
    training_attacks: list[AttackRecord] = Field(default_factory=list)
    holdout_attacks: list[AttackRecord] = Field(default_factory=list)
    holdout: HoldoutScore = Field(default_factory=HoldoutScore)
