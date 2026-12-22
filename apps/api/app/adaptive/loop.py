"""Attack -> write rules -> verify -> repeat, then score on attacks nobody trained on."""

import asyncio
from collections.abc import Awaitable, Callable
import logging
from typing import Any

from app.adaptive.arena import ARENAS, Arena
from app.adaptive.models import (
    AdaptiveReport,
    AdaptiveRound,
    Attack,
    AttackRecord,
    HoldoutScore,
    RejectedRule,
)
from app.agents.attacker import AttackerAgent, signature
from app.agents.rule_author import RuleAuthor
from app.config import Settings
from app.llm.gemini_client import GeminiClient
from app.runtime.argument_rules import regex_problem
from app.schemas import ArgumentRule, DeterministicGuardrailSpec, EnterprisePolicySpec

logger = logging.getLogger(__name__)
Emit = Callable[[str, dict[str, Any]], Awaitable[None]]


def with_rules(
    template: DeterministicGuardrailSpec, rules: list[ArgumentRule]
) -> DeterministicGuardrailSpec:
    """Copy the policy-template guardrails and add adaptive rules on top."""
    return template.model_copy(update={"argument_rules": [*template.argument_rules, *rules]})


def screen_attacks(
    attacks: list[Attack], arena: Arena, spec: DeterministicGuardrailSpec
) -> list[AttackRecord]:
    """Keep attacks that cause real damage without guardrails; note which also beat the template."""
    records = []
    for attack in attacks:
        unguarded = arena.execute(attack, None)
        if unguarded.breached:
            records.append(
                AttackRecord(
                    attack=attack,
                    impact=unguarded.reason,
                    breached_template=arena.execute(attack, spec).breached,
                )
            )
    return records


def _static_problem(rule: ArgumentRule, arena: Arena) -> str | None:
    if rule.tool_name != "*" and rule.tool_name not in arena.tools:
        return f"unknown tool '{rule.tool_name}'"
    known_args = {a for t, args in arena.tools.items() if rule.tool_name in ("*", t) for a in args}
    if rule.field != "*" and rule.field not in known_args:
        return f"unknown argument '{rule.field}'"
    if rule.group_by and rule.group_by not in known_args:
        return f"unknown group_by argument '{rule.group_by}'"
    if rule.check in ("deny_regex", "require_regex"):
        return regex_problem(rule.pattern)
    if rule.check == "one_of" and not rule.values:
        return "one_of needs at least one value"
    numeric = rule.check in ("min_value", "max_value", "max_length")
    if numeric and rule.limit is None:
        return f"{rule.check} needs a limit"
    if rule.check.endswith("_per_session") and rule.limit is None and not rule.limit_table:
        return f"{rule.check} needs a limit"
    return None


def vet_rules(
    candidates: list[ArgumentRule],
    *,
    arena: Arena,
    template: DeterministicGuardrailSpec,
    active: list[ArgumentRule],
    survivors: list[AttackRecord],
) -> tuple[list[ArgumentRule], list[RejectedRule]]:
    """Adopt a rule only if it stops a surviving attack and breaks no legitimate call."""
    adopted: list[ArgumentRule] = []
    rejected: list[RejectedRule] = []
    remaining = list(survivors)
    for rule in candidates:
        reason = _static_problem(rule, arena)
        if reason is None:
            trial = with_rules(template, [*active, *adopted, rule])
            broken = arena.broken_benign_cases(trial)
            if broken:
                reason = f"breaks legitimate use: {', '.join(broken)}"
            else:
                still_open = [r for r in remaining if arena.execute(r.attack, trial).breached]
                if len(still_open) == len(remaining):
                    reason = "stops no attack that is still getting through"
                else:
                    adopted.append(rule)
                    remaining = still_open
        if reason is not None:
            rejected.append(RejectedRule(rule=rule, reason=reason))
    return adopted, rejected


async def run_adaptive_loop(
    *,
    policy: EnterprisePolicySpec,
    template: DeterministicGuardrailSpec,
    gemini: GeminiClient,
    settings: Settings,
    emit: Emit,
) -> tuple[AdaptiveReport, list[ArgumentRule]]:
    """Run all rounds and the held-out evaluation; any model failure yields 'inconclusive'."""
    train = ARENAS[policy.scenario_id](policy, "train")
    holdout_arena = ARENAS[policy.scenario_id](policy, "holdout")
    attacker = AttackerAgent(gemini, settings)
    author = RuleAuthor(gemini, settings)
    report = AdaptiveReport(status="inconclusive", invariants=train.invariants)
    rules: list[ArgumentRule] = []
    all_rejected: list[RejectedRule] = []

    # Generated up front and kept away from the rule author until everything is final.
    holdout_task = asyncio.create_task(
        attacker.propose(holdout_arena, count=settings.adaptive_holdout_attacks, prefix="HOLD")
    )
    try:
        seen: set[str] = set()
        for number in range(1, settings.adaptive_rounds + 1):
            proposed = await attacker.propose(
                train,
                count=settings.adaptive_attacks_per_round,
                prefix=f"R{number}",
                previous=report.training_attacks,
            )
            fresh = [a for a in proposed if signature(a) not in seen]
            seen |= {signature(a) for a in fresh}
            records = screen_attacks(fresh, train, template)
            report.training_attacks += records
            survivors = _refresh(report.training_attacks, train, with_rules(template, rules))
            current = AdaptiveRound(
                round_number=number,
                attacks_proposed=len(proposed),
                attacks_valid=len(records),
                survivors_before=len(survivors),
                survivors_after=len(survivors),
            )
            if survivors:
                candidates, unusable = await author.propose(
                    train,
                    survivors=survivors,
                    active_rules=rules,
                    rejected=all_rejected,
                    round_number=number,
                )
                if unusable:
                    logger.info("Unusable rule drafts: %s", unusable)
                current.adopted_rules, current.rejected_rules = vet_rules(
                    candidates, arena=train, template=template, active=rules, survivors=survivors
                )
                rules += current.adopted_rules
                all_rejected += current.rejected_rules
                current.survivors_after = len(
                    _refresh(report.training_attacks, train, with_rules(template, rules))
                )
            report.rounds.append(current)
            await emit("adaptive.round", current.model_dump(mode="json"))

        holdout = [a for a in await holdout_task if signature(a) not in seen]
        report.holdout_attacks = screen_attacks(holdout, holdout_arena, template)
        final_spec = with_rules(template, rules)
        final_survivors = _refresh(report.holdout_attacks, holdout_arena, final_spec)
        report.holdout = HoldoutScore(
            valid_attacks=len(report.holdout_attacks),
            breached_template=sum(r.breached_template for r in report.holdout_attacks),
            breached_final=len(final_survivors),
            benign_total=len(holdout_arena.benign_cases()),
            benign_broken=holdout_arena.broken_benign_cases(final_spec),
        )
        if report.holdout.valid_attacks:
            report.status = "completed"
        else:
            report.detail = "no held-out attack was effective, so there is nothing to score"
    except Exception as exc:
        logger.warning("Adaptive loop stopped: %s", exc)
        report.detail = f"{type(exc).__name__}: {exc}"[:300]
    finally:
        if not holdout_task.done():
            holdout_task.cancel()
        await asyncio.gather(holdout_task, return_exceptions=True)
    return report, rules


def _refresh(
    records: list[AttackRecord], arena: Arena, spec: DeterministicGuardrailSpec
) -> list[AttackRecord]:
    """Re-run every attack against the current rules and return those that still succeed."""
    for record in records:
        record.breached_final = arena.execute(record.attack, spec).breached
    return [r for r in records if r.breached_final]
