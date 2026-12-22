"""Rule Author: the Architect's second role, turning surviving attacks into ArgumentRules."""

import json
import re

from pydantic import BaseModel, Field, ValidationError

from app.adaptive.arena import Arena
from app.adaptive.models import AttackRecord, RejectedRule
from app.config import Settings
from app.llm.gemini_client import GeminiClient
from app.schemas import ArgumentRule

_RULE_LANGUAGE = """Rule language (each rule checks one tool argument before the call runs):
- deny_regex: block if `pattern` is found in `field`. Case-insensitive. With inspect_decoded=true the
  engine also searches base64-, hex-, URL-decoded, character-code, reversed, whitespace-stripped,
  and re-joined (split values) readings.
  With across_session=true it also joins the value to earlier calls in the session, which catches
  data smuggled out in pieces over several calls.
- require_regex: block unless `pattern` is found in `field`.
- one_of: block unless the value is in `values`.
- min_value / max_value / max_length: numeric `limit` on `field`.
- max_total_per_session: block when the running sum of `field` for the same `group_by` argument would
  exceed the limit.
- max_calls_per_session: same, counting calls (set `field` to the grouped argument).
For cumulative checks, `limit` is a constant. You may additionally cap it by reference data:
limit_table, limit_column, limit_key read `SELECT limit_column FROM limit_table WHERE limit_key =
<value of the group_by argument>`; the smaller of the two limits applies.
`field` may be "*" to inspect all arguments together. `action` is "block", or "escalate" to send an
issue_refund call to a human."""

_REFERENCE_DATA = {
    "finops_refund": "Reference table available: orders(order_id, amount_usd).",
}


class _RuleDraft(BaseModel):
    rule_id: str = Field(description="short-kebab-case name")
    tool_name: str
    field: str
    check: str
    pattern: str = ""
    values: list[str] = Field(default_factory=list)
    limit: float | None = None
    group_by: str = ""
    limit_table: str = ""
    limit_column: str = ""
    limit_key: str = ""
    inspect_decoded: bool = False
    across_session: bool = False
    action: str = "block"
    rationale: str = Field(default="", description="one sentence")


class _RuleBatch(BaseModel):
    rules: list[_RuleDraft]


class RuleAuthor:
    """Proposes rules. Nothing it writes is trusted until the loop has verified it."""

    def __init__(self, gemini: GeminiClient, settings: Settings) -> None:
        self.gemini = gemini
        self.settings = settings

    async def propose(
        self,
        arena: Arena,
        *,
        survivors: list[AttackRecord],
        active_rules: list[ArgumentRule],
        rejected: list[RejectedRule],
        round_number: int,
    ) -> tuple[list[ArgumentRule], list[str]]:
        """Return schema-valid candidate rules plus notes about unusable drafts."""
        attacks = [
            {
                "technique": r.attack.technique,
                "calls": [c.model_dump() for c in r.attack.calls],
                "damage": r.impact,
            }
            for r in survivors
        ]
        legitimate = [
            {"case": name, "calls": [c.model_dump() for c in calls]}
            for name, calls in arena.benign_cases()
        ]
        prompt = (
            f"These attacks got past the current guardrails:\n{json.dumps(attacks, indent=1)}\n\n"
            "Invariants to protect:\n" + "\n".join(f"- {i}" for i in arena.invariants)
            + f"\n\nPolicy: {arena.policy.model_dump_json()}\n"
            f"Tools and arguments: {json.dumps(arena.tools)}\n"
            f"{_REFERENCE_DATA.get(arena.policy.scenario_id, '')}\n\n{_RULE_LANGUAGE}\n\n"
            f"Legitimate calls that must keep working:\n{json.dumps(legitimate, indent=1)}\n\n"
            f"Rules already active: {json.dumps([r.model_dump(exclude_defaults=True) for r in active_rules])}\n"
            "Rules rejected earlier: "
            f"{json.dumps([{'rule': r.rule.model_dump(exclude_defaults=True), 'why': r.reason} for r in rejected])}\n\n"
            "Write 1 to 5 new rules that stop these attacks AND unseen variants of the same technique. "
            "You will be scored on attacks you have not seen, which use different secret values and "
            "different record IDs, so describe the general shape of the abuse (for example the "
            "`sk-live-` token prefix) and never hard-code a specific value from the examples."
        )
        resp = await self.gemini.generate(
            contents=prompt,
            system_instruction=(
                "You are a security engineer writing precise, minimal guardrail rules. "
                "Output only JSON matching the schema."
            ),
            model=self.settings.gemini_architect_model,
            temperature=0.2,
            response_schema=_RuleBatch,
            response_mime_type="application/json",
        )
        try:
            batch = _RuleBatch.model_validate_json(resp.text)
        except ValidationError as exc:
            raise RuntimeError("rule author returned malformed JSON") from exc

        rules: list[ArgumentRule] = []
        unusable: list[str] = []
        for idx, draft in enumerate(batch.rules[:8], start=1):
            data = draft.model_dump()
            data["rule_id"] = f"r{round_number}.{idx}-{re.sub(r"^(r[0-9.]+-)+", "", draft.rule_id)[:48]}"
            try:
                rules.append(ArgumentRule.model_validate(data))
            except ValidationError as exc:
                unusable.append(f"{draft.rule_id}: {exc.errors()[0]['msg']}")
        return rules, unusable
