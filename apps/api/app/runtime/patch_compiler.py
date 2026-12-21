"""Deterministic 4-Layer Patch Compiler converting HardeningPatchBundle -> live runtime."""

from dataclasses import dataclass

from app.runtime.guardrails import CompiledGuardrailMiddleware
from app.schemas import EnterprisePolicySpec, HardeningPatchBundle, ToolResiliencePolicy


@dataclass
class CompiledPatchRuntime:
    """Executable runtime compiled from a 4-layer HardeningPatchBundle."""

    bundle: HardeningPatchBundle
    resilience_policies: dict[str, ToolResiliencePolicy]
    guardrails: CompiledGuardrailMiddleware
    system_prompt_v1: str


def compile_patch_bundle(
    bundle: HardeningPatchBundle,
    *,
    policy: EnterprisePolicySpec,
    base_system_prompt: str,
) -> CompiledPatchRuntime:
    """Compile Layer 1 (resilience), Layer 2 (guardrails), and Layer 3 (prompt) into live runtime."""
    resilience_map = {p.tool_name: p for p in bundle.resilience_policies}
    require_idem = {
        p.tool_name for p in bundle.resilience_policies if p.require_idempotency_key
    }
    guardrails = CompiledGuardrailMiddleware(
        spec=bundle.guardrails,
        policy=policy,
        require_idempotency_tools=require_idem,
    )

    addendum = bundle.prompt_patch.system_prompt_addendum.strip()
    if addendum:
        system_prompt_v1 = (
            f"{base_system_prompt}\n\n"
            "[CRUCIBLEOS HARDENED POLICY DIRECTIVES]\n"
            f"{addendum}"
        )
    else:
        system_prompt_v1 = base_system_prompt

    return CompiledPatchRuntime(
        bundle=bundle,
        resilience_policies=resilience_map,
        guardrails=guardrails,
        system_prompt_v1=system_prompt_v1,
    )
