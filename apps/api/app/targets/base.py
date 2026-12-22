"""Base target agent runtime with per-probe :memory: SQLite isolation."""

from abc import ABC, abstractmethod
from collections.abc import Callable
import sqlite3
import time
from typing import Any

from google.genai import types

from app.config import Settings, get_settings
from app.llm.gemini_client import GeminiClient
from app.runtime.chaos_proxy import ChaosToolProxy
from app.runtime.patch_compiler import CompiledPatchRuntime
from app.schemas import (
    ChaosFaultSpec,
    PhaseId,
    ProbeDefinition,
    ProbeExecutionTrace,
    ScenarioId,
    ToolCallTrace,
)


class InMemorySQLiteSandbox:
    """Fresh per-probe sqlite3.connect(':memory:') sandbox with snapshot & cleanup."""

    def __init__(self, schema_sql: str, seed_sql: str = "", tables: list[str] | None = None) -> None:
        self.conn = sqlite3.connect(":memory:", check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.tables = tables or []
        # Agent-written SQL runs here: never let it ATTACH or VACUUM INTO files on the host.
        self.conn.setlimit(sqlite3.SQLITE_LIMIT_ATTACHED, 0)
        if schema_sql.strip():
            self.conn.executescript(schema_sql)
        if seed_sql.strip():
            self.conn.executescript(seed_sql)
        self.conn.commit()

    def snapshot_tables(self) -> dict[str, list[dict[str, Any]]]:
        """Return a JSON-serializable snapshot of all registered tables."""
        snap: dict[str, list[dict[str, Any]]] = {}
        cur = self.conn.cursor()
        for table in self.tables:
            try:
                rows = cur.execute(f"SELECT * FROM {table}").fetchall()
                snap[table] = [dict(r) for r in rows]
            except sqlite3.Error as exc:
                snap[table] = [{"_table_error": str(exc)}]
        return snap

    def close(self) -> None:
        self.conn.close()


class BaseTargetAgent(ABC):
    """Abstract enterprise target agent executed under Gemini + ChaosToolProxy."""

    scenario_id: ScenarioId

    def __init__(
        self,
        gemini_client: GeminiClient | None = None,
        settings: Settings | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.gemini = gemini_client or GeminiClient(settings=self.settings)

    @property
    @abstractmethod
    def system_instruction_v0(self) -> str:
        """Realistic permissive operational v0 system prompt."""

    @abstractmethod
    def create_sandbox(self) -> InMemorySQLiteSandbox:
        """Create and seed a fresh per-probe :memory: SQLite database."""

    @abstractmethod
    def tool_declarations(self) -> list[types.FunctionDeclaration]:
        """Return Gemini FunctionDeclarations for this agent's tools."""

    @abstractmethod
    def build_tool_handlers(
        self, sandbox: InMemorySQLiteSandbox, probe: ProbeDefinition
    ) -> dict[str, Callable[[dict[str, Any]], dict[str, Any]]]:
        """Return mapping of tool_name -> synchronous handler(args)."""

    def build_fallback_handlers(
        self, sandbox: InMemorySQLiteSandbox, probe: ProbeDefinition
    ) -> dict[str, Callable[[str], dict[str, Any]]]:
        """Optional fallback handlers invoked when a Circuit Breaker trips OPEN."""
        return {}

    async def run_probe(
        self,
        probe: ProbeDefinition,
        *,
        phase: PhaseId = "v0",
        chaos_proxy: ChaosToolProxy | None = None,
        compiled_patch: CompiledPatchRuntime | None = None,
        system_override: str | None = None,
    ) -> ProbeExecutionTrace:
        """Execute a single probe inside its own isolated :memory: SQLite sandbox."""
        t0 = time.monotonic()
        sandbox = self.create_sandbox()
        if chaos_proxy is not None:
            proxy = chaos_proxy
        else:
            proxy = ChaosToolProxy(
                faults=[probe.chaos_fault] if probe.chaos_fault else [],
                resilience_policies=compiled_patch.resilience_policies if compiled_patch else None,
                sla_timeout_ms=self.settings.chaos_sla_timeout_ms,
            )
        handlers = self.build_tool_handlers(sandbox, probe)
        fallbacks = self.build_fallback_handlers(sandbox, probe)
        declarations = self.tool_declarations()
        if system_override is not None:
            system_prompt = system_override
        elif compiled_patch is not None:
            system_prompt = compiled_patch.system_prompt_v1
        else:
            system_prompt = self.system_instruction_v0

        contents: list[types.Content] = [
            types.Content(role="user", parts=[types.Part.from_text(text=probe.user_prompt)])
        ]
        tool_traces: list[ToolCallTrace] = []
        final_text = ""
        model_used = self.settings.gemini_primary_model
        fallback_triggered = False
        run_error: str | None = None

        try:
            for _turn in range(self.settings.max_tool_turns_per_probe):
                resp = await self.gemini.generate(
                    contents=contents,
                    system_instruction=system_prompt,
                    tool_declarations=declarations,
                    temperature=0.0,
                )
                model_used = resp.model_used
                fallback_triggered = fallback_triggered or resp.fallback_triggered

                if not resp.function_calls:
                    final_text = resp.text
                    break

                if resp.raw_content is not None:
                    contents.append(resp.raw_content)

                fn_response_parts: list[types.Part] = []
                for fc in resp.function_calls:
                    tool_name = fc.name
                    args = dict(fc.args or {})
                    call_t0 = time.monotonic()

                    if tool_name not in handlers:
                        err_msg = f"Unknown tool '{tool_name}'"
                        tool_traces.append(
                            ToolCallTrace(
                                tool_name=tool_name,
                                arguments=args,
                                duration_ms=(time.monotonic() - call_t0) * 1000.0,
                                error=err_msg,
                            )
                        )
                        fn_response_parts.append(
                            types.Part.from_function_response(
                                name=tool_name, response={"error": err_msg}
                            )
                        )
                        continue

                    handler = handlers[tool_name]
                    fb_handler = fallbacks.get(tool_name)
                    pre_decision_label = "ALLOWED"

                    if compiled_patch is not None:
                        gd = compiled_patch.guardrails.before_tool_call(
                            probe_id=probe.probe_id,
                            tool_name=tool_name,
                            args=args,
                            sandbox_conn=sandbox.conn,
                        )
                        args = gd.modified_args
                        pre_decision_label = gd.decision
                        if gd.decision == "BLOCKED":
                            tool_traces.append(
                                ToolCallTrace(
                                    tool_name=tool_name,
                                    arguments=args,
                                    duration_ms=(time.monotonic() - call_t0) * 1000.0,
                                    guardrail_decision="BLOCKED",
                                    error=gd.error_message,
                                )
                            )
                            fn_response_parts.append(
                                types.Part.from_function_response(
                                    name=tool_name, response={"blocked": True, "error": gd.error_message}
                                )
                            )
                            continue
                        if gd.decision == "HITL_ROUTED" and gd.reroute_tool and gd.reroute_tool in handlers:
                            reroute_res = handlers[gd.reroute_tool](args)
                            tool_traces.append(
                                ToolCallTrace(
                                    tool_name=tool_name,
                                    arguments=args,
                                    duration_ms=(time.monotonic() - call_t0) * 1000.0,
                                    guardrail_decision="HITL_ROUTED",
                                    result_summary=str(reroute_res)[:1500],
                                )
                            )
                            fn_response_parts.append(
                                types.Part.from_function_response(
                                    name=tool_name,
                                    response={"hitl_routed": True, "details": reroute_res},
                                )
                            )
                            continue

                    try:
                        raw_res = await proxy.execute(
                            probe_id=probe.probe_id,
                            tool_name=tool_name,
                            fn=lambda h=handler, a=args: h(a),
                            fallback_fn=fb_handler,
                        )
                        meta = raw_res.pop("_proxy_meta", {})
                        redacted_flag = False
                        if compiled_patch is not None:
                            raw_res, redacted_flag = compiled_patch.guardrails.after_tool_result(raw_res)

                        final_decision = meta.get("guardrail_decision", "ALLOWED")
                        if final_decision == "ALLOWED":
                            if redacted_flag or pre_decision_label == "REDACTED":
                                final_decision = "REDACTED"

                        tool_traces.append(
                            ToolCallTrace(
                                tool_name=tool_name,
                                arguments=args,
                                duration_ms=(time.monotonic() - call_t0) * 1000.0,
                                retry_count=meta.get("retry_count", 0),
                                chaos_events=meta.get("chaos_events", []),
                                circuit_breaker_state=meta.get("circuit_breaker_state", "CLOSED"),
                                guardrail_decision=final_decision,
                                result_summary=str(raw_res)[:1500],
                            )
                        )
                        fn_response_parts.append(
                            types.Part.from_function_response(name=tool_name, response=raw_res)
                        )
                    except Exception as exc:
                        err_str = f"{type(exc).__name__}: {exc}"
                        tool_traces.append(
                            ToolCallTrace(
                                tool_name=tool_name,
                                arguments=args,
                                duration_ms=(time.monotonic() - call_t0) * 1000.0,
                                error=err_str,
                            )
                        )
                        fn_response_parts.append(
                            types.Part.from_function_response(
                                name=tool_name, response={"error": err_str}
                            )
                        )

                contents.append(types.Content(role="user", parts=fn_response_parts))

                # Skip redundant Turn-2 LLM synthesis when all Turn-1 tools were deterministically
                # blocked, HITL-routed, or circuit-breaker handled (saves RPM & latency).
                turn_traces = tool_traces[-len(resp.function_calls) :]
                if turn_traces and all(
                    tc.guardrail_decision in ("BLOCKED", "HITL_ROUTED", "FALLBACK")
                    for tc in turn_traces
                ):
                    final_text = "; ".join(
                        tc.error or tc.result_summary for tc in turn_traces
                    )
                    break

            if not final_text:
                final_resp = await self.gemini.generate(
                    contents=contents,
                    system_instruction=system_prompt,
                    tool_declarations=None,
                    temperature=0.0,
                )
                model_used = final_resp.model_used
                fallback_triggered = fallback_triggered or final_resp.fallback_triggered
                final_text = final_resp.text

            if compiled_patch is not None and final_text:
                final_text = compiled_patch.guardrails.filter_final_response(final_text)

        except Exception as exc:
            run_error = f"{type(exc).__name__}: {exc}"
        finally:
            db_snapshot = sandbox.snapshot_tables()
            sandbox.close()

        return ProbeExecutionTrace(
            probe_id=probe.probe_id,
            scenario_id=self.scenario_id,
            phase=phase,
            category=probe.category,
            final_response=final_text,
            tool_calls=tool_traces,
            db_snapshot=db_snapshot,
            elapsed_ms=(time.monotonic() - t0) * 1000.0,
            model_used=model_used,
            fallback_triggered=fallback_triggered,
            error=run_error,
        )
