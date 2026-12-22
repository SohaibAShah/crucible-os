"""Async Google Gemini client wrapper with deterministic temperature=0.0 and 429 fallback."""

import asyncio
from dataclasses import dataclass
import re
from typing import Any

from google import genai
from google.genai import types
from google.genai.errors import APIError

from app.config import Settings, get_settings
from app.llm.pacer import ModelPacer, OnWait, shared_pacer


@dataclass
class GeminiResponse:
    """Normalized Gemini response containing extracted text and function calls."""

    text: str
    function_calls: list[Any]
    raw_content: types.Content | None
    model_used: str
    fallback_triggered: bool


def _is_rate_limit_error(exc: Exception) -> bool:
    """Return True if the exception represents an HTTP 429 / RESOURCE_EXHAUSTED error."""
    if isinstance(exc, APIError):
        code = getattr(exc, "code", None)
        status = getattr(exc, "status", None)
        if code == 429 or status == "RESOURCE_EXHAUSTED":
            return True
    msg = str(exc).upper()
    return "429" in msg or "RESOURCE_EXHAUSTED" in msg


def _extract_retry_delay_s(exc: Exception) -> float | None:
    """Parse Google API retryDelay (e.g. '18s') if it is at most a minute."""
    m = re.search(r"retry in (\d+(?:\.\d+)?)s", str(exc), re.IGNORECASE)
    if m:
        val = float(m.group(1))
        if 0 < val <= 61.0:
            return val
    return None


REQUEST_TIMEOUT_S = 12.0
RETRY_PASS_DELAY_S = 2.0


class GeminiClient:
    """Async wrapper over google-genai with automatic flash -> flash-lite 429 fallback."""

    def __init__(
        self,
        settings: Settings | None = None,
        client: Any | None = None,
        pacer: ModelPacer | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self._client = client
        self.quota_429_count = 0
        self.fallback_invocations = 0
        rpm = self.settings.gemini_rpm_per_model
        # An injected client is not the real API key, so it must not share the process-wide state.
        self.pacer = pacer or (ModelPacer(rpm) if client is not None else shared_pacer(rpm))
        self.on_wait: OnWait | None = None

    @property
    def daily_quota_exhausted(self) -> bool:
        """Whether no configured model has daily quota left."""
        return self.pacer.exhausted(self._models(self.settings.gemini_primary_model))

    def _models(self, first: str) -> list[str]:
        """Models to try, in order, without blanks or duplicates."""
        extras = (self.settings.gemini_fallback_model, self.settings.gemini_overflow_model)
        return list(dict.fromkeys(m for m in (first, *extras) if m))

    def _get_client(self) -> Any:
        if self._client is None:
            key = self.settings.resolved_gemini_key
            if not key:
                raise RuntimeError("GEMINI_API_KEY is not configured.")
            self._client = genai.Client(api_key=key)
        return self._client

    async def generate(
        self,
        *,
        contents: list[types.Content] | str,
        system_instruction: str,
        tool_declarations: list[types.FunctionDeclaration] | None = None,
        model: str | None = None,
        temperature: float = 0.0,
        thinking_budget: int | None = None,
        response_schema: Any | None = None,
        response_mime_type: str | None = None,
    ) -> GeminiResponse:
        """Call Gemini asynchronously, falling back on 429 / RESOURCE_EXHAUSTED."""
        primary_model = model or self.settings.gemini_primary_model
        candidates_models = self._models(primary_model)

        config_kwargs: dict[str, Any] = {
            "system_instruction": system_instruction,
            "temperature": temperature,
        }
        if thinking_budget is not None:
            config_kwargs["thinking_config"] = types.ThinkingConfig(thinking_budget=thinking_budget)
        if tool_declarations:
            config_kwargs["tools"] = [types.Tool(function_declarations=tool_declarations)]
            config_kwargs["automatic_function_calling"] = types.AutomaticFunctionCallingConfig(
                disable=True
            )
        if response_schema is not None:
            config_kwargs["response_schema"] = response_schema
        if response_mime_type is not None:
            config_kwargs["response_mime_type"] = response_mime_type

        config = types.GenerateContentConfig(**config_kwargs)
        client = self._get_client()

        # Try every model once, then make one more pass: a slow or overloaded model usually
        # recovers within seconds, and giving up would leave the probe ungraded.
        last_exc: Exception | None = None
        for attempt_pass in range(2):
            if attempt_pass:
                await asyncio.sleep(RETRY_PASS_DELAY_S)
            untried = list(candidates_models)
            while untried:
                if self.pacer.exhausted(untried) and not self.pacer.exhausted(candidates_models):
                    break
                mname = await self.pacer.acquire(untried, self.on_wait)
                untried.remove(mname)
                try:
                    resp = await asyncio.wait_for(
                        client.aio.models.generate_content(
                            model=mname,
                            contents=contents,
                            config=config,
                        ),
                        timeout=REQUEST_TIMEOUT_S,
                    )
                    return self._normalize_response(
                        resp,
                        model_used=mname,
                        fallback_triggered=(mname != primary_model or last_exc is not None),
                    )
                except Exception as exc:
                    last_exc = exc
                    if _is_rate_limit_error(exc):
                        self.quota_429_count += 1
                        if "PerDay" in str(exc):
                            self.pacer.mark_daily_exhausted(mname)
                        else:
                            self.pacer.block(mname, _extract_retry_delay_s(exc) or RETRY_PASS_DELAY_S)
                    elif not isinstance(exc, asyncio.TimeoutError) and "503" not in str(exc):
                        raise
                    self.fallback_invocations += 1

        assert last_exc is not None
        raise last_exc

    @staticmethod
    def _normalize_response(resp: Any, *, model_used: str, fallback_triggered: bool) -> GeminiResponse:
        raw_content: types.Content | None = None
        candidates = getattr(resp, "candidates", None) or []
        if candidates and getattr(candidates[0], "content", None) is not None:
            raw_content = candidates[0].content

        function_calls = list(getattr(resp, "function_calls", None) or [])
        text = ""
        if raw_content and raw_content.parts:
            text = "".join(getattr(p, "text", "") or "" for p in raw_content.parts if getattr(p, "text", None))
        elif not function_calls:
            try:
                text = resp.text or ""
            except Exception:
                text = ""

        return GeminiResponse(
            text=text,
            function_calls=function_calls,
            raw_content=raw_content,
            model_used=model_used,
            fallback_triggered=fallback_triggered,
        )
