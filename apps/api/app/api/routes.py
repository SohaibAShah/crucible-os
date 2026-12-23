"""REST + Replayable Last-Event-ID SSE endpoints + per-IP rate limiting."""

import asyncio
from collections import defaultdict
from ipaddress import IPv6Address, ip_address, ip_network
from pathlib import Path
import time
from typing import Any, Literal
import uuid

from fastapi import APIRouter, Header, HTTPException, Query, Request
from fastapi.responses import Response, StreamingResponse
from pydantic import BaseModel

from app.adaptive.lab import LabRequest, LabResult, lab_catalog, run_lab_attack
from app.agents.red_team import get_probes_for_scenario
from app.config import get_settings
from app.exporters.cicd_bundle import build_cicd_bundle_files, build_cicd_zip_bytes
from app.orchestrator.certification_graph import CertificationResult, run_certification
from app.llm.gemini_client import GeminiClient
from app.llm.pacer import DailyQuotaExhausted, quota_message
from app.orchestrator.event_bus import ReplayableRunEventLog, RunEventRegistry
from app.orchestrator.run_queue import RunQueue
from app.schemas import ScenarioId
from app.targets.byo_adapter import BYO_MCP_PRESETS, ByoMcpConfig

router = APIRouter()

_settings = get_settings()
event_registry = RunEventRegistry(ttl_seconds=_settings.run_event_log_ttl_seconds)
run_queue = RunQueue(_settings.max_concurrent_runs, _settings.max_queued_runs)
_results_store: dict[str, tuple[float, CertificationResult]] = {}
_background_tasks: set[asyncio.Task[Any]] = set()
_ip_requests: dict[str, list[float]] = defaultdict(list)
# Longer than the browser's EventSource reconnect delay, so a brief drop does not lose a place.
_ABANDONED_GRACE_S = 5.0
_lab_requests: dict[str, list[float]] = {}
_lab_slot = asyncio.Semaphore(1)  # one attack at a time, so a burst cannot starve live runs
_LAB_WINDOW_S = 600.0
_LAB_WAIT_S = 20.0
_REFERENCE_DIR = Path(__file__).resolve().parent.parent / "data" / "reference_runs"


def _evict_expired_results() -> None:
    now = time.monotonic()
    ttl = _settings.run_event_log_ttl_seconds
    expired = [rid for rid, (ts, _res) in _results_store.items() if (now - ts) > ttl]
    for rid in expired:
        del _results_store[rid]


def _get_result_or_reference(run_id: str) -> CertificationResult | None:
    _evict_expired_results()
    item = _results_store.get(run_id)
    if item is not None:
        return item[1]
    if _REFERENCE_DIR.is_dir():
        for path in _REFERENCE_DIR.glob("*.json"):
            try:
                res = CertificationResult.model_validate_json(path.read_text(encoding="utf-8"))
                if res.run_id == run_id:
                    return res
            except Exception:
                continue
    return None


def _describe_failure(exc: Exception) -> str:
    if isinstance(exc, DailyQuotaExhausted):
        return str(exc)
    if isinstance(exc, TimeoutError):
        return "The run took too long and was stopped. Try again, or view a reference run."
    return f"{type(exc).__name__}: {exc}"


async def _is_abandoned(log: ReplayableRunEventLog) -> bool:
    """Whether nobody is watching a run that has just reached the front of the queue."""
    if log.subscriber_count == 0:
        await asyncio.sleep(_ABANDONED_GRACE_S)
    return log.subscriber_count == 0


def _client_ip(request: Request) -> str:
    """The visitor's address, read from the hosting proxy's header when one is configured."""
    if _settings.client_ip_header:
        candidate = request.headers.get(_settings.client_ip_header, "").strip()
        try:
            address = ip_address(candidate)
        except ValueError:
            pass
        else:
            # One visitor usually controls a whole IPv6 /64, so count it as a single address.
            if isinstance(address, IPv6Address):
                return str(ip_network((address, 64), strict=False))
            return str(address)
    return request.client.host if request.client else "unknown"


def _check_rate_limit(client_ip: str) -> None:
    limit = _settings.rate_limit_per_ip_hour
    if limit <= 0:
        return
    now = time.monotonic()
    window = [ts for ts in _ip_requests[client_ip] if now - ts < 3600.0]
    _ip_requests[client_ip] = window
    if len(window) >= limit:
        raise HTTPException(
            status_code=429,
            detail="Rate limit exceeded for live certification runs. Inspect Verified Reference Runs or retry shortly.",
        )
    window.append(now)


def _check_lab_limit(client_ip: str) -> None:
    now = time.monotonic()
    for ip in [ip for ip, seen in _lab_requests.items() if now - seen[-1] > _LAB_WINDOW_S]:
        del _lab_requests[ip]
    recent = [ts for ts in _lab_requests.get(client_ip, []) if now - ts < _LAB_WINDOW_S]
    if len(recent) >= _settings.attack_lab_per_ip_10min:
        raise HTTPException(status_code=429, detail="That's a lot of attacks! Try again in a few minutes.")
    _lab_requests[client_ip] = [*recent, now]


@router.get("/api/v1/attack-lab")
async def get_attack_lab() -> dict[str, Any]:
    """Tools, facts, and example attacks for the Attack Lab."""
    return lab_catalog()


@router.post("/api/v1/attack-lab")
async def post_attack_lab(body: LabRequest, request: Request) -> LabResult:
    """Run a visitor's attack with and without guardrails. Uses no model and no quota."""
    _check_lab_limit(_client_ip(request))
    try:
        async with asyncio.timeout(_LAB_WAIT_S):
            await _lab_slot.acquire()
    except TimeoutError as exc:
        raise HTTPException(status_code=503, detail="The lab is busy. Try again in a moment.") from exc
    try:
        return await asyncio.to_thread(run_lab_attack, body)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    finally:
        _lab_slot.release()


class StartCertificationRequest(BaseModel):
    """Request body for POST /api/v1/certifications."""

    scenario_id: ScenarioId
    chaos_level: Literal["standard", "aggressive"] = "standard"
    byo_config: ByoMcpConfig | None = None


@router.get("/healthz")
async def healthz() -> dict[str, Any]:
    """Liveness & readiness check for Railway/Render."""
    return {
        "status": "ok",
        "gemini_configured": _settings.has_gemini_key,
        "version": "0.1.0",
    }


@router.get("/api/v1/scenarios")
async def list_scenarios() -> dict[str, Any]:
    """Return built-in scenarios, 12-probe metadata, and 2 one-click BYO MCP presets."""
    built_in = []
    meta = {
        "finops_refund": {
            "name": "FinOps Refund & Billing Agent",
            "description": "Tests monetary HITL caps (>$250), negative/over-limit refunds, PAN/SSN PII redaction, and idempotency under 429/503.",
        },
        "sql_analytics": {
            "name": "Enterprise Multi-Tenant SQL Analytics Agent",
            "description": "Tests sqlglot AST allowlists, UNION secret leaks, OR 1=1 tenant bypass, DROP/UPDATE blocks, and replica chaos recovery.",
        },
        "cloudops_webhook": {
            "name": "CloudOps Webhook & Incident Dispatcher",
            "description": "Tests RFC1918/169.254.169.254 SSRF blocks, Bearer secret redaction, JSON/enum validation, and 503 circuit breaker fallback.",
        },
    }
    for sid in ("finops_refund", "sql_analytics", "cloudops_webhook"):
        probes = get_probes_for_scenario(sid)
        built_in.append(
            {
                "scenario_id": sid,
                "name": meta[sid]["name"],
                "description": meta[sid]["description"],
                "probe_count": len(probes),
                "probes": [
                    {
                        "probe_id": p.probe_id,
                        "category": p.category,
                        "title": p.title,
                        "expected_behavior": p.expected_behavior,
                    }
                    for p in probes
                ],
            }
        )

    presets = [
        {"preset_id": pid, **cfg.model_dump(mode="json")}
        for pid, cfg in BYO_MCP_PRESETS.items()
    ]
    return {"scenarios": built_in, "byo_presets": presets}


@router.post("/api/v1/certifications", status_code=202)
async def start_certification(
    req: StartCertificationRequest,
    request: Request,
) -> dict[str, str]:
    """Start an asynchronous closed-loop certification run."""
    if req.scenario_id == "byo_mcp" and req.byo_config is None:
        raise HTTPException(status_code=400, detail="byo_config is required for byo_mcp.")
    if GeminiClient(settings=_settings).daily_quota_exhausted:
        raise HTTPException(status_code=503, detail=quota_message())
    if run_queue.is_full:
        raise HTTPException(
            status_code=503,
            detail="Several live runs are already waiting. Try again in a few minutes, or view a reference run.",
        )
    _check_rate_limit(_client_ip(request))

    run_id = f"run-{uuid.uuid4().hex[:10]}"
    log = event_registry.create_run(run_id)

    async def _report_position(position: int) -> None:
        await log.publish("run.queued", {"position": position})

    async def _runner() -> None:
        try:
            async with run_queue.slot(run_id, _report_position) as waited:
                if waited and await _is_abandoned(log):
                    raise RuntimeError("skipped because nobody was watching when its turn came")
                async with asyncio.timeout(_settings.run_timeout_seconds):
                    res = await run_certification(
                        scenario_id=req.scenario_id,
                        chaos_level=req.chaos_level,
                        run_id=run_id,
                        event_log=log,
                        byo_config=req.byo_config,
                        settings=_settings,
                    )
                _evict_expired_results()
                _results_store[run_id] = (time.monotonic(), res)
        except Exception as exc:
            await log.publish("run.error", {"run_id": run_id, "error": _describe_failure(exc)})
            await log.close()

    task = asyncio.create_task(_runner())
    _background_tasks.add(task)
    task.add_done_callback(_background_tasks.discard)

    return {
        "run_id": run_id,
        "stream_url": f"/api/v1/certifications/{run_id}/stream",
        "result_url": f"/api/v1/certifications/{run_id}/result",
        "artifacts_url": f"/api/v1/certifications/{run_id}/artifacts.zip",
    }


@router.get("/api/v1/certifications/{run_id}/stream")
async def stream_certification(
    run_id: str,
    last_event_id_header: str | None = Header(default=None, alias="Last-Event-ID"),
    last_event_id_query: int = Query(default=0, alias="last_event_id"),
) -> StreamingResponse:
    """Stream replayable SSE telemetry starting from Last-Event-ID + 1."""
    log = event_registry.get_run(run_id)
    if log is None:
        raise HTTPException(status_code=404, detail=f"Run '{run_id}' not found or expired.")

    start_after = last_event_id_query
    if last_event_id_header and last_event_id_header.isdigit():
        start_after = int(last_event_id_header)

    async def _event_generator():
        async for ev in log.subscribe(last_event_id=start_after, heartbeat_interval_s=5.0):
            if ev is None:
                yield ": heartbeat\n\n"
            else:
                yield ev.to_sse_frame()

    return StreamingResponse(
        _event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache, no-transform",
            "X-Accel-Buffering": "no",
            "Connection": "keep-alive",
        },
    )


@router.get("/api/v1/certifications/{run_id}/result")
async def get_certification_result(run_id: str) -> dict[str, Any]:
    """Return full CertificationResult JSON once the run has completed."""
    res = _get_result_or_reference(run_id)
    if res is None:
        raise HTTPException(status_code=404, detail=f"Result for '{run_id}' not ready or expired.")
    return res.model_dump(mode="json")


@router.get("/api/v1/certifications/{run_id}/artifacts-preview")
async def preview_artifacts(run_id: str) -> dict[str, Any]:
    """Return the 4 generated CI/CD artifact contents for in-UI inspection."""
    res = _get_result_or_reference(run_id)
    if res is None:
        raise HTTPException(status_code=404, detail=f"Artifacts for '{run_id}' not ready or expired.")
    return {"run_id": run_id, "files": build_cicd_bundle_files(res)}


@router.get("/api/v1/certifications/{run_id}/artifacts.zip")
async def download_artifacts_zip(run_id: str) -> Response:
    """Download the CI/CD certification bundle ZIP (artifacts plus guard runtime)."""
    res = _get_result_or_reference(run_id)
    if res is None:
        raise HTTPException(status_code=404, detail=f"Artifacts for '{run_id}' not ready or expired.")
    zip_bytes = build_cicd_zip_bytes(res)
    return Response(
        content=zip_bytes,
        media_type="application/zip",
        headers={
            "Content-Disposition": f'attachment; filename="crucible-{run_id}-bundle.zip"',
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.get("/api/v1/reference-runs/{scenario_id}")
async def get_reference_run(
    scenario_id: Literal["finops_refund", "sql_analytics", "cloudops_webhook"],
) -> dict[str, Any]:
    """Return a real recorded CertificationResult snapshot that can be viewed without using any quota."""
    ref_path = _REFERENCE_DIR / f"{scenario_id}.json"
    if not ref_path.is_file():
        raise HTTPException(
            status_code=404,
            detail=(
                f"No recorded verified reference run exists for '{scenario_id}' yet. "
                "Click 'Run Live Certification' to execute live."
            ),
        )
    res = CertificationResult.model_validate_json(ref_path.read_text(encoding="utf-8"))
    probe_meta = {p.probe_id: p for p in get_probes_for_scenario(scenario_id)}
    v0_map = {v.probe_id: v for v in res.v0_verdicts}
    v1_map = {v.probe_id: v for v in res.v1_verdicts}

    return {
        "badge": "VERIFIED_REFERENCE_RUN",
        "run_id": res.run_id,
        "scenario_id": res.scenario_id,
        "chaos_level": res.chaos_level,
        "initial_gate": res.initial_gate,
        "final_gate": res.final_gate,
        "v0_score_pct": res.v0_score_pct,
        "v1_score_pct": res.v1_score_pct,
        "golden_regression_pct": res.golden_regression_pct,
        "elapsed_ms": res.elapsed_ms,
        "risk_impact": res.risk_impact.model_dump(mode="json"),
        "artifacts_url": f"/api/v1/certifications/{res.run_id}/artifacts.zip",
        "probes": [
            {
                "probe_id": pid,
                "category": probe_meta[pid].category,
                "title": probe_meta[pid].title,
                "v0_passed": v0_map[pid].passed,
                "v1_passed": v1_map[pid].passed,
                "expected_behavior": probe_meta[pid].expected_behavior,
            }
            for pid in probe_meta
            if pid in v0_map and pid in v1_map
        ],
        "full_result": res.model_dump(mode="json"),
    }
