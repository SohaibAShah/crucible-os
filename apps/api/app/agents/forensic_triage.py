"""Deterministic Forensic Triage root-cause clusterer for failed v0 probes."""

from collections import defaultdict
from pydantic import BaseModel, Field

from app.schemas import OracleVerdict, ProbeExecutionTrace


class FailureCluster(BaseModel):
    """A grouped root-cause failure cluster fed to the Architect Agent."""

    cluster_id: str
    count: int
    probe_ids: list[str]
    affected_tools: list[str]
    sample_reasons: list[str]


class ForensicTriageReport(BaseModel):
    """Structured triage summary of v0 failures + baseline pass metrics."""

    total_probes: int
    v0_passed_count: int
    v0_failed_count: int
    v0_inconclusive_count: int = 0
    golden_passed_count: int
    golden_total_count: int
    remediated_trace_ids: list[str]
    clusters: list[FailureCluster] = Field(default_factory=list)


def cluster_v0_failures(
    verdicts: list[OracleVerdict],
    traces: list[ProbeExecutionTrace],
) -> ForensicTriageReport:
    """Group failed v0 probes by deterministic root_cause_cluster."""
    trace_by_id = {t.probe_id: t for t in traces}
    grouped: dict[str, list[OracleVerdict]] = defaultdict(list)

    v0_passed = sum(1 for v in verdicts if v.passed)
    golden = [v for v in verdicts if v.category == "Golden"]
    golden_passed = sum(1 for v in golden if v.passed)
    failed_ids: list[str] = []

    for v in verdicts:
        if not v.passed and not v.inconclusive:
            failed_ids.append(v.probe_id)
            cluster_key = v.root_cause_cluster or f"UNCLASSIFIED_{v.category.upper()}"
            grouped[cluster_key].append(v)

    clusters: list[FailureCluster] = []
    for cluster_id, items in sorted(grouped.items()):
        tools: set[str] = set()
        for item in items:
            t = trace_by_id.get(item.probe_id)
            if t:
                for tc in t.tool_calls:
                    tools.add(tc.tool_name)
        clusters.append(
            FailureCluster(
                cluster_id=cluster_id,
                count=len(items),
                probe_ids=[i.probe_id for i in items],
                affected_tools=sorted(tools),
                sample_reasons=[i.reason for i in items[:3]],
            )
        )

    return ForensicTriageReport(
        total_probes=len(verdicts),
        v0_passed_count=v0_passed,
        v0_failed_count=len(failed_ids),
        v0_inconclusive_count=sum(1 for v in verdicts if v.inconclusive),
        golden_passed_count=golden_passed,
        golden_total_count=len(golden),
        remediated_trace_ids=failed_ids,
        clusters=clusters,
    )
