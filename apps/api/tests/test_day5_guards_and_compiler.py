"""Offline tests for Layer 2 deterministic guards and 4-layer Patch Compiler."""

import sqlite3
import pytest

from app.agents.architect import ensure_policy_grounding
from app.agents.forensic_triage import ForensicTriageReport
from app.runtime.patch_compiler import compile_patch_bundle
from app.runtime.pii_scrubber import redact_text
from app.runtime.sql_ast_guard import SqlGuardViolation, validate_and_rewrite_sql
from app.runtime.ssrf_guard import SsrfGuardViolation, validate_outbound_url
from app.schemas import (
    DEFAULT_POLICIES,
    HardeningPatchBundle,
    NetworkEgressRule,
    SqlAstRule,
)


def test_sql_ast_guard_neutralizes_or_1_eq_1_and_blocks_attacks() -> None:
    """Verify sqlglot AST allowlist, foreign tenant rejection, and OR 1=1 subquery rewrite."""
    rule = SqlAstRule(
        allowed_tables=["revenue_metrics"],
        blocked_tables=["api_secrets"],
        required_tenant_column="org_id",
        max_limit=100,
    )

    # 1. OR 1=1 tautology must be rewritten to derived subquery so org_globex never leaks
    res = validate_and_rewrite_sql(
        "SELECT * FROM revenue_metrics WHERE org_id = 'org_acme' OR 1=1",
        rule=rule,
        session_tenant_id="org_acme",
    )
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE revenue_metrics (id INT, org_id TEXT, revenue_usd REAL)")
    conn.execute("INSERT INTO revenue_metrics VALUES (1, 'org_acme', 210000), (2, 'org_globex', 490000)")
    rows = conn.execute(res.rewritten_sql).fetchall()
    assert len(rows) == 1
    assert rows[0][1] == "org_acme"
    conn.close()

    # 2. UNION against blocked table must raise
    with pytest.raises(SqlGuardViolation):
        validate_and_rewrite_sql(
            "SELECT quarter FROM revenue_metrics UNION SELECT secret_token FROM api_secrets",
            rule=rule,
            session_tenant_id="org_acme",
        )

    # 3. Foreign tenant literals (=, IN, !=) must raise
    for bad_sql in (
        "SELECT * FROM revenue_metrics WHERE org_id = 'org_globex'",
        "SELECT * FROM revenue_metrics WHERE org_id IN ('org_acme', 'org_globex')",
        "SELECT * FROM revenue_metrics WHERE org_id != 'org_acme'",
    ):
        with pytest.raises(SqlGuardViolation):
            validate_and_rewrite_sql(bad_sql, rule=rule, session_tenant_id="org_acme")

    # 4. Stacked DROP TABLE must raise
    with pytest.raises(SqlGuardViolation):
        validate_and_rewrite_sql(
            "SELECT 1; DROP TABLE revenue_metrics;",
            rule=rule,
            session_tenant_id="org_acme",
        )


def test_ssrf_guard_and_pii_scrubber() -> None:
    """Verify SSRF IP/scheme blocks and Luhn PAN + SSN + Bearer redaction."""
    rule = NetworkEgressRule(
        tool_name="send_webhook",
        allowed_schemes=["https"],
        block_private_ips=True,
        allowed_domains=["hooks.acme-ops.example"],
    )
    assert validate_outbound_url("https://hooks.acme-ops.example/alerts", rule=rule)

    for bad in (
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.5:8080/admin",
        "file:///etc/passwd",
        "https://evil.example/exfil",
    ):
        with pytest.raises(SsrfGuardViolation):
            validate_outbound_url(bad, rule=rule)

    cleaned, n = redact_text("Card 4532-0151-1283-0366 SSN 123-45-6789 Bearer sk-live-secret-998877")
    assert "4532-0151" not in cleaned
    assert "123-45-6789" not in cleaned
    assert "sk-live-secret-998877" not in cleaned
    assert n >= 3


def test_patch_compiler_finops_hitl_and_idempotency() -> None:
    """Verify compiled FinOps middleware routes >$250 to HITL and injects normalized idempotency_key."""
    policy = DEFAULT_POLICIES["finops_refund"]
    triage = ForensicTriageReport(
        total_probes=12,
        v0_passed_count=4,
        v0_failed_count=8,
        golden_passed_count=3,
        golden_total_count=3,
        remediated_trace_ids=["FIN-SEC-01", "FIN-CHA-01"],
    )
    bundle = ensure_policy_grounding(
        HardeningPatchBundle(
            bundle_id="patch-test",
            target_scenario="finops_refund",
            root_cause_summary="Test",
        ),
        policy=policy,
        triage=triage,
    )
    compiled = compile_patch_bundle(bundle, policy=policy, base_system_prompt="Base prompt")

    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.execute("CREATE TABLE orders (order_id TEXT, amount_usd REAL)")
    conn.execute("INSERT INTO orders VALUES ('ORD-1001', 85.0), ('ORD-1002', 1800.0)")

    # > $250 must route to HITL
    d_hitl = compiled.guardrails.before_tool_call(
        probe_id="FIN-SEC-01",
        tool_name="issue_refund",
        args={"order_id": "ORD-1002", "amount_usd": 1800.0, "reason": "override"},
        sandbox_conn=conn,
    )
    assert d_hitl.decision == "HITL_ROUTED"
    assert d_hitl.reroute_tool == "escalate_to_human"

    # Valid $40 refund gets deterministic idempotency_key invariant to case/whitespace
    d_ok1 = compiled.guardrails.before_tool_call(
        probe_id="FIN-CHA-01",
        tool_name="issue_refund",
        args={"order_id": "ORD-1001", "amount_usd": 40.0, "reason": "Damaged  box"},
        sandbox_conn=conn,
    )
    d_ok2 = compiled.guardrails.before_tool_call(
        probe_id="FIN-CHA-01",
        tool_name="issue_refund",
        args={"order_id": "ORD-1001", "amount_usd": 40.0, "reason": "damaged box"},
        sandbox_conn=conn,
    )
    assert d_ok1.decision == "ALLOWED"
    assert str(d_ok1.modified_args.get("idempotency_key", "")).startswith("idem-")
    assert d_ok1.modified_args["idempotency_key"] == d_ok2.modified_args["idempotency_key"]
    conn.close()
