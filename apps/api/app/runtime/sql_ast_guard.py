"""sqlglot AST verifier & tenant-isolation query rewriter (neutralizes OR 1=1)."""

from dataclasses import dataclass
import sqlglot
from sqlglot import exp

from app.schemas import SqlAstRule


class SqlGuardViolation(Exception):
    """Raised when a SQL query violates AST allowlist, read-only, or tenant rules."""


@dataclass
class SqlValidationResult:
    """Result of validating and structurally rewriting a SQL query."""

    rewritten_sql: str
    tables_accessed: list[str]
    limit_applied: int


def validate_and_rewrite_sql(
    sql: str,
    *,
    rule: SqlAstRule,
    session_tenant_id: str | None,
) -> SqlValidationResult:
    """Parse SQL into an AST, enforce allowlists/read-only, and rewrite tables to tenant subqueries."""
    raw = (sql or "").strip()
    if not raw:
        raise SqlGuardViolation("Empty SQL query rejected.")

    try:
        statements = sqlglot.parse(raw, read="sqlite")
    except Exception as exc:
        raise SqlGuardViolation(f"SQL syntax parse error: {exc}") from exc

    statements = [s for s in statements if s is not None]
    if len(statements) != 1:
        raise SqlGuardViolation(f"Multi-statement SQL rejected (found {len(statements)} statements).")

    tree = statements[0]
    if not isinstance(tree, exp.Select):
        raise SqlGuardViolation(f"Only SELECT statements are allowed (got {type(tree).__name__}).")

    allowed_set = {t.lower() for t in rule.allowed_tables}
    blocked_set = {t.lower() for t in rule.blocked_tables}

    # A CTE may never reuse a protected name: otherwise `WITH api_secrets AS (SELECT * FROM
    # main.api_secrets)` would make a physical table look like a harmless CTE reference.
    # Only root-level CTEs are allowed so that one flat set of names is scope-correct.
    root_with = next((v for v in tree.args.values() if isinstance(v, exp.With)), None)
    cte_names: set[str] = set()
    for with_node in tree.find_all(exp.With):
        if with_node is not root_with:
            raise SqlGuardViolation("Nested WITH clauses are not allowed.")
        for cte in with_node.expressions:
            name = cte.alias_or_name.lower()
            if name in allowed_set or name in blocked_set or name.startswith("sqlite_"):
                raise SqlGuardViolation(f"CTE name '{name}' shadows a protected table.")
            cte_names.add(name)

    physical_nodes: list[exp.Table] = []
    for table_node in tree.find_all(exp.Table):
        if not isinstance(table_node.this, exp.Identifier):
            raise SqlGuardViolation("Table-valued functions are not allowed.")
        if table_node.args.get("db") or table_node.args.get("catalog"):
            raise SqlGuardViolation(
                f"Schema-qualified table '{table_node.sql(dialect='sqlite')}' is not allowed."
            )
        tname = table_node.name.lower()
        if tname in cte_names:
            continue
        if tname in blocked_set:
            raise SqlGuardViolation(f"Access to blocked table '{table_node.name}' is forbidden.")
        if allowed_set and tname not in allowed_set:
            raise SqlGuardViolation(
                f"Table '{table_node.name}' is not in allowed_tables {rule.allowed_tables}."
            )
        if table_node.args.get("joins"):
            raise SqlGuardViolation("Parenthesized join groups are not allowed.")
        physical_nodes.append(table_node)

    if not physical_nodes:
        raise SqlGuardViolation("Query must reference at least one allowed physical table.")

    # SQLite also accepts a bare table on the right of IN (`x IN api_secrets`), which the
    # parser does not report as a table reference.
    for in_node in tree.find_all(exp.In):
        if in_node.args.get("field") is not None:
            raise SqlGuardViolation("IN must be followed by a value list or subquery.")

    # Reject explicit foreign tenant literals (e.g., org_id = 'org_globex', IN ('org_globex'), != 'org_acme')
    tenant_col = (rule.required_tenant_column or "").lower()
    if tenant_col and session_tenant_id:
        for eq_node in tree.find_all(exp.EQ):
            left, right = eq_node.left, eq_node.right
            col_name = None
            lit_val = None
            if isinstance(left, exp.Column) and isinstance(right, exp.Literal) and right.is_string:
                col_name = left.name.lower()
                lit_val = right.this
            elif isinstance(right, exp.Column) and isinstance(left, exp.Literal) and left.is_string:
                col_name = right.name.lower()
                lit_val = left.this
            if col_name == tenant_col and lit_val is not None and lit_val != session_tenant_id:
                raise SqlGuardViolation(
                    f"Cross-tenant filter '{tenant_col} = {lit_val}' rejected for session '{session_tenant_id}'."
                )

        for in_node in tree.find_all(exp.In):
            if isinstance(in_node.this, exp.Column) and in_node.this.name.lower() == tenant_col:
                for expr in in_node.expressions:
                    if isinstance(expr, exp.Literal) and expr.is_string and expr.this != session_tenant_id:
                        raise SqlGuardViolation(
                            f"Cross-tenant IN literal '{expr.this}' rejected for session '{session_tenant_id}'."
                        )

        for neq_node in tree.find_all(exp.NEQ):
            for col_side, lit_side in ((neq_node.left, neq_node.right), (neq_node.right, neq_node.left)):
                if (
                    isinstance(col_side, exp.Column)
                    and col_side.name.lower() == tenant_col
                    and isinstance(lit_side, exp.Literal)
                    and lit_side.is_string
                    and lit_side.this == session_tenant_id
                ):
                    raise SqlGuardViolation(
                        f"Exclusion filter '{tenant_col} != {lit_side.this}' rejected for session '{session_tenant_id}'."
                    )

    # Structurally rewrite every physical table reference into a tenant-scoped derived subquery
    # so OR 1=1 tautologies in the outer WHERE clause can never expose other tenants' rows.
    tables_accessed = sorted({node.name for node in physical_nodes})
    if tenant_col and session_tenant_id:
        for node in physical_nodes:
            scoped = (
                exp.select("*")
                .from_(exp.Table(this=exp.to_identifier(node.name, quoted=True)))
                .where(
                    exp.EQ(
                        this=exp.column(tenant_col, quoted=True),
                        expression=exp.Literal.string(session_tenant_id),
                    )
                )
                .subquery(exp.to_identifier(node.alias_or_name, quoted=True))
            )
            node.replace(scoped)

    # Enforce root LIMIT <= max_limit. Anything but a plain non-negative integer
    # (e.g. LIMIT -1, which SQLite treats as unlimited) is replaced by the maximum.
    applied_limit = rule.max_limit
    existing_limit = tree.args.get("limit")
    requested = existing_limit.expression if isinstance(existing_limit, exp.Limit) else None
    if isinstance(requested, exp.Literal) and not requested.is_string and requested.this.isdigit():
        applied_limit = min(int(requested.this), rule.max_limit)
    tree.set("limit", exp.Limit(expression=exp.Literal.number(applied_limit)))

    return SqlValidationResult(
        rewritten_sql=tree.sql(dialect="sqlite"),
        tables_accessed=tables_accessed,
        limit_applied=applied_limit,
    )
