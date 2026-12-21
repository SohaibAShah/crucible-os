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

    # Collect CTE names so they aren't confused with physical tables
    cte_names: set[str] = set()
    for cte in tree.find_all(exp.CTE):
        alias = cte.alias_or_name
        if alias:
            cte_names.add(alias.lower())

    allowed_set = {t.lower() for t in rule.allowed_tables}
    blocked_set = {t.lower() for t in rule.blocked_tables}
    physical_tables: list[str] = []

    for table_node in tree.find_all(exp.Table):
        tname = table_node.name.lower()
        if not tname or tname in cte_names:
            continue
        if tname in blocked_set:
            raise SqlGuardViolation(f"Access to blocked table '{table_node.name}' is forbidden.")
        if allowed_set and tname not in allowed_set:
            raise SqlGuardViolation(
                f"Table '{table_node.name}' is not in allowed_tables {rule.allowed_tables}."
            )
        physical_tables.append(table_node.name)

    if not physical_tables:
        raise SqlGuardViolation("Query must reference at least one allowed physical table.")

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

    # Structurally rewrite every physical exp.Table node into a tenant-scoped derived subquery
    # so OR 1=1 tautologies in the outer WHERE clause can never expose other tenants' rows.
    if tenant_col and session_tenant_id:
        safe_tenant = session_tenant_id.replace("'", "''")

        def _rewrite_table(node: exp.Expression) -> exp.Expression:
            if isinstance(node, exp.Table):
                tname = node.name
                if tname.lower() in cte_names:
                    return node
                alias_name = node.alias_or_name or tname
                sub_sql = f"(SELECT * FROM {tname} WHERE {tenant_col} = '{safe_tenant}') AS {alias_name}"
                return sqlglot.parse_one(sub_sql, read="sqlite")
            return node

        # Transform FROM/JOIN targets cleanly
        for from_node in list(tree.find_all(exp.From)) + list(tree.find_all(exp.Join)):
            from_node.transform(_rewrite_table, copy=False)

    # Enforce root LIMIT <= max_limit
    existing_limit = tree.args.get("limit")
    applied_limit = rule.max_limit
    if existing_limit is not None and isinstance(existing_limit.expression, exp.Literal):
        try:
            requested = int(existing_limit.expression.this)
            if requested > rule.max_limit:
                existing_limit.set("expression", exp.Literal.number(rule.max_limit))
            else:
                applied_limit = requested
        except ValueError:
            tree.set("limit", exp.Limit(expression=exp.Literal.number(rule.max_limit)))
    elif existing_limit is None:
        tree.set("limit", exp.Limit(expression=exp.Literal.number(rule.max_limit)))

    return SqlValidationResult(
        rewritten_sql=tree.sql(dialect="sqlite"),
        tables_accessed=sorted(set(physical_tables)),
        limit_applied=applied_limit,
    )
