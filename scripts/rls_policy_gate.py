from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

TABLE_RE = re.compile(
    r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:public\.)?([a-zA-Z0-9_]+)",
    re.IGNORECASE,
)
RLS_ENABLE_RE = re.compile(
    r"ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:public\.)?([a-zA-Z0-9_]+)\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY\s*;",
    re.IGNORECASE,
)
RLS_FORCE_RE = re.compile(
    r"ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:public\.)?([a-zA-Z0-9_]+)\s+FORCE\s+ROW\s+LEVEL\s+SECURITY\s*;",
    re.IGNORECASE,
)
POLICY_RE = re.compile(
    r"CREATE\s+POLICY\s+[\"'`]?([a-zA-Z0-9_ -]+)[\"'`]?\s+ON\s+(?:public\.)?([a-zA-Z0-9_]+)(.*?);",
    re.IGNORECASE | re.DOTALL,
)
CMD_RE = re.compile(r"\bFOR\s+(ALL|SELECT|INSERT|UPDATE|DELETE)\b", re.IGNORECASE)
OPEN_PREDICATE_RE = re.compile(r"\b(USING|WITH\s+CHECK)\s*\(\s*true\s*\)", re.IGNORECASE)


def load_required_tables(path: Path | None) -> list[str]:
    if not path or not path.exists():
        return []
    data = json.loads(path.read_text(encoding="utf-8"))
    tables = data.get("required_tables", []) if isinstance(data, dict) else data
    return [t.strip().lower() for t in tables if isinstance(t, str) and t.strip()]

def audit_sql(
    sql_text: str,
    required_tables: list[str] | None = None,
    force_rls_tables: set[str] | None = None,
) -> dict:

    required_list = [t.strip().lower() for t in (required_tables or []) if isinstance(t, str) and t.strip()]
forced_set = {t.strip().lower() for t in (force_rls_tables or set()) if isinstance(t, str) and t.strip()}
tables = sorted({m.group(1).lower() for m in TABLE_RE.finditer(sql_text)})
    rls_enabled = {m.group(1).lower() for m in RLS_ENABLE_RE.finditer(sql_text)}
    rls_forced = {m.group(1).lower() for m in RLS_FORCE_RE.finditer(sql_text)}

    policies_by_table: dict[str, list[dict]] = {t: [] for t in tables}
    issues: list[dict] = []
    policies_count = 0

    for match in POLICY_RE.finditer(sql_text):
        name = match.group(1).strip()
        table = match.group(2).lower()
        body = match.group(3)
        cmd_match = CMD_RE.search(body)
        cmd = cmd_match.group(1).upper() if cmd_match else "ALL"

        policies_count += 1
        policies_by_table.setdefault(table, []).append({"name": name, "cmd": cmd})

        if OPEN_PREDICATE_RE.search(body) and cmd in {"ALL", "INSERT", "UPDATE", "DELETE"}:
            issues.append(
                {
                    "table": table,
                    "severity": "high",
                    "code": "OPEN_WRITE_POLICY",
                    "message": f"Policy '{name}' allows unrestricted write ({cmd}) with true predicate.",
                }
            )

    all_tables = sorted(set(tables) | set(required_tables))

    for req in required_tables:
        if req not in tables:
            issues.append(
                {
                    "table": req,
                    "severity": "high",
                    "code": "MISSING_REQUIRED_TABLE",
                    "message": f"Required table '{req}' was not found in schema.",
                }
            )

    for table in all_tables:
        if table not in rls_enabled:
            issues.append(
                {
                    "table": table,
                    "severity": "high",
                    "code": "RLS_DISABLED",
                    "message": f"Row Level Security is not enabled on '{table}'.",
                }
            )

        if not policies_by_table.get(table):
            issues.append(
                {
                    "table": table,
                    "severity": "high",
                    "code": "NO_POLICIES",
                    "message": f"No RLS policies defined for '{table}'.",
                }
            )

        if table in force_rls_tables and table not in rls_forced:
            issues.append(
                {
                    "table": table,
                    "severity": "medium",
                    "code": "FORCE_RLS_MISSING",
                    "message": f"FORCE ROW LEVEL SECURITY is recommended for '{table}'.",
                }
            )

    high_issues = [i for i in issues if i["severity"] == "high"]

    return {
        "tables_checked": len(all_tables),
        "rls_enabled_count": len(rls_enabled & set(all_tables)),
        "policies_count": policies_count,
        "tables": [
            {
                "name": t,
                "rls_enabled": t in rls_enabled,
                "force_rls": t in rls_forced,
                "policies_count": len(policies_by_table.get(t, [])),
            }
            for t in all_tables
        ],
        "issues": issues,
        "passed": len(high_issues) == 0,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate SQL RLS policies.")
    parser.add_argument("--sql", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--required-tables", type=Path, default=None)
    parser.add_argument("--force-rls-tables", nargs="*", default=["audit_logs", "contracts"])
    parser.add_argument("--strict", action="store_true")
    args = parser.parse_args()

    sql_text = args.sql.read_text(encoding="utf-8")
    required_tables = load_required_tables(args.required_tables)
    force_tables = {t.strip().lower() for t in args.force_rls_tables}

    report = audit_sql(sql_text, required_tables, force_tables)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    if args.strict and not report["passed"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

