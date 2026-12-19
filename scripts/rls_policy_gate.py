import argparse
import json
import os
import re
import sys


def audit_sql(sql_text: str) -> dict:
    tables = set(
        re.findall(
            r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([a-zA-Z0-9_.\"']+)",
            sql_text,
            re.IGNORECASE,
        )
    )
    clean_tables = {t.strip("\"'").lower() for t in tables}

    rls_enabled = set(
        re.findall(
            r"ALTER\s+TABLE\s+([a-zA-Z0-9_.\"']+)\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY",
            sql_text,
            re.IGNORECASE,
        )
    )
    clean_rls = {t.strip("\"'").lower() for t in rls_enabled}

    policies = set(
        re.findall(
            r"CREATE\s+POLICY\s+.*?\s+ON\s+([a-zA-Z0-9_.\"']+)",
            sql_text,
            re.IGNORECASE | re.DOTALL,
        )
    )
    clean_policies = {t.strip("\"'").lower() for t in policies}

    issues = []
    for table in sorted(clean_tables):
        if table not in clean_rls:
            issues.append(f"Table '{table}' does not have ROW LEVEL SECURITY enabled.")
        if table not in clean_policies:
            issues.append(f"Table '{table}' has no CREATE POLICY defined.")

    for match in re.finditer(
        r"CREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\s+([a-zA-Z0-9_.\"']+)(.*?)AS\s+\$\$",
        sql_text,
        re.IGNORECASE | re.DOTALL,
    ):
        func_name = match.group(1).strip("\"'")
        func_header = match.group(2)
        if re.search(r"SECURITY\s+DEFINER", func_header, re.IGNORECASE):
            if not re.search(r"SET\s+search_path\s*=", func_header, re.IGNORECASE):
                issues.append(
                    f"SECURITY DEFINER function '{func_name}' is missing 'SET search_path'."
                )

    return {
        "tables_checked": len(clean_tables),
        "rls_enabled_count": len(clean_rls),
        "policies_count": len(clean_policies),
        "issues": issues,
        "passed": len(issues) == 0,
    }


def main():
    parser = argparse.ArgumentParser(description="ProcureAI v7 SQL RLS Policy Gate")
    parser.add_argument("--sql", required=True, help="Path to SQL schema file")
    parser.add_argument("--output", required=True, help="Path to JSON report output")
    parser.add_argument(
        "--strict", action="store_true", help="Exit with code 1 if any issue is found"
    )
    args = parser.parse_args()

    with open(args.sql, "r", encoding="utf-8") as f:
        sql_text = f.read()

    report = audit_sql(sql_text)

    os.makedirs(os.path.dirname(args.output) or ".", exist_ok=True)
    with open(args.output, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)

    print(json.dumps(report, indent=2, ensure_ascii=False))
    if args.strict and not report["passed"]:
        sys.exit(1)


if __name__ == "__main__":
    main()
