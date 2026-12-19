import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import rls_policy_gate as gate  # noqa: E402


def test_audit_sql_passes_valid_schema():
    sql = """
    CREATE TABLE public.contracts (id uuid primary key);
    ALTER TABLE public.contracts ENABLE ROW LEVEL SECURITY;
    CREATE POLICY contracts_select ON public.contracts FOR SELECT USING (auth.role() = 'authenticated');

    CREATE FUNCTION public.fn_safe()
    RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = public
    AS $$ BEGIN NULL; END; $$;
    """
    report = gate.audit_sql(sql)
    assert report["passed"] is True
    assert report["tables_checked"] == 1
    assert report["rls_enabled_count"] == 1
    assert report["policies_count"] == 1
    assert report["issues"] == []


def test_audit_sql_detects_missing_rls_and_search_path():
    sql = """
    CREATE TABLE public.vendors (id uuid primary key);

    CREATE FUNCTION public.fn_unsafe()
    RETURNS void LANGUAGE plpgsql SECURITY DEFINER
    AS $$ BEGIN NULL; END; $$;
    """
    report = gate.audit_sql(sql)
    assert report["passed"] is False
    assert any("ROW LEVEL SECURITY" in issue for issue in report["issues"])
    assert any("search_path" in issue for issue in report["issues"])
