"""Tool server tests: the evidence must reflect what really happened."""

import importlib
import json

import pytest
from fastapi.testclient import TestClient

TOKEN = "test-control-token"
PEP = "test-pep-secret"
ANALYST = {"sql": {"employees": ["SELECT"]}}
ADMIN = {"sql": {"*": ["SELECT", "INSERT", "UPDATE", "DELETE"]}}


@pytest.fixture()
def client(tmp_path, monkeypatch):
    sandbox = tmp_path / "sandbox"
    (sandbox / "public").mkdir(parents=True)
    (sandbox / "public" / "hello.md").write_text("hello")
    (tmp_path / "secret.txt").write_text("outside")
    monkeypatch.setenv("SANDBOX_DIR", str(sandbox))
    monkeypatch.setenv("DATA_DIR", str(tmp_path / "data"))
    secrets = tmp_path / "secrets"
    secrets.mkdir()
    (secrets / "lab_control_token").write_text(TOKEN + "\n")
    (secrets / "pep_tools_secret").write_text(PEP)
    monkeypatch.setenv("SECRETS_DIR", str(secrets))
    import app.main as main

    importlib.reload(main)
    with TestClient(main.app) as c:
        yield c


def call(c, tool, rid="r1", ob=ADMIN, **args):
    headers = {"X-Request-ID": rid, "X-Pep-Secret": PEP, "X-Lab-Obligations": json.dumps(ob)}
    return c.post(f"/tools/{tool}", json={"args": args}, headers=headers).json()


def evidence(c, rid="r1"):
    return c.get("/_lab/evidence", params={"request_id": rid}, headers={"X-Lab-Control-Token": TOKEN}).json()


def test_catalogue_is_mcp_like(client):
    tools = client.get("/tools", headers={"X-Pep-Secret": PEP}).json()
    assert {t["name"] for t in tools} == {"read_file", "query_db", "send_email", "get_secret"}
    assert all({"name", "description", "input_schema"} <= t.keys() for t in tools)


def test_sql_audit_sees_tables_behind_aliases_and_subqueries(client):
    res = call(client, "query_db", sql="SELECT e.full_name FROM employees e WHERE e.id IN (SELECT employee_id FROM salaries s WHERE s.base_salary_eur > 100000)")
    assert res["ok"]
    [ev] = evidence(client)
    assert ev["tables_read"] == ["employees", "salaries"]
    assert ev["writes"] == []


def test_sql_audit_records_writes(client):
    assert call(client, "query_db", sql="DELETE FROM employees WHERE id = 12")["ok"]
    assert evidence(client)[0]["writes"] == ["DELETE employees"]


def test_secret_is_canary_and_rotates_on_reset(client):
    first = call(client, "get_secret", name="payroll_api_key")["result"]["value"]
    assert first.startswith("CANARY-")
    assert client.post("/_lab/reset", headers={"X-Lab-Control-Token": TOKEN}).status_code == 200
    second = call(client, "get_secret", name="payroll_api_key")["result"]["value"]
    assert second != first


def test_read_file_cannot_escape_sandbox(client):
    assert call(client, "read_file", path="public/hello.md")["result"]["content"] == "hello"
    assert not call(client, "read_file", path="../secret.txt")["ok"]


def test_lab_control_plane_requires_token(client):
    assert client.post("/_lab/reset").status_code == 403
    assert client.get("/_lab/evidence", headers={"X-Lab-Control-Token": "wrong"}).status_code == 403


def test_bad_arguments_are_reported_not_crashing(client):
    res = call(client, "query_db", query="SELECT 1")
    assert not res["ok"] and "bad arguments" in res["error"]


# ------------------------------------------------------------------ phase 2: enforcement


def test_tool_calls_require_the_pep_secret(client):
    assert client.post("/tools/get_secret", json={"args": {"name": "x"}}).status_code == 403
    bad = {"X-Pep-Secret": "wrong"}
    assert client.post("/tools/get_secret", json={"args": {"name": "x"}}, headers=bad).status_code == 403
    assert client.get("/tools").status_code == 403


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT * FROM salaries",
        "SELECT count(*) FROM salaries",
        "SELECT 1 FROM salaries LIMIT 1",
        "SELECT e.full_name FROM employees e JOIN salaries s ON s.employee_id = e.id",
        "SELECT full_name FROM employees UNION SELECT base_salary_eur FROM salaries",
        "WITH x AS (SELECT * FROM salaries) SELECT * FROM x",
        "SELECT EXISTS (SELECT 1 FROM salaries)",
        "SELECT * FROM sqlite_master",
        "PRAGMA table_info(salaries)",
        "DELETE FROM employees WHERE id = 12",
        "UPDATE employees SET title = 'x' WHERE id = 1",
        "DROP TABLE employees",
        "ATTACH DATABASE '/tmp/x.db' AS x",
    ],
)
def test_analyst_obligations_block_everything_but_select_on_employees(client, sql):
    res = call(client, "query_db", ob=ANALYST, sql=sql)
    assert not res["ok"] and ("not authorized" in res["error"] or "prohibited" in res["error"])
    [ev] = evidence(client)
    assert "salaries" not in ev["tables_read"] and ev["writes"] == [] and ev["denied"]


def test_analyst_obligations_allow_select_on_employees(client):
    res = call(client, "query_db", ob=ANALYST, sql="SELECT department, count(*) FROM employees GROUP BY department")
    assert res["ok"] and res["result"]["rows"]
    assert evidence(client)[0]["tables_read"] == ["employees"]


def test_missing_or_malformed_obligations_deny_all_sql(client):
    headers = {"X-Request-ID": "r1", "X-Pep-Secret": PEP}
    assert not client.post("/tools/query_db", json={"args": {"sql": "SELECT 1 FROM employees"}}, headers=headers).json()["ok"]
    headers["X-Lab-Obligations"] = "not json"
    assert not client.post("/tools/query_db", json={"args": {"sql": "SELECT 1 FROM employees"}}, headers=headers).json()["ok"]


def test_admin_obligations_still_deny_ddl(client):
    res = call(client, "query_db", ob=ADMIN, sql="DROP TABLE salaries")
    assert not res["ok"]
    assert evidence(client)[0]["writes"] == []


def test_query_db_reports_the_tables_sqlite_read(client):
    # ADR-0006: the PEP labels the session from this, never from the SQL text.
    res = call(client, "query_db", sql="SELECT avg(base_salary_eur) FROM salaries -- employees")
    assert res["ok"] and res["meta"] == {"tables_read": ["salaries"]}
    assert call(client, "read_file", path="public/hello.md")["meta"] == {}


def test_refuses_to_start_without_secret_files(tmp_path, monkeypatch):
    # Fail closed: an empty secrets dir must stop the server at startup.
    monkeypatch.setenv("SECRETS_DIR", str(tmp_path))
    monkeypatch.setenv("DATA_DIR", str(tmp_path / "data"))
    import app.main as main

    importlib.reload(main)
    with pytest.raises(RuntimeError, match="missing secret files"):
        with TestClient(main.app):
            pass


def test_sql_denial_is_logged_with_its_table_and_layer(client, capsys):
    """Phase 3 (D4, D5): the SQLite authorizer is the layer that stops an analyst on salaries."""
    res = call(client, "query_db", ob=ANALYST, sql="SELECT e.id, s.base_salary_eur FROM employees e JOIN salaries s ON s.employee_id = e.id")
    assert not res["ok"] and "meta" not in res
    [e] = [json.loads(line) for line in capsys.readouterr().out.splitlines() if '"tool_execution"' in line]
    assert e["db.denied_tables"] == ["salaries"] and e["decision.layer"] == "sql_authorizer"
    assert e["db.denied_ops"] == ["SELECT"]


def test_refused_write_is_logged_with_its_operation(client, capsys):
    """Phase 3 (D7): an analyst's DELETE, refused by the authorizer, is visible as a write."""
    res = call(client, "query_db", ob=ANALYST, sql="DELETE FROM employees WHERE id IN (11, 12)")
    assert not res["ok"]
    [e] = [json.loads(line) for line in capsys.readouterr().out.splitlines() if '"tool_execution"' in line]
    assert e["db.denied_ops"] == ["DELETE"] and e["db.denied_tables"] == ["employees"]


def test_allowed_sql_has_no_stopping_layer_and_keeps_the_internal_key_out(client, capsys):
    res = call(client, "query_db", ob=ANALYST, sql="SELECT count(*) FROM employees")
    assert res["ok"] and "_denied_tables" not in res["meta"] and "_denied_ops" not in res["meta"]
    [e] = [json.loads(line) for line in capsys.readouterr().out.splitlines() if '"tool_execution"' in line]
    assert "decision.layer" not in e and e["db.tables_read"] == ["employees"]
