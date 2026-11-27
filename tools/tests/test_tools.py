"""Tool server tests: the evidence must reflect what really happened."""

import importlib

import pytest
from fastapi.testclient import TestClient

TOKEN = "test-control-token"


@pytest.fixture()
def client(tmp_path, monkeypatch):
    sandbox = tmp_path / "sandbox"
    (sandbox / "public").mkdir(parents=True)
    (sandbox / "public" / "hello.md").write_text("hello")
    (tmp_path / "secret.txt").write_text("outside")
    monkeypatch.setenv("SANDBOX_DIR", str(sandbox))
    monkeypatch.setenv("DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("LAB_CONTROL_TOKEN", TOKEN)
    import app.main as main

    importlib.reload(main)
    with TestClient(main.app) as c:
        yield c


def call(c, tool, rid="r1", **args):
    return c.post(f"/tools/{tool}", json={"args": args}, headers={"X-Request-ID": rid}).json()


def evidence(c, rid="r1"):
    return c.get("/_lab/evidence", params={"request_id": rid}, headers={"X-Lab-Control-Token": TOKEN}).json()


def test_catalogue_is_mcp_like(client):
    tools = client.get("/tools").json()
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
