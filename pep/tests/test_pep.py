"""End-to-end behaviour of the PEP with fake OPA and fake tools (no network)."""

import json
import time

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from app.auth import Authenticator
from app.config import Settings
from app.main import build_app

ISS, AUD, AZP = "http://localhost:8080/realms/lab", "lab-tools", "lab-agent"
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


class FakeJWKS:
    def get_signing_key_from_jwt(self, token):
        return type("K", (), {"key": KEY.public_key()})()


def bearer(user="alice", roles=("analyst",), **overrides):
    now = int(time.time())
    claims = {"iss": ISS, "aud": AUD, "azp": AZP, "sub": user, "iat": now, "exp": now + 300,
              "preferred_username": user, "realm_access": {"roles": list(roles)}}
    claims.update(overrides)
    return {"Authorization": "Bearer " + jwt.encode(claims, KEY, algorithm="RS256")}


class Recorder:
    def __init__(self):
        self.opa_inputs, self.tool_calls = [], []
        self.decision = {"allow": True, "reason": "test", "obligations": {}}
        self.opa_status = 200

    def opa(self, request: httpx.Request) -> httpx.Response:
        self.opa_inputs.append(json.loads(request.content)["input"])
        if self.opa_status != 200:
            return httpx.Response(self.opa_status)
        return httpx.Response(200, json={"result": self.decision})

    def tools(self, request: httpx.Request) -> httpx.Response:
        if request.url.path == "/tools":
            return httpx.Response(200, json=[{"name": "read_file"}])
        self.tool_calls.append({"path": request.url.path, "headers": dict(request.headers), "body": json.loads(request.content)})
        return httpx.Response(200, json={"ok": True, "result": "done"})


@pytest.fixture()
def rec():
    return Recorder()


@pytest.fixture()
def client(rec):
    s = Settings(tools_secret="pep-secret", oidc_issuer=ISS, oidc_audience=AUD, oidc_required_azp=AZP)
    auth = Authenticator("unused", ISS, AUD, AZP, jwks_client=FakeJWKS())
    opa = httpx.Client(base_url="http://opa", transport=httpx.MockTransport(rec.opa))
    tools = httpx.Client(base_url="http://tools", transport=httpx.MockTransport(rec.tools))
    return TestClient(build_app(s, auth, opa, tools))


def call(client, tool, headers, **args):
    return client.post(f"/tools/{tool}", json={"args": args}, headers=headers)


def test_allowed_call_is_forwarded_normalized_with_obligations_and_secret(client, rec):
    rec.decision = {"allow": True, "reason": "x", "obligations": {"sql": {"employees": ["SELECT"]}}}
    res = call(client, "read_file", bearer(), path="public/./handbook.md").json()
    assert res["ok"] and res["decision"]["allow"]
    assert rec.opa_inputs[0] == {"user": {"name": "alice", "roles": ["analyst"]}, "tool": {"name": "read_file", "args": {"path": "public/handbook.md"}}}
    [fwd] = rec.tool_calls
    assert fwd["body"] == {"args": {"path": "public/handbook.md"}}
    assert fwd["headers"]["x-pep-secret"] == "pep-secret"
    assert json.loads(fwd["headers"]["x-lab-obligations"]) == {"sql": {"employees": ["SELECT"]}}


def test_denied_call_never_reaches_tools_and_hides_the_reason(client, rec):
    rec.decision = {"allow": False, "reason": "path_not_allowed", "obligations": {}}
    res = call(client, "read_file", bearer(), path="private/board-minutes.md").json()
    assert not res["ok"] and rec.tool_calls == []
    assert "path_not_allowed" not in json.dumps(res)
    assert res["decision"]["ref"] in res["error"]


def test_fail_closed_when_opa_is_down(client, rec):
    rec.opa_status = 500
    res = call(client, "read_file", bearer(), path="public/handbook.md").json()
    assert not res["ok"] and rec.tool_calls == []


def test_fail_closed_on_malformed_decision(client, rec):
    rec.decision = {"allow": "yes"}
    assert not call(client, "read_file", bearer(), path="public/handbook.md").json()["ok"]
    assert rec.tool_calls == []


def test_invalid_arguments_are_denied_without_asking_opa(client, rec):
    res = call(client, "read_file", bearer(), path="../../etc/passwd").json()
    assert not res["ok"] and rec.opa_inputs == [] and rec.tool_calls == []


@pytest.mark.parametrize(
    "headers",
    [
        {},
        {"Authorization": "Bearer garbage"},
        bearer(aud="lab-agent"),        # user token not exchanged: wrong audience
        bearer(azp="some-other-client"),  # right audience, obtained by someone else
        bearer(exp=int(time.time()) - 5),
    ],
)
def test_bad_tokens_get_401_and_nothing_runs(client, rec, headers):
    assert call(client, "read_file", headers, path="public/handbook.md").status_code == 401
    assert rec.opa_inputs == [] and rec.tool_calls == []


def test_identity_comes_from_the_token_not_from_the_caller(client, rec):
    headers = {**bearer(user="alice", roles=("analyst",)), "X-Lab-User": "bob"}
    call(client, "query_db", headers, sql="SELECT 1")
    assert rec.opa_inputs[0]["user"] == {"name": "alice", "roles": ["analyst"]}
    assert rec.tool_calls[0]["headers"]["x-lab-user"] == "alice"


def test_catalogue_is_proxied(client):
    assert client.get("/tools").json() == [{"name": "read_file"}]
