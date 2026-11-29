"""JWT validation: only a correctly signed, unexpired token for the right audience passes."""

import time

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from app.auth import Authenticator, AuthError

ISS, AUD = "http://localhost:8080/realms/lab", "lab-agent"
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


class FakeJWKS:
    """Stands in for PyJWKClient: always returns our test public key."""

    def get_signing_key_from_jwt(self, token):
        return type("K", (), {"key": KEY.public_key()})()


def token(key=KEY, alg="RS256", **overrides):
    now = int(time.time())
    claims = {"iss": ISS, "aud": AUD, "sub": "u1", "iat": now, "exp": now + 300,
              "preferred_username": "alice", "realm_access": {"roles": ["analyst"]}}
    claims.update(overrides)
    return "Bearer " + jwt.encode(claims, key, algorithm=alg)


@pytest.fixture()
def auth():
    return Authenticator("unused", ISS, AUD, jwks_client=FakeJWKS())


def test_valid_token_gives_identity(auth):
    ident = auth.verify(token())
    assert ident.name == "alice" and ident.roles == ("analyst",)


@pytest.mark.parametrize(
    "bad",
    [
        lambda: token(exp=int(time.time()) - 10),          # expired
        lambda: token(aud="another-client"),               # wrong audience
        lambda: token(iss="http://evil/realms/lab"),       # wrong issuer
        lambda: token(key=OTHER_KEY),                      # forged signature
        lambda: "Bearer " + jwt.encode({"iss": ISS, "aud": AUD, "sub": "u1", "exp": int(time.time()) + 60, "iat": int(time.time())}, None, algorithm="none"),
        lambda: None,                                      # no header
        lambda: "Basic abc",                               # wrong scheme
    ],
)
def test_invalid_tokens_are_rejected(auth, bad):
    with pytest.raises(AuthError):
        auth.verify(bad())


def test_small_clock_skew_is_tolerated_but_a_future_token_is_not(auth):
    # Phase 3 finding: Keycloak's clock ran ahead of ours, "not yet valid (iat)".
    assert auth.verify(token(iat=int(time.time()) + 2))
    with pytest.raises(AuthError):
        auth.verify(token(iat=int(time.time()) + 60))


# ------------------------------------------------------------------ token exchange (ADR-0005)

import httpx  # noqa: E402

from app.exchange import ExchangeError, TokenExchanger  # noqa: E402


def make_exchanger(handler):
    return TokenExchanger(httpx.Client(transport=httpx.MockTransport(handler)), "http://kc/token", "lab-agent", "s3cret", "lab-tools")


def test_exchange_sends_rfc8693_request_and_returns_bearer():
    seen = {}

    def kc(request):
        seen.update(dict(httpx.QueryParams(request.content.decode())))
        return httpx.Response(200, json={"access_token": "exchanged"})

    assert make_exchanger(kc).exchange("Bearer user-token") == "Bearer exchanged"
    assert seen["grant_type"] == "urn:ietf:params:oauth:grant-type:token-exchange"
    assert seen["subject_token"] == "user-token" and seen["audience"] == "lab-tools"
    assert seen["client_id"] == "lab-agent" and seen["client_secret"] == "s3cret"


@pytest.mark.parametrize("response", [httpx.Response(400, json={"error": "invalid_request"}), httpx.Response(200, json={})])
def test_exchange_failure_raises(response):
    with pytest.raises(ExchangeError):
        make_exchanger(lambda request: response).exchange("Bearer user-token")
