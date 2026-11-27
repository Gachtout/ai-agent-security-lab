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
