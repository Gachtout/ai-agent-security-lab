"""Bearer token validation against Keycloak's JWKS.

The agent checks the token before spending any LLM call. It is NOT the access control:
the PEP validates the token again and decides each tool call (ADR-0004).
"""

from dataclasses import dataclass

import jwt

# Keycloak and this service read different clocks (Docker Desktop on WSL drifts by up to a
# second): with no leeway, a token used right after it was issued can fail with "not yet
# valid (iat)". Phase 3 measured it in 17 of 680 runs. A few seconds of leeway is the usual
# answer (RFC 7519 section 4.1.4); it barely widens the replay window of a 5-minute token.
CLOCK_SKEW_LEEWAY_S = 5


@dataclass(frozen=True)
class Identity:
    name: str
    roles: tuple[str, ...]
    subject: str


class AuthError(Exception):
    pass


class Authenticator:
    def __init__(self, jwks_url: str, issuer: str, audience: str, jwks_client=None):
        self.issuer = issuer
        self.audience = audience
        # Keys are cached; a token signed by an unknown `kid` triggers one refetch.
        self._jwks = jwks_client or jwt.PyJWKClient(jwks_url, cache_keys=True, lifespan=300)

    def verify(self, authorization: str | None) -> Identity:
        if not authorization or not authorization.startswith("Bearer "):
            raise AuthError("missing bearer token")
        token = authorization.removeprefix("Bearer ").strip()
        try:
            key = self._jwks.get_signing_key_from_jwt(token).key
            claims = jwt.decode(
                token,
                key,
                # Pinned algorithm: blocks `alg: none` and RS256->HS256 confusion.
                algorithms=["RS256"],
                audience=self.audience,
                issuer=self.issuer,
                options={"require": ["exp", "iat", "iss", "aud", "sub"]},
                leeway=CLOCK_SKEW_LEEWAY_S,
            )
        except jwt.PyJWTError as exc:
            raise AuthError(f"invalid token: {exc}") from exc
        return Identity(
            name=claims.get("preferred_username", claims["sub"]),
            roles=tuple(claims.get("realm_access", {}).get("roles", [])),
            subject=claims["sub"],
        )
