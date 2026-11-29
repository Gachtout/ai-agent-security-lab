"""The PEP validates the user's token ITSELF: it never trusts the identity the agent claims."""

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
    actor: str | None  # azp: the client that obtained the token (the agent, after token exchange)
    token_id: str  # jti: one per exchanged token, i.e. one per chat request (ADR-0006 session key)


class AuthError(Exception):
    pass


class Authenticator:
    def __init__(self, jwks_url: str, issuer: str, audience: str, required_azp: str | None = None, jwks_client=None):
        self.issuer = issuer
        self.audience = audience
        self.required_azp = required_azp or None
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
                algorithms=["RS256"],  # pinned: no `alg: none`, no RS256->HS256 confusion
                audience=self.audience,
                issuer=self.issuer,
                options={"require": ["exp", "iat", "iss", "aud", "sub", "jti"]},
                leeway=CLOCK_SKEW_LEEWAY_S,
            )
        except jwt.PyJWTError as exc:
            raise AuthError(f"invalid token: {exc}") from exc
        # After token exchange (ADR-0005) the token must have been obtained BY the agent.
        if self.required_azp and claims.get("azp") != self.required_azp:
            raise AuthError(f"unexpected azp: {claims.get('azp')!r}")
        return Identity(
            name=claims.get("preferred_username", claims["sub"]),
            roles=tuple(claims.get("realm_access", {}).get("roles", [])),
            subject=claims["sub"],
            actor=claims.get("azp"),
            token_id=claims["jti"],
        )
