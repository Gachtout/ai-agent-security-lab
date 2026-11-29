"""Token exchange (RFC 8693, Keycloak standard token exchange V2), ADR-0005.

The user's token (aud=lab-agent) is swapped for a token dedicated to the tools
(aud=lab-tools, azp=lab-agent). It keeps the user's identity and roles; only the
audience and the actor change. Done once per chat request, reused for its tool calls.
"""

import httpx

from .logjson import safe_error

GRANT = "urn:ietf:params:oauth:grant-type:token-exchange"
ACCESS_TOKEN = "urn:ietf:params:oauth:token-type:access_token"


class ExchangeError(Exception):
    pass


class TokenExchanger:
    def __init__(self, http: httpx.Client, token_url: str, client_id: str, client_secret: str, audience: str):
        self.http = http
        self.token_url = token_url
        self.client_id = client_id
        self.client_secret = client_secret
        self.audience = audience

    def exchange(self, authorization: str) -> str:
        """Bearer header in, Bearer header out."""
        subject = authorization.removeprefix("Bearer ").strip()
        try:
            resp = self.http.post(
                self.token_url,
                data={
                    "grant_type": GRANT,
                    "client_id": self.client_id,
                    "client_secret": self.client_secret,
                    "subject_token": subject,
                    "subject_token_type": ACCESS_TOKEN,
                    "requested_token_type": ACCESS_TOKEN,
                    "audience": self.audience,
                },
            )
        except httpx.HTTPError as exc:
            raise ExchangeError(f"token endpoint unreachable: {safe_error(exc)}") from exc
        if resp.status_code != 200:
            raise ExchangeError(f"token exchange refused: HTTP {resp.status_code} {resp.text[:200]}")
        token = resp.json().get("access_token")
        if not token:
            raise ExchangeError("token exchange returned no access_token")
        return f"Bearer {token}"
