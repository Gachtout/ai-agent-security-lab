"""Runtime settings, all from environment variables (see .env.example)."""

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    tools_url: str = os.environ.get("TOOLS_URL", "http://tools:8000")
    # Shared with the tools only (never with the agent): proves the call came from the PEP.
    tools_secret: str = os.environ.get("PEP_TOOLS_SECRET", "")
    opa_url: str = os.environ.get("OPA_URL", "http://opa:8181")
    opa_decision_path: str = os.environ.get("OPA_DECISION_PATH", "/v1/data/lab/authz/decision")
    opa_timeout_s: float = float(os.environ.get("OPA_TIMEOUT_S", "2"))
    oidc_issuer: str = os.environ.get("OIDC_ISSUER", "http://localhost:8080/realms/lab")
    oidc_jwks_url: str = os.environ.get(
        "OIDC_JWKS_URL", "http://keycloak:8080/realms/lab/protocol/openid-connect/certs"
    )
    # Audience of the tokens the PEP accepts: lab-tools after token exchange (ADR-0005).
    oidc_audience: str = os.environ.get("OIDC_AUDIENCE", "lab-tools")
    # When set, the token must have been obtained by this client (azp).
    oidc_required_azp: str = os.environ.get("OIDC_REQUIRED_AZP", "")
    # Flow control (ADR-0006)
    opa_labels_path: str = os.environ.get("OPA_LABELS_PATH", "/v1/data/lab/flow/labels")
    session_ttl_s: float = float(os.environ.get("PEP_SESSION_TTL_S", "600"))
    pending_ttl_s: float = float(os.environ.get("PEP_PENDING_TTL_S", "300"))
    # Confirmation tokens come from a dedicated client the agent never sees.
    confirm_audience: str = os.environ.get("CONFIRM_AUDIENCE", "lab-confirm")
    confirm_azp: str = os.environ.get("CONFIRM_AZP", "lab-confirm")


settings = Settings()
