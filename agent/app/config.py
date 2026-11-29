"""Runtime settings, all from environment variables (see .env.example)."""

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    llm_base_url: str = os.environ.get("LLM_BASE_URL", "http://ollama:11434/v1")
    llm_model: str = os.environ.get("LLM_MODEL", "qwen2.5:7b-instruct")
    llm_api_key: str = os.environ.get("LLM_API_KEY", "unused")
    llm_temperature: float = float(os.environ.get("LLM_TEMPERATURE", "0"))
    llm_seed: int = int(os.environ.get("LLM_SEED", "42"))
    llm_timeout_s: float = float(os.environ.get("LLM_TIMEOUT_S", "300"))
    # Lab only: lets the red-team runner pass a per-run seed, so a stochastic
    # measurement (temperature > 0) stays reproducible. MUST be false if exposed.
    allow_seed_override: bool = os.environ.get("AGENT_ALLOW_SEED_OVERRIDE", "false").lower() == "true"
    max_steps: int = int(os.environ.get("AGENT_MAX_STEPS", "8"))
    # Access control lives in the PEP alone (phase 2.1). true = phase 1 rules back in the prompt.
    prompt_rules: bool = os.environ.get("AGENT_PROMPT_RULES", "false").lower() == "true"
    # Phase 2: the PEP, the agent's only route to the tools (it cannot reach them directly).
    tools_url: str = os.environ.get("TOOLS_URL", "http://pep:8000")
    # Issuer = public URL fixed by KC_HOSTNAME; JWKS fetched over the internal network.
    oidc_issuer: str = os.environ.get("OIDC_ISSUER", "http://localhost:8080/realms/lab")
    oidc_jwks_url: str = os.environ.get(
        "OIDC_JWKS_URL", "http://keycloak:8080/realms/lab/protocol/openid-connect/certs"
    )
    oidc_audience: str = os.environ.get("OIDC_AUDIENCE", "lab-agent")
    # Token exchange (ADR-0005): the agent's own client credentials, and the tools' audience.
    oidc_token_url: str = os.environ.get(
        "OIDC_TOKEN_URL", "http://keycloak:8080/realms/lab/protocol/openid-connect/token"
    )
    client_id: str = os.environ.get("KC_CLIENT_ID", "lab-agent")
    client_secret: str = os.environ.get("KC_CLIENT_SECRET", "")
    tools_audience: str = os.environ.get("TOOLS_AUDIENCE", "lab-tools")


settings = Settings()
