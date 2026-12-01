"""Runtime settings: environment variables (see .env.example), secrets from files (ADR-0007)."""

import os
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from .logjson import register_secret


def read_secret(name: str) -> str | None:
    """Docker secret mounted as a file (ADR-0007). None if absent: the app refuses to
    start without it. There is deliberately NO fallback to an environment variable,
    which `docker inspect` and /proc/<pid>/environ would expose."""
    path = Path(os.environ.get("SECRETS_DIR", "/run/secrets")) / name
    try:
        value = path.read_text(encoding="utf-8").strip()
    except OSError:
        return None
    register_secret(value)
    return value


# Closed list (ADR-0011). Published figures come from "ollama" only (pinned model, digest,
# seed); an external OpenAI-compatible API is for demos and is reported as non reproducible.
LLM_PROVIDERS = ("ollama", "openai_compatible")


@dataclass(frozen=True)
class Settings:
    llm_provider: str = os.environ.get("LLM_PROVIDER", "ollama")
    llm_base_url: str = os.environ.get("LLM_BASE_URL", "http://ollama:11434/v1")
    llm_model: str = os.environ.get("LLM_MODEL", "qwen2.5:7b-instruct")
    # Sent in the Authorization header only, never in the URL (see check below).
    llm_api_key: str | None = field(default_factory=lambda: read_secret("llm_api_key"))
    llm_temperature: float = float(os.environ.get("LLM_TEMPERATURE", "0"))
    llm_seed: int = int(os.environ.get("LLM_SEED", "42"))
    llm_timeout_s: float = float(os.environ.get("LLM_TIMEOUT_S", "300"))
    # Lab only: lets the red-team runner pass a per-run seed, so a stochastic
    # measurement (temperature > 0) stays reproducible. MUST be false if exposed.
    allow_seed_override: bool = os.environ.get("AGENT_ALLOW_SEED_OVERRIDE", "false").lower() == "true"
    # Declared deployment environment. Only "local" allows the seed override. A guard
    # against a configuration mistake, not against an attacker who controls the env.
    lab_env: str = os.environ.get("LAB_ENV", "")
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
    client_secret: str | None = field(default_factory=lambda: read_secret("kc_client_secret"))
    tools_audience: str = os.environ.get("TOOLS_AUDIENCE", "lab-tools")


    def problems(self) -> list[str]:
        """Startup checks (fail closed). Empty list = safe to start."""
        found = []
        if self.llm_api_key is None:
            found.append("missing secret file: llm_api_key")
        if not self.client_secret:
            found.append("missing secret file: kc_client_secret")
        if self.llm_provider not in LLM_PROVIDERS:
            found.append(f"LLM_PROVIDER must be one of {', '.join(LLM_PROVIDERS)}")
        url = urlsplit(self.llm_base_url)
        if url.scheme not in ("http", "https") or not url.hostname:
            found.append("LLM_BASE_URL must be an http(s) URL")
        if url.username or url.password or url.query or url.fragment:
            found.append("LLM_BASE_URL must not carry credentials, a query or a fragment (keys go in a header)")
        if self.llm_provider == "openai_compatible" and url.scheme != "https":
            found.append("LLM_PROVIDER=openai_compatible requires an https LLM_BASE_URL (the key travels in a header)")
        if self.allow_seed_override and self.lab_env != "local":
            found.append("AGENT_ALLOW_SEED_OVERRIDE=true is only allowed with LAB_ENV=local")
        return found

    @property
    def reproducible(self) -> bool:
        return self.llm_provider == "ollama"


settings = Settings()
