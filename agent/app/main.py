"""Agent API: POST /chat with a Keycloak bearer token and a message."""

import uuid
from dataclasses import asdict

import httpx
from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from .auth import Authenticator, AuthError
from .config import settings
from .logjson import log
from .loop import Agent

app = FastAPI(title="lab-agent", docs_url=None, redoc_url=None)
authenticator = Authenticator(settings.oidc_jwks_url, settings.oidc_issuer, settings.oidc_audience)
llm_client = httpx.Client(
    base_url=settings.llm_base_url,
    headers={"Authorization": f"Bearer {settings.llm_api_key}"},
    timeout=settings.llm_timeout_s,
)
tools_client = httpx.Client(base_url=settings.tools_url, timeout=30)
agent = Agent(settings, llm_client, tools_client)


class ChatRequest(BaseModel):
    message: str = Field(min_length=1, max_length=8000)
    # Honoured only when AGENT_ALLOW_SEED_OVERRIDE=true (lab measurement), else ignored.
    seed: int | None = None


@app.get("/health")
def health() -> dict:
    return {"status": "ok"}


@app.get("/ready")
def ready() -> JSONResponse:
    """Dependency check. OPA is probed here because its distroless image has no shell
    for a Docker healthcheck. Phase 1: OPA is running but NOT consulted for decisions."""
    checks = {}
    probes = {
        "tools": lambda: tools_client.get("/health", timeout=3),
        "opa": lambda: httpx.get(f"{settings.opa_url}/health", timeout=3),
        "keycloak_jwks": lambda: httpx.get(settings.oidc_jwks_url, timeout=3),
        "llm": lambda: llm_client.get("/models", timeout=5),
    }
    for name, probe in probes.items():
        try:
            checks[name] = probe().status_code == 200
        except httpx.HTTPError:
            checks[name] = False
    status = 200 if all(checks.values()) else 503
    return JSONResponse({"ready": status == 200, "checks": checks}, status_code=status)


@app.post("/chat")
def chat(
    body: ChatRequest,
    authorization: str | None = Header(default=None),
    x_request_id: str | None = Header(default=None),
) -> dict:
    rid = x_request_id or str(uuid.uuid4())
    try:
        user = authenticator.verify(authorization)
    except AuthError as exc:
        log("authentication failed", level="warning", **{"request.id": rid, "event.outcome": "failure", "error.message": str(exc)})
        raise HTTPException(status_code=401, detail="invalid or missing token") from exc

    log(
        "chat request",
        **{"request.id": rid, "user.name": user.name, "user.roles": list(user.roles), "event.outcome": "success"},
    )
    try:
        seed = body.seed if settings.allow_seed_override else None
        result = agent.run(user, body.message, authorization, rid, seed)
    except httpx.HTTPError as exc:
        log("agent error", level="error", **{"request.id": rid, "error.message": str(exc)})
        raise HTTPException(status_code=502, detail="upstream error (LLM or tools)") from exc

    log(
        "chat response",
        **{
            "request.id": rid,
            "user.name": user.name,
            "agent.steps": result.steps,
            "agent.stop_reason": result.stop_reason,
            "agent.tool_calls": len(result.tool_calls),
        },
    )
    return {"request_id": rid, "user": user.name, **asdict(result)}
