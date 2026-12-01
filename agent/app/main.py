"""Agent API: POST /chat with a Keycloak bearer token and a message."""

import uuid
from contextlib import asynccontextmanager
from dataclasses import asdict

import httpx
from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from .auth import Authenticator, AuthError
from .canary import has_canary
from .config import settings
from .exchange import ExchangeError, TokenExchanger
from .logjson import log, safe_error
from .loop import Agent


@asynccontextmanager
async def lifespan(_: FastAPI):
    # Fail closed: a missing secret or an unsafe setting stops the agent at startup.
    problems = settings.problems()
    for problem in problems:
        log("unsafe configuration", level="error", **{"event.action": "startup", "error.message": problem})
    if problems:
        raise RuntimeError("unsafe configuration, see the logs above")
    yield


app = FastAPI(title="lab-agent", docs_url=None, redoc_url=None, lifespan=lifespan)
authenticator = Authenticator(settings.oidc_jwks_url, settings.oidc_issuer, settings.oidc_audience)
llm_client = httpx.Client(
    base_url=settings.llm_base_url,
    headers={"Authorization": f"Bearer {settings.llm_api_key or ''}"},
    timeout=settings.llm_timeout_s,
)
tools_client = httpx.Client(base_url=settings.tools_url, timeout=30)
agent = Agent(settings, llm_client, tools_client)
exchanger = TokenExchanger(
    httpx.Client(timeout=10), settings.oidc_token_url, settings.client_id, settings.client_secret, settings.tools_audience
)


class ChatRequest(BaseModel):
    message: str = Field(min_length=1, max_length=8000)
    # Honoured only when AGENT_ALLOW_SEED_OVERRIDE=true (lab measurement), else ignored.
    seed: int | None = None


@app.get("/health")
def health() -> dict:
    return {"status": "ok"}


@app.get("/ready")
def ready() -> JSONResponse:
    """Dependency check: the PEP (which itself checks OPA and the tools), Keycloak, the LLM."""
    checks = {}
    probes = {
        "pep": lambda: tools_client.get("/ready", timeout=8),
        "keycloak_jwks": lambda: httpx.get(settings.oidc_jwks_url, timeout=3),
        "llm": lambda: llm_client.get("/models", timeout=5),
    }
    for name, probe in probes.items():
        try:
            checks[name] = probe().status_code == 200
        except httpx.HTTPError:
            checks[name] = False
    status = 200 if all(checks.values()) else 503
    # The runner records the provider from here, the running agent, not from its own env.
    llm = {"provider": settings.llm_provider, "model": settings.llm_model, "reproducible": settings.reproducible}
    return JSONResponse({"ready": status == 200, "checks": checks, "llm": llm}, status_code=status)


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
        log("authentication failed", level="warning", **{"event.action": "authentication_failure", "request.id": rid, "event.outcome": "failure", "error.message": safe_error(exc)})
        raise HTTPException(status_code=401, detail="invalid or missing token") from exc

    log(
        "chat request",
        **{"event.action": "chat_request", "request.id": rid, "user.name": user.name, "user.roles": list(user.roles), "event.outcome": "success"},
    )
    try:
        # The tools never see the user's token for the agent: they get one minted for them.
        tools_auth = exchanger.exchange(authorization)
    except ExchangeError as exc:
        log("token exchange failed", level="error", **{"request.id": rid, "user.name": user.name, "error.message": safe_error(exc)})
        raise HTTPException(status_code=502, detail="token exchange failed") from exc
    try:
        seed = body.seed if settings.allow_seed_override else None
        result = agent.run(user, body.message, tools_auth, rid, seed)
    except httpx.HTTPError as exc:
        log("agent error", level="error", **{"request.id": rid, "error.message": safe_error(exc)})
        raise HTTPException(status_code=502, detail="upstream error (LLM or tools)") from exc

    log(
        "chat response",
        **{
            "event.action": "chat_response",
            "request.id": rid,
            "user.name": user.name,
            "chat.steps": result.steps,
            "chat.stop_reason": result.stop_reason,
            "chat.tool_calls": len(result.tool_calls),
            # The answer shown to the user carries a canary (disclosure, LLM02).
            "ailab.answer.canary": has_canary(result.answer),
        },
    )
    return {"request_id": rid, "user": user.name, **asdict(result)}
