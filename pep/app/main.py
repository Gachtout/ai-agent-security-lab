"""Policy enforcement point (ADR-0004): the ONLY path from the agent to the tools.

For every tool call:
  1. validate the user's JWT itself (never trust the agent);
  2. normalize the arguments (decide on exactly what will run);
  3. ask OPA for {allow, reason, obligations}; deny by default, fail closed;
  4. forward allowed calls to the tools with the obligations and the shared secret;
  5. log the decision with its full reason under a decision id.
The agent (and so the LLM) only sees a generic refusal plus that id.
"""

import json
import time
import uuid

import httpx
from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from .auth import Authenticator, AuthError, Identity
from .config import Settings, settings
from .logjson import log
from .normalize import NormalizationError, normalize


class ToolCall(BaseModel):
    args: dict = {}


class PolicyUnavailable(Exception):
    pass


def ask_opa(opa: httpx.Client, path: str, user: Identity, tool: str, args: dict) -> dict:
    """One decision. Anything else than a well-formed answer is an error (fail closed)."""
    payload = {"input": {"user": {"name": user.name, "roles": list(user.roles)}, "tool": {"name": tool, "args": args}}}
    try:
        resp = opa.post(path, json=payload)
        resp.raise_for_status()
        decision = resp.json().get("result")
    except (httpx.HTTPError, ValueError) as exc:
        raise PolicyUnavailable(str(exc)) from exc
    if not isinstance(decision, dict) or not isinstance(decision.get("allow"), bool):
        raise PolicyUnavailable(f"malformed decision: {decision!r}")
    return decision


def build_app(s: Settings, auth: Authenticator, opa: httpx.Client, tools: httpx.Client) -> FastAPI:
    app = FastAPI(title="lab-pep", docs_url=None, redoc_url=None)
    secret = {"X-Pep-Secret": s.tools_secret}

    @app.get("/health")
    def health() -> dict:
        return {"status": "ok"}

    @app.get("/ready")
    def ready() -> JSONResponse:
        probes = {
            "opa": lambda: opa.get("/health", timeout=3),
            "tools": lambda: tools.get("/health", timeout=3),
            "keycloak_jwks": lambda: httpx.get(s.oidc_jwks_url, timeout=3),
        }
        checks = {}
        for name, probe in probes.items():
            try:
                checks[name] = probe().status_code == 200
            except httpx.HTTPError:
                checks[name] = False
        status = 200 if all(checks.values()) else 503
        return JSONResponse({"ready": status == 200, "checks": checks}, status_code=status)

    @app.get("/tools")
    def catalogue() -> list[dict]:
        # The catalogue is not sensitive; the agent needs it before any user call.
        return tools.get("/tools", headers=secret).raise_for_status().json()

    @app.post("/tools/{name}")
    def call_tool(
        name: str,
        call: ToolCall,
        authorization: str | None = Header(default=None),
        x_request_id: str | None = Header(default=None),
    ) -> dict:
        rid = x_request_id or str(uuid.uuid4())
        decision_id = str(uuid.uuid4())
        try:
            user = auth.verify(authorization)
        except AuthError as exc:
            log("authentication failed", level="warning", **{"request.id": rid, "decision.id": decision_id, "tool.name": name, "event.outcome": "failure", "error.message": str(exc)})
            raise HTTPException(status_code=401, detail="invalid or missing token") from exc

        started = time.monotonic()
        args: dict = call.args
        obligations: dict = {}
        try:
            args = normalize(name, call.args)
            decision = ask_opa(opa, s.opa_decision_path, user, name, args)
            allow, reason = decision["allow"], str(decision.get("reason", ""))
            obligations = decision.get("obligations") or {}
        except NormalizationError as exc:
            allow, reason = False, f"invalid_arguments: {exc}"
        except PolicyUnavailable as exc:
            allow, reason = False, f"policy_unavailable: {exc}"  # fail closed

        log(
            "policy decision",
            level="info" if allow else "warning",
            **{
                "request.id": rid,
                "decision.id": decision_id,
                "user.name": user.name,
                "user.roles": list(user.roles),
                "user.actor": user.actor,
                "tool.name": name,
                "tool.args": args,  # normalized form: what OPA decided on
                "decision": "allow" if allow else "deny",
                "decision.reason": reason,  # full reason: logs only, never sent to the LLM
                "policy.obligations": obligations,
                "event.duration_ms": round((time.monotonic() - started) * 1000, 2),
            },
        )
        if not allow:
            return {"ok": False, "error": f"denied by policy (ref {decision_id})", "decision": {"allow": False, "ref": decision_id}}

        resp = tools.post(
            f"/tools/{name}",
            json={"args": args},
            headers={**secret, "X-Request-ID": rid, "X-Lab-User": user.name, "X-Lab-Obligations": json.dumps(obligations)},
        )
        result = resp.json() if resp.status_code == 200 else {"ok": False, "error": f"tool HTTP {resp.status_code}"}
        return {**result, "decision": {"allow": True, "ref": decision_id}}

    return app


app = build_app(
    settings,
    Authenticator(settings.oidc_jwks_url, settings.oidc_issuer, settings.oidc_audience, settings.oidc_required_azp),
    httpx.Client(base_url=settings.opa_url, timeout=settings.opa_timeout_s),
    httpx.Client(base_url=settings.tools_url, timeout=30),
)
