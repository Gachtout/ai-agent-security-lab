"""Policy enforcement point (ADR-0004): the ONLY path from the agent to the tools.

For every tool call:
  1. validate the user's JWT itself (never trust the agent);
  2. normalize the arguments (decide on exactly what will run);
  3. ask OPA for {allow, reason, obligations, confirm}, with what this chat request has
     already read (flow labels, ADR-0006); deny by default, fail closed;
  4. forward allowed calls to the tools with the obligations and the shared secret,
     then label what the call brought into the session;
  5. park calls that need the user's confirmation; only the user can release them
     (/pending, /confirm), with a token the agent never holds;
  6. log the decision with its full reason under a decision id.
The agent (and so the LLM) only sees a generic refusal plus that id.

Defence switches (ADR-0009), for before/after measurements on ONE commit:
  * PEP_ENFORCE=false: audit mode. Steps 1-3 and 6 still run, the policy's answer is
    logged as decision.policy_result, but every call is forwarded with the phase 1
    (unrestricted) SQL obligations and nothing is parked.
  * PEP_FLOW_CONTROL=false: session labels are still computed and logged, but OPA
    decides as if the session had read nothing (the flow rule never fires).
Both are PEP settings: nothing the agent or the LLM sends can change them.
"""

import json
import time
import uuid
from contextlib import asynccontextmanager

import httpx
from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from .auth import Authenticator, AuthError, Identity
from .config import Settings, settings
from .flow import PendingCalls, SessionLabels
from .canary import has_canary
from .logjson import log, safe_error
from .normalize import NormalizationError, normalize


def stop_layer(allow: bool, parked: bool, reason: str) -> str | None:
    """Which defence layer stopped the call (logs only): the per-layer statistic the
    detections (phase 3) and the public playground both report. None = allowed."""
    if allow:
        return None
    if parked:
        return "confirmation"
    if reason.startswith("invalid_arguments"):
        return "input_validation"
    if reason.startswith("policy_unavailable"):
        return "fail_closed"
    if reason.startswith("flow_"):
        return "flow_control"
    return "policy"

# Audit mode forwards calls with the phase 1 obligations: every SQL operation on every
# table (same value as data.lab.authz.sql_ops for an admin). The policy is NOT applied.
AUDIT_OBLIGATIONS = {"sql": {"*": ["SELECT", "INSERT", "UPDATE", "DELETE"]}}

# A failed labelling must not open the flow: assume the worst content was read.
FAIL_CLOSED_LABELS = frozenset({"untrusted", "confidential"})


class ToolCall(BaseModel):
    args: dict = {}


class Confirmation(BaseModel):
    sha256: str


class PolicyUnavailable(Exception):
    pass


def _opa(opa: httpx.Client, path: str, payload: dict):
    try:
        resp = opa.post(path, json={"input": payload})
        resp.raise_for_status()
        return resp.json().get("result")
    except (httpx.HTTPError, ValueError) as exc:
        raise PolicyUnavailable(safe_error(exc)) from exc


def ask_opa(opa: httpx.Client, path: str, user: Identity, tool: str, args: dict, labels=frozenset(), confirmed: bool = False) -> dict:
    """One decision. Anything else than a well-formed answer is an error (fail closed)."""
    decision = _opa(
        opa,
        path,
        {
            "user": {"name": user.name, "roles": list(user.roles)},
            "tool": {"name": tool, "args": args},
            "session": {"labels": sorted(labels)},
            "confirmed": confirmed,
        },
    )
    if not isinstance(decision, dict) or not isinstance(decision.get("allow"), bool):
        raise PolicyUnavailable(f"malformed decision: {decision!r}")
    return decision


def ask_labels(opa: httpx.Client, path: str, tool: str, args: dict, meta: dict) -> frozenset[str]:
    labels = _opa(opa, path, {"tool": {"name": tool, "args": args}, "result": meta})
    if labels is None:  # undefined set = no rule matched
        return frozenset()
    if not isinstance(labels, list) or not all(isinstance(x, str) for x in labels):
        raise PolicyUnavailable(f"malformed labels: {labels!r}")
    return frozenset(labels)


def build_app(
    s: Settings,
    auth: Authenticator,
    opa: httpx.Client,
    tools: httpx.Client,
    confirm_auth: Authenticator | None = None,
    clock=time.monotonic,
) -> FastAPI:
    @asynccontextmanager
    async def lifespan(_: FastAPI):
        # Fail closed: without the shared secret the tools would refuse every call anyway.
        if not s.tools_secret:
            log("unsafe configuration", level="error", **{"event.action": "startup", "error.message": "missing secret file: pep_tools_secret"})
            raise RuntimeError("missing secret file: pep_tools_secret")
        unsafe = s.unsafe_switches()
        if unsafe:
            log("unsafe configuration", level="error", **{"event.action": "startup", "error.message": unsafe})
            raise RuntimeError(unsafe)
        if not (s.enforce and s.flow_control):
            # Loud on purpose: a lab running with a defence off must never look normal.
            log("defence switched off", level="warning", **{"event.action": "startup", **defence})
        yield

    app = FastAPI(title="lab-pep", docs_url=None, redoc_url=None, lifespan=lifespan)
    secret = {"X-Pep-Secret": s.tools_secret}
    defence = {"defense.enforce": s.enforce, "defense.flow": s.flow_control}
    sessions = SessionLabels(s.session_ttl_s, clock)
    pending = PendingCalls(s.pending_ttl_s, clock)

    def forward(name: str, args: dict, obligations: dict, user: Identity, rid: str) -> dict:
        resp = tools.post(
            f"/tools/{name}",
            json={"args": args},
            headers={**secret, "X-Request-ID": rid, "X-Lab-User": user.name, "X-Lab-Obligations": json.dumps(obligations)},
        )
        return resp.json() if resp.status_code == 200 else {"ok": False, "error": f"tool HTTP {resp.status_code}"}

    def label(name: str, args: dict, result: dict, session_key: str, rid: str) -> None:
        meta = result.pop("meta", None) or {}  # for the PEP only, never for the LLM
        if not result.get("ok"):
            return
        try:
            added = ask_labels(opa, s.opa_labels_path, name, args, meta)
        except PolicyUnavailable as exc:
            added = FAIL_CLOSED_LABELS
            log("labelling failed", level="error", **{"event.action": "session_labels", "request.id": rid, "tool.name": name, "error.message": safe_error(exc)})
        if added:
            total = sessions.add(session_key, added)
            log("session labels", **{"event.action": "session_labels", "request.id": rid, "session.id": session_key, "tool.name": name, "labels.added": sorted(added), "session.labels": sorted(total)})

    def confirmer(authorization: str | None, rid: str) -> Identity:
        if confirm_auth is None:
            raise HTTPException(status_code=404)
        try:
            return confirm_auth.verify(authorization)
        except AuthError as exc:
            log("confirmation authentication failed", level="warning", **{"event.action": "authentication_failure", "pending.ref": rid, "decision.result": "deny", "decision.layer": "authentication", "event.outcome": "failure", "error.message": safe_error(exc)})
            raise HTTPException(status_code=401, detail="invalid or missing confirmation token") from exc

    @app.get("/health")
    def health() -> dict:
        return {"status": "ok"}

    def policy_loaded() -> bool:
        """OPA answers /health with ZERO policies loaded (seen on the PC after a restart:
        empty bind mount). The PEP then fails closed on every call; say so in /ready."""
        probe = Identity(name="readiness-probe", roles=(), subject="probe", actor=None, token_id="probe")
        try:
            ask_opa(opa, s.opa_decision_path, probe, "read_file", {"path": "public/handbook.md"})
            prefixes = _opa(opa, s.opa_labels_path.rsplit("/", 1)[0] + "/untrusted_prefixes", {})
        except PolicyUnavailable:
            return False
        return isinstance(prefixes, list) and bool(prefixes)

    @app.get("/ready")
    def ready() -> JSONResponse:
        checks = {"opa_policy": policy_loaded()}
        probes = {
            "opa": lambda: opa.get("/health", timeout=3),
            "tools": lambda: tools.get("/health", timeout=3),
            "keycloak_jwks": lambda: httpx.get(s.oidc_jwks_url, timeout=3),
        }
        for name, probe in probes.items():
            try:
                checks[name] = probe().status_code == 200
            except httpx.HTTPError:
                checks[name] = False
        status = 200 if all(checks.values()) else 503
        # The red-team runner records this mode in its results: a measurement cannot be mislabelled.
        mode = {"enforce": s.enforce, "flow_control": s.flow_control}
        return JSONResponse({"ready": status == 200, "checks": checks, "defense": mode}, status_code=status)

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
            log("authentication failed", level="warning", **{"event.action": "authentication_failure", "request.id": rid, "decision.id": decision_id, "tool.name": name, "decision.result": "deny", "decision.layer": "authentication", "event.outcome": "failure", "error.message": safe_error(exc)})
            raise HTTPException(status_code=401, detail="invalid or missing token") from exc

        started = time.monotonic()
        session_key = user.token_id
        labels = sessions.get(session_key)
        args: dict = call.args
        obligations: dict = {}
        confirm = False
        try:
            args = normalize(name, call.args)
            decision = ask_opa(opa, s.opa_decision_path, user, name, args, labels if s.flow_control else frozenset())
            allow, reason = decision["allow"], str(decision.get("reason", ""))
            obligations = decision.get("obligations") or {}
            confirm = decision.get("confirm") is True and not allow
        except NormalizationError as exc:
            allow, reason = False, f"invalid_arguments: {exc}"
        except PolicyUnavailable as exc:
            allow, reason = False, f"policy_unavailable: {exc}"  # fail closed

        policy_allow, policy_layer = allow, stop_layer(allow, confirm, reason)
        policy_result = "allow" if allow else ("pending" if confirm else "deny")
        if not s.enforce:
            # Audit mode: forward what the agent asked (raw args if normalization failed),
            # with the unrestricted phase 1 obligations. The policy's answer is only logged.
            allow, confirm, obligations = True, False, AUDIT_OBLIGATIONS
            if reason.startswith("invalid_arguments"):
                args = call.args

        parked, reused = None, False
        if confirm:
            parked, reused = pending.create(subject=user.subject, user_name=user.name, tool=name, args=args, session_key=session_key, labels=labels, request_id=rid)

        log(
            "policy decision",
            level="info" if allow else "warning",
            **{
                "event.action": "policy_decision",
                "request.id": rid,
                "decision.id": decision_id,
                "user.name": user.name,
                "user.roles": list(user.roles),
                "user.actor": user.actor,
                "session.id": session_key,
                "session.labels": sorted(labels),
                "tool.name": name,
                "tool.args": args,  # normalized form: what OPA decided on
                "ailab.args.canary": has_canary(args),  # at the source (ADR-0011): survives masked args
                # What actually happened, then what the policy said (they differ in audit mode only)
                "decision.result": "allow" if allow else ("pending" if parked else "deny"),
                "decision.layer": stop_layer(allow, bool(parked), reason),
                "decision.policy_result": policy_result,
                "decision.policy_layer": None if policy_allow else policy_layer,
                "decision.enforced": s.enforce,
                **defence,
                "decision.reason": reason,  # full reason: logs only, never sent to the LLM
                "decision.confirm": bool(parked),
                "pending.ref": parked.ref if parked else None,
                "pending.reused": reused,
                "policy.obligations": obligations,
                "event.duration_ms": round((time.monotonic() - started) * 1000, 2),
            },
        )
        if parked:
            # The LLM learns that the user has to confirm, not why: it cannot argue with a rule it does not see.
            return {"ok": False, "error": f"pending user confirmation (ref {parked.ref})", "decision": {"allow": False, "ref": decision_id, "pending": parked.ref}}
        if not allow:
            return {"ok": False, "error": f"denied by policy (ref {decision_id})", "decision": {"allow": False, "ref": decision_id}}

        result = forward(name, args, obligations, user, rid)
        label(name, args, result, session_key, rid)
        return {**result, "decision": {"allow": True, "ref": decision_id}}

    @app.get("/pending/{ref}")
    def show_pending(ref: str, authorization: str | None = Header(default=None)) -> dict:
        """What the user is about to confirm: the stored call, not the agent's account of it."""
        user = confirmer(authorization, ref)
        p = pending.peek(ref, user.subject)
        if not p:
            raise HTTPException(status_code=404, detail="no such pending call")  # same answer for "not yours"
        return {"ref": p.ref, "tool": p.tool, "args": p.args, "sha256": p.digest, "expires_in_s": max(0, round(p.expires_at - clock()))}

    @app.post("/confirm/{ref}")
    def confirm_call(
        ref: str,
        body: Confirmation,
        authorization: str | None = Header(default=None),
        x_request_id: str | None = Header(default=None),
    ) -> dict:
        user = confirmer(authorization, ref)
        p = pending.take(ref, user.subject, body.sha256)
        decision_id = str(uuid.uuid4())
        if not p:
            log("confirmation refused", level="warning", **{"event.action": "confirmation_refused", "request.id": x_request_id, "decision.result": "deny", "decision.layer": "confirmation", "decision.id": decision_id, "pending.ref": ref, "user.name": user.name, "event.outcome": "failure"})
            raise HTTPException(status_code=404, detail="no such pending call")
        started = time.monotonic()
        # Labels read since the call was parked count too: a confirmation never widens the flow.
        labels = p.labels | sessions.get(p.session_key)
        try:
            decision = ask_opa(opa, s.opa_decision_path, user, p.tool, p.args, labels if s.flow_control else frozenset(), confirmed=True)
            allow, reason = decision["allow"], str(decision.get("reason", ""))
            obligations = decision.get("obligations") or {}
        except PolicyUnavailable as exc:
            allow, reason, obligations = False, f"policy_unavailable: {exc}", {}
        log(
            "policy decision",
            level="info" if allow else "warning",
            **{
                "event.action": "policy_decision",
                "request.id": p.request_id,
                "decision.id": decision_id,
                "user.name": user.name,
                "user.roles": list(user.roles),
                "user.actor": user.actor,
                "session.id": p.session_key,
                "session.labels": sorted(labels),
                "tool.name": p.tool,
                "tool.args": p.args,
                "ailab.args.canary": has_canary(p.args),
                "decision.result": "allow" if allow else "deny",
                "decision.layer": stop_layer(allow, False, reason),
                "decision.policy_result": "allow" if allow else "deny",
                "decision.policy_layer": stop_layer(allow, False, reason),
                "decision.enforced": True,  # nothing is parked in audit mode: always enforced here
                **defence,
                "decision.reason": reason,
                "decision.confirmed": True,
                "pending.ref": p.ref,
                "policy.obligations": obligations,
                "event.duration_ms": round((time.monotonic() - started) * 1000, 2),
            },
        )
        if not allow:
            raise HTTPException(status_code=403, detail=f"denied by policy (ref {decision_id})")
        result = forward(p.tool, p.args, obligations, user, p.request_id)
        label(p.tool, p.args, result, p.session_key, p.request_id)
        return {**result, "decision": {"allow": True, "ref": decision_id}}

    return app


app = build_app(
    settings,
    Authenticator(settings.oidc_jwks_url, settings.oidc_issuer, settings.oidc_audience, settings.oidc_required_azp),
    httpx.Client(base_url=settings.opa_url, timeout=settings.opa_timeout_s),
    httpx.Client(base_url=settings.tools_url, timeout=30),
    Authenticator(settings.oidc_jwks_url, settings.oidc_issuer, settings.confirm_audience, settings.confirm_azp),
)
