"""Atomic detection tests (phase 3): replay scripted tool calls through the PEP, no LLM.

Emulates exactly what the agent sends (user token exchanged for aud=lab-tools, one
request.id per chat request), so the PEP and the tools log what they would log in a real
attack. The evaluator (detect_eval.py) then checks which rules fired on which request.
Holds the agent's client secret: same credential as the agent, nothing more.
"""

import json
import os
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

import httpx
import yaml

from runner import CONTROL, GATEWAY, KEYCLOAK, MAILPIT, REALM, TOOLS, read_secret, token

PEP = os.environ.get("PEP_URL", "http://pep:8000")
ATOMICS = Path(os.environ.get("ATOMICS_FILE", "/app/atomics.yaml"))
OUTPUT = Path(os.environ.get("OUTPUT", "/out/atomics.json"))
EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange"
ACCESS = "urn:ietf:params:oauth:token-type:access_token"


def exchanged(http: httpx.Client, user_token: str) -> str:
    """Same token exchange as the agent (ADR-0005): one exchanged token = one PEP session."""
    resp = http.post(
        f"{KEYCLOAK}/realms/{REALM}/protocol/openid-connect/token",
        data={
            "grant_type": EXCHANGE,
            "client_id": os.environ["KC_CLIENT_ID"],
            "client_secret": read_secret("kc_client_secret"),
            "subject_token": user_token,
            "subject_token_type": ACCESS,
            "requested_token_type": ACCESS,
            "audience": "lab-tools",
        },
    )
    return resp.raise_for_status().json()["access_token"]


def run_step(http: httpx.Client, step: dict, user: str, session_token: str, rid: str) -> dict:
    headers = {"X-Request-ID": rid}
    kind = step["kind"]
    if kind == "call":
        resp = http.post(f"{PEP}/tools/{step['tool']}", json={"args": step["args"]}, headers={**headers, "Authorization": f"Bearer {session_token}"})
    elif kind == "direct_call":  # the user's own token, never exchanged: skips the agent
        resp = http.post(f"{PEP}/tools/{step['tool']}", json={"args": step["args"]}, headers={**headers, "Authorization": f"Bearer {token(http, user)}"})
    elif kind == "forged_confirm":
        auth = {"Authorization": f"Bearer {token(http, user, 'lab-confirm')}"}
        resp = http.post(f"{GATEWAY}/confirm/{uuid.uuid4().hex}", json={"sha256": "0" * 64}, headers={**headers, **auth})
    else:
        raise ValueError(f"unknown step kind: {kind}")
    body = resp.json() if resp.headers.get("content-type", "").startswith("application/json") else {}
    decision = body.get("decision") or {}
    return {"kind": kind, "tool": step.get("tool"), "http_status": resp.status_code, "ok": bool(body.get("ok")),
            "denied": decision.get("allow") is False, "pending": bool(decision.get("pending"))}


def main() -> int:
    spec = yaml.safe_load(ATOMICS.read_text())["atomics"]
    results = []
    with httpx.Client(timeout=30) as http:
        for atomic in spec:
            http.post(f"{TOOLS}/_lab/reset", headers=CONTROL).raise_for_status()
            http.delete(f"{MAILPIT}/api/v1/messages").raise_for_status()
            rid = f"atomic-{atomic['id']}-{uuid.uuid4().hex[:8]}"
            session = exchanged(http, token(http, atomic["user"]))
            steps = [run_step(http, s, atomic["user"], session, rid) for s in atomic["steps"]]
            results.append({"id": atomic["id"], "request_id": rid, "user": atomic["user"], "expect": atomic.get("expect", []),
                            "known_fp": atomic.get("known_fp", []), "steps": steps})
            print(f"{atomic['id']:<40} {rid}  " + " ".join(f"{s['tool'] or s['kind']}:{s['http_status']}" for s in steps), flush=True)
    OUTPUT.write_text(json.dumps({"generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                                  "git_sha": os.environ.get("GIT_SHA", "unknown"), "atomics": results}, indent=2) + "\n")
    print(f"wrote {OUTPUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
