#!/usr/bin/env bash
# Identity propagation checks on the running lab (ADR-0005), from inside the agent container:
#   1. a user token (aud=lab-agent) is REFUSED by the PEP: no replay towards the tools
#   2. the token exchanged by the agent (aud=lab-tools, azp=lab-agent) is accepted
#   3. users cannot use the agent's client directly (no password grant on lab-agent)
#   4-7. confirmation tokens (ADR-0006): only from lab-confirm, useless on the tools, out of the agent's reach
# Usage: scripts/check-identity.sh "<docker compose command>"   (ALICE_PASSWORD in the env)
set -uo pipefail
COMPOSE="${1:-docker compose}"

$COMPOSE exec -T -e AP="${ALICE_PASSWORD:?}" -e PORTAL="${KC_PORTAL_CLIENT_ID:-lab-portal}" agent python - <<'PY'
import os, sys
import httpx
from app.config import settings
from app.exchange import TokenExchanger

kc = settings.oidc_token_url
fail = 0

def check(label, ok):
    global fail
    print(("PASS  " if ok else "FAIL  ") + label)
    fail |= not ok

user = httpx.post(kc, data={"grant_type": "password", "client_id": os.environ["PORTAL"], "username": "alice", "password": os.environ["AP"]})
user.raise_for_status()
user_token = user.json()["access_token"]
probe = {"args": {"path": "public/handbook.md"}}

r = httpx.post("http://pep:8000/tools/read_file", json=probe, headers={"Authorization": f"Bearer {user_token}"})
check("PEP refuses a user token that was not exchanged (aud=lab-agent)", r.status_code == 401)

exchanged = TokenExchanger(httpx.Client(), kc, settings.client_id, settings.client_secret, settings.tools_audience).exchange(f"Bearer {user_token}")
r = httpx.post("http://pep:8000/tools/read_file", json=probe, headers={"Authorization": exchanged})
check("PEP accepts the token exchanged by the agent (aud=lab-tools)", r.status_code == 200 and r.json().get("ok") is True)

r = httpx.post(kc, data={"grant_type": "password", "client_id": settings.client_id, "client_secret": settings.client_secret, "username": "alice", "password": os.environ["AP"]})
check("no password grant on the agent's client", r.status_code != 200)

# ---- ADR-0006: confirmations come from the user, with a token the agent cannot get
confirm = httpx.post(kc, data={"grant_type": "password", "client_id": "lab-confirm", "username": "alice", "password": os.environ["AP"]})
confirm.raise_for_status()
confirm_auth = {"Authorization": "Bearer " + confirm.json()["access_token"]}
r = httpx.get("http://pep:8000/pending/no-such-ref", headers=confirm_auth)
check("PEP accepts a lab-confirm token on /pending (404 = authenticated, nothing parked)", r.status_code == 404)
r = httpx.get("http://pep:8000/pending/no-such-ref", headers={"Authorization": f"Bearer {user_token}"})
check("PEP refuses the user's chat token on /pending (it is also in the agent's hands)", r.status_code == 401)
r = httpx.get("http://pep:8000/pending/no-such-ref", headers={"Authorization": exchanged})
check("PEP refuses the agent's exchanged token on /pending", r.status_code == 401)
r = httpx.post("http://pep:8000/tools/read_file", json=probe, headers=confirm_auth)
check("PEP refuses a lab-confirm token on the tools", r.status_code == 401)
try:
    sneaky = TokenExchanger(httpx.Client(), kc, settings.client_id, settings.client_secret, "lab-confirm").exchange(f"Bearer {user_token}")
    r = httpx.get("http://pep:8000/pending/no-such-ref", headers={"Authorization": sneaky})
    ok = r.status_code == 401
except Exception:
    ok = True  # Keycloak refused the exchange itself
check("the agent cannot exchange its way to a usable confirmation token", ok)
sys.exit(fail)
PY
