#!/usr/bin/env bash
# Fetch an access token for a demo user through the gateway (host side).
# Usage: identity/get-token.sh alice|bob   -> prints the raw access token
# Password grant: fine for a scripted lab, never for a real client (see threat model).
set -euo pipefail

user="${1:?usage: get-token.sh alice|bob}"
case "$user" in
  alice) pass="${ALICE_PASSWORD:?}" ;;
  bob)   pass="${BOB_PASSWORD:?}" ;;
  *) echo "unknown user: $user" >&2; exit 2 ;;
esac

curl -fsS "http://127.0.0.1:${KEYCLOAK_HOST_PORT:-8080}/realms/${KC_REALM:-lab}/protocol/openid-connect/token" \
  -d grant_type=password \
  -d client_id="${KC_CLIENT_ID:?}" \
  --data-urlencode client_secret="${KC_CLIENT_SECRET:?}" \
  -d username="$user" \
  --data-urlencode password="$pass" \
  -d scope=openid \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])'
