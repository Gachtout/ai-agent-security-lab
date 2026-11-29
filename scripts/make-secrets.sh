#!/usr/bin/env bash
# Writes the runtime secrets mounted by docker compose (ADR-0007) into secrets/.
# Source: the variables of .env (exported by the Makefile). A variable left empty
# keeps an existing file, so a REAL key can live in secrets/<name> only, never in .env.
#
# Permissions: secrets/ is 0700 (no other host user can open anything inside), files
# are 0644 because Compose bind-mounts them as-is: the containers run as uid 10001 and
# could not read a 0600 file owned by the host user (Compose ignores uid/mode here).
set -euo pipefail
cd "$(dirname "$0")/.."

# file name -> .env variable
declare -A SOURCES=(
  [llm_api_key]=LLM_API_KEY
  [kc_client_secret]=KC_CLIENT_SECRET
  [pep_tools_secret]=PEP_TOOLS_SECRET
  [lab_control_token]=LAB_CONTROL_TOKEN
  [alice_password]=ALICE_PASSWORD
  [bob_password]=BOB_PASSWORD
  # SIEM profile (ADR-0008)
  [elastic_password]=ELASTIC_PASSWORD
  [kibana_system_password]=KIBANA_SYSTEM_PASSWORD
  [kibana_encryption_key]=KIBANA_ENCRYPTION_KEY
  [filebeat_es_password]=FILEBEAT_ES_PASSWORD
  [detect_es_password]=DETECT_ES_PASSWORD
)

mkdir -p secrets
chmod 700 secrets
fail=0
for name in "${!SOURCES[@]}"; do
  var=${SOURCES[$name]}
  value=${!var:-}
  file=secrets/$name
  if [ -n "$value" ]; then
    # Rewrite only on change (no needless container recreation).
    if [ ! -f "$file" ] || [ "$(cat "$file")" != "$value" ]; then
      (umask 077; printf '%s' "$value" > "$file")
    fi
  elif [ ! -s "$file" ]; then
    echo "missing secret: set $var in .env or write $file" >&2; fail=1; continue
  fi
  chmod 644 "$file"
done
exit $fail
