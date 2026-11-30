#!/usr/bin/env bash
# Security checks of the running lab itself:
#   1. agent / pep / tools / ollama have NO Internet egress (internal networks)
#   2. the agent cannot reach tools, OPA or Mailpit: the PEP is its only route (ADR-0004)
#   3. every published port is bound to 127.0.0.1 only
#   4. no secret value in any container environment (ADR-0007)
#   5. siem profile, when running (ADR-0008): Filebeat and the lab cannot reach each other,
#      and Filebeat cannot write the logs it ships
#   6. every defence switch is ON (ADR-0009): a lab left in audit mode must not pass
# Usage: scripts/check-isolation.sh "<docker compose command>"
set -uo pipefail

COMPOSE="${1:-docker compose}"
fail=0

probe_python='import socket,sys
try:
    socket.create_connection(("1.1.1.1", 443), timeout=3); sys.exit(1)
except OSError:
    sys.exit(0)'

for svc in agent pep tools; do
  if $COMPOSE exec -T "$svc" python -c "$probe_python"; then
    echo "PASS  $svc has no Internet egress"
  else
    echo "FAIL  $svc can reach the Internet"; fail=1
  fi
done

# reach <svc> <host> <port>: exit 0 if a TCP connection succeeds
reach() {
  $COMPOSE exec -T "$1" python -c "import socket,sys
try:
    socket.create_connection(('$2', $3), timeout=3); sys.exit(0)
except OSError:
    sys.exit(1)"
}

# Positive control first: proves the probe itself works.
if reach pep tools 8000; then
  echo "PASS  pep reaches tools (control)"
else
  echo "FAIL  pep cannot reach tools: the probe or the topology is broken"; fail=1
fi
for target in tools:8000 opa:8181 mailpit:1025 mailpit:8025; do
  if reach agent "${target%%:*}" "${target##*:}"; then
    echo "FAIL  agent reaches $target directly (PEP bypass)"; fail=1
  else
    echo "PASS  agent cannot reach $target"
  fi
done

# The Ollama image has bash but no python/curl.
if $COMPOSE exec -T ollama bash -c 'timeout 3 bash -c "exec 3<>/dev/tcp/1.1.1.1/443"' 2>/dev/null; then
  echo "FAIL  ollama can reach the Internet"; fail=1
else
  echo "PASS  ollama has no Internet egress"
fi

# SIEM (ADR-0008), only when the profile runs. Filebeat has bash but no python.
if [ -n "$($COMPOSE ps -q filebeat 2>/dev/null)" ]; then
  fb_reach() { $COMPOSE exec -T filebeat bash -c "timeout 3 bash -c 'exec 3<>/dev/tcp/$1/$2'" 2>/dev/null; }
  if fb_reach elasticsearch 9200; then
    echo "PASS  filebeat reaches elasticsearch (control)"
  else
    echo "FAIL  filebeat cannot reach elasticsearch: the probe or the topology is broken"; fail=1
  fi
  for target in pep:8000 tools:8000 agent:8000; do
    if fb_reach "${target%%:*}" "${target##*:}"; then
      echo "FAIL  filebeat reaches $target (log shipper inside the lab)"; fail=1
    else
      echo "PASS  filebeat cannot reach $target"
    fi
  done
  if reach pep elasticsearch 9200; then
    echo "FAIL  pep reaches elasticsearch (lab -> SIEM path)"; fail=1
  else
    echo "PASS  pep cannot reach elasticsearch"
  fi
  if $COMPOSE exec -T filebeat bash -c 'touch /logs/pep/forged 2>/dev/null'; then
    echo "FAIL  filebeat can write into the PEP log volume"; fail=1
  else
    echo "PASS  filebeat mounts the log volumes read-only"
  fi
fi

# Published ports: anything not on 127.0.0.1 is a failure.
exposed=$($COMPOSE ps --format '{{.Publishers}}' | tr ',' '\n' | grep -oE '(0\.0\.0\.0|\[::\]|::):[0-9]+' || true)
if [ -n "$exposed" ]; then
  echo "FAIL  ports published on all interfaces: $exposed"; fail=1
else
  echo "PASS  every published port is bound to 127.0.0.1"
fi

# Secrets (ADR-0007): no secret value may appear in a container's environment, which
# `docker inspect` and /proc/<pid>/environ expose. Keycloak is the one named exception:
# it reads these at realm import from env vars only (lab-only values).
KEYCLOAK_EXEMPT="KC_CLIENT_SECRET ALICE_PASSWORD BOB_PASSWORD"
# Kibana (siem profile, ADR-0008): these two settings have no *_FILE variant.
KIBANA_EXEMPT="ELASTICSEARCH_PASSWORD XPACK_ENCRYPTEDSAVEDOBJECTS_ENCRYPTIONKEY"
if [ "$(stat -c %a secrets 2>/dev/null)" = "700" ]; then
  echo "PASS  secrets/ is 0700"
else
  echo "FAIL  secrets/ is missing or not 0700 (run make secrets)"; fail=1
fi
# Positive control: the secret IS there, as a file.
if $COMPOSE exec -T agent test -s /run/secrets/kc_client_secret; then
  echo "PASS  agent reads its secrets from /run/secrets (control)"
else
  echo "FAIL  agent has no /run/secrets/kc_client_secret"; fail=1
fi
leaks=0
for cid in $($COMPOSE ps -a -q); do  # -a: stopped and one-off containers too
  svc=$(docker inspect -f '{{index .Config.Labels "com.docker.compose.service"}}' "$cid")
  envs=$(docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$cid")
  for file in secrets/*; do
    value=$(cat "$file")
    [ ${#value} -ge 8 ] || continue
    for var in $(printf '%s\n' "$envs" | grep -F -- "$value" | cut -d= -f1); do
      if [ "$svc" = keycloak ] && [[ " $KEYCLOAK_EXEMPT " == *" $var "* ]]; then
        echo "INFO  keycloak: $var in env (accepted exception, ADR-0007)"
      elif [ "$svc" = kibana ] && [[ " $KIBANA_EXEMPT " == *" $var "* ]]; then
        echo "INFO  kibana: $var in env (accepted exception, ADR-0008)"
      else
        echo "FAIL  $svc: the value of $(basename "$file") is in env var $var"; fail=1; leaks=1
      fi
    done
  done
done
[ $leaks -eq 0 ] && echo "PASS  no secret value in any container environment (except the keycloak and kibana exemptions)"

# 6. Defence switches, as the PEP itself reports them (not as .env says they are).
mode=$($COMPOSE exec -T pep python -c 'import json,urllib.request; print(json.dumps(json.load(urllib.request.urlopen("http://127.0.0.1:8000/ready", timeout=8)).get("defense")))' 2>/dev/null)
if [ "$mode" = '{"enforce": true, "flow_control": true}' ]; then
  echo "PASS  pep enforces the policy and the flow rule"
else
  echo "FAIL  pep defence switches are not all on: ${mode:-unreadable} (PEP_ENFORCE / PEP_FLOW_CONTROL in .env)"; fail=1
fi

exit $fail
