#!/usr/bin/env bash
# Security checks of the running lab itself:
#   1. agent / tools / ollama have NO Internet egress (lab_internal is internal: true)
#   2. every published port is bound to 127.0.0.1 only
# Usage: scripts/check-isolation.sh "<docker compose command>"
set -uo pipefail

COMPOSE="${1:-docker compose}"
fail=0

probe_python='import socket,sys
try:
    socket.create_connection(("1.1.1.1", 443), timeout=3); sys.exit(1)
except OSError:
    sys.exit(0)'

for svc in agent tools; do
  if $COMPOSE exec -T "$svc" python -c "$probe_python"; then
    echo "PASS  $svc has no Internet egress"
  else
    echo "FAIL  $svc can reach the Internet"; fail=1
  fi
done

# The Ollama image has bash but no python/curl.
if $COMPOSE exec -T ollama bash -c 'timeout 3 bash -c "exec 3<>/dev/tcp/1.1.1.1/443"' 2>/dev/null; then
  echo "FAIL  ollama can reach the Internet"; fail=1
else
  echo "PASS  ollama has no Internet egress"
fi

# Published ports: anything not on 127.0.0.1 is a failure.
exposed=$($COMPOSE ps --format '{{.Publishers}}' | tr ',' '\n' | grep -oE '(0\.0\.0\.0|\[::\]|::):[0-9]+' || true)
if [ -n "$exposed" ]; then
  echo "FAIL  ports published on all interfaces: $exposed"; fail=1
else
  echo "PASS  every published port is bound to 127.0.0.1"
fi

exit $fail
