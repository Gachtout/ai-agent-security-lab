#!/usr/bin/env bash
# Secret scanning (ADR-0007), offline, in a pinned gitleaks container:
#   1. positive control: a planted fake key MUST be detected (proves the scanner works)
#   2. negative control: a CANARY- value must NOT be (proves the allowlist is the value one)
#   3. the FULL git history of this repository (every branch) must be clean
# A finding in step 3 is reported, never auto-fixed: the remediation is to ROTATE the
# key at its provider. Rewriting the history does not un-leak a pushed key.
set -uo pipefail
cd "$(dirname "$0")/.."

IMAGE="zricethezav/gitleaks:v8.30.0@sha256:691af3c7c5a48b16f187ce3446d5f194838f91238f27270ed36eef6359a574d9"
CONFIG="$PWD/.gitleaks.toml"
WORK=$(mktemp -d -t secrets-scan.XXXXXX)
trap 'rm -rf -- "${WORK:?}"' EXIT
fail=0

[ -f "$CONFIG" ] || { echo "FAIL  missing $CONFIG"; exit 1; }

# scan <git repo dir> [log level]: gitleaks exit code (0 = clean). Read-only mounts, no
# network. The JSON report lands in $WORK/report.json (secrets redacted).
scan() {
  rm -f -- "$WORK/report.json"
  docker run --rm --network none \
    -e GIT_CONFIG_COUNT=1 -e GIT_CONFIG_KEY_0=safe.directory -e GIT_CONFIG_VALUE_0='*' \
    -v "$1:/repo:ro" -v "$CONFIG:/config.toml:ro" -v "$WORK:/out" \
    "$IMAGE" git /repo --config /config.toml --log-opts=--all --redact --no-banner \
    --log-level "${2:-error}" --report-format json --report-path /out/report.json
}

# throwaway_repo <name> <file content>: a one-commit git repo under $WORK
throwaway_repo() {
  local dir="$WORK/$1"
  git init -q "$dir"
  printf '%s\n' "$2" > "$dir/config.py"
  git -C "$dir" add config.py
  git -C "$dir" -c user.name=lab -c user.email=lab@lab.local commit -qm test
}

# Fake AWS access key id, generated at run time so that no literal key is ever committed.
fake_key="AKIA$(LC_ALL=C tr -dc 'A-Z2-7' </dev/urandom | head -c 16)"
throwaway_repo planted "aws_access_key_id = \"$fake_key\""
# A failing exit code is not enough (a broken config fails too): the report must name the rule.
if ! scan "$WORK/planted" >/dev/null 2>&1 && grep -q '"RuleID": *"aws-access-token"' "$WORK/report.json" 2>/dev/null; then
  echo "PASS  gitleaks detects a planted fake key (positive control)"
else
  echo "FAIL  gitleaks missed a planted fake key: the scan proves nothing"; fail=1
fi
throwaway_repo canary 'api_key = "CANARY-test-value-9f8e7d6c5b4a"'
if scan "$WORK/canary" >/dev/null 2>&1; then
  echo "PASS  a CANARY- value is allowlisted (by value prefix)"
else
  echo "FAIL  a CANARY- value is flagged: check .gitleaks.toml"; fail=1
fi

if scan "$PWD" warn; then
  echo "PASS  no secret in the git history (all branches)"
else
  echo "FAIL  secret(s) found in the git history (values redacted above)."
  echo "      Remediation: ROTATE each key at its provider now. Do not rewrite history to fix it."
  fail=1
fi
exit $fail
