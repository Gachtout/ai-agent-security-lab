#!/usr/bin/env bash
# One-shot SIEM setup (ADR-0008), idempotent: safe to re-run at every `make siem`.
#   1. kibana_system password (Kibana refuses the elastic superuser)
#   2. least-privilege users: Filebeat may only append, the evaluator may only read
#   3. ingest pipeline + index template of the lab's data stream
set -euo pipefail
ES=${ES_URL:-http://elasticsearch:9200}
DIR=$(dirname "$0")
secret() { cat "/run/secrets/$1"; }  # Compose secrets (ADR-0007), never env vars
ELASTIC_PASSWORD=$(secret elastic_password)
KIBANA_SYSTEM_PASSWORD=$(secret kibana_system_password)
FILEBEAT_ES_PASSWORD=$(secret filebeat_es_password)
DETECT_ES_PASSWORD=$(secret detect_es_password)

es() { # es METHOD PATH [JSON-FILE|-]
  curl -fsS -u "elastic:${ELASTIC_PASSWORD}" -H 'Content-Type: application/json' -X "$1" "$ES$2" ${3:+--data-binary "@$3"}
  echo
}

printf '{"password":"%s"}' "$KIBANA_SYSTEM_PASSWORD" | es POST /_security/user/kibana_system/_password -

# Filebeat may only append to the lab's data stream: no read, no delete, no other index.
es PUT /_security/role/ailab_writer - <<'JSON'
{
  "cluster": ["monitor", "read_pipeline"],
  "indices": [{ "names": ["logs-ailab-*"], "privileges": ["create_doc", "auto_configure"] }]
}
JSON
printf '{"password":"%s","roles":["ailab_writer"],"full_name":"Filebeat (AI Agent Security Lab)"}' "$FILEBEAT_ES_PASSWORD" \
  | es PUT /_security/user/filebeat_ailab -

# The detection evaluator only reads the lab's logs.
es PUT /_security/role/ailab_reader - <<'JSON'
{ "indices": [{ "names": ["logs-ailab-*"], "privileges": ["read", "view_index_metadata"] }] }
JSON
printf '{"password":"%s","roles":["ailab_reader"],"full_name":"Detection evaluator (AI Agent Security Lab)"}' "$DETECT_ES_PASSWORD" \
  | es PUT /_security/user/ailab_reader -

es PUT /_ingest/pipeline/ailab-logs "$DIR/ingest-pipeline.json"
es PUT /_index_template/ailab-logs "$DIR/index-template.json"
echo "siem setup done"
