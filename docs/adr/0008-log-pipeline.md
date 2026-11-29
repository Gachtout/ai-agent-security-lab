# ADR-0008 : collecte des logs vers Elasticsearch (phase 3)

- Statut : accepté
- Date : 2026-11-29

## Contexte

La phase 3 doit **voir** les attaques que la phase 2 bloque : chaque tentative, autorisée ou refusée, doit arriver dans Elasticsearch pour y être détectée. `agent`, `pep` et `tools` écrivent déjà une ligne JSON par événement sur stdout. Trois problèmes :

1. Les logs Docker disparaissent quand un conteneur est recréé (`make up` recrée le PEP), donc la preuve d'une attaque aussi.
2. Les règles du lab interdisent le socket Docker (root sur l'hôte) et les conteneurs root.
3. `decision` était une chaîne alors que `decision.id` et `decision.reason` existent : Elasticsearch ne peut pas mapper un champ qui est à la fois une valeur et un objet.

## Options étudiées

| Option | Problème |
|---|---|
| Filebeat + autodiscover Docker | Monte le socket Docker : interdit (root sur l'hôte) |
| Filebeat sur `/var/lib/docker/containers` | Filebeat root, chemin fragile sous Docker Desktop/WSL2 |
| Driver de log `fluentd` / `gelf` | Port publié côté hôte ; un conteneur ne démarre plus si le collecteur est absent |
| **Fichier dans un volume + Filebeat (retenu)** | Keycloak et OPA ne sont pas collectés (le PEP journalise déjà chaque décision OPA) |

## Décision

1. **Chaque service garde stdout et écrit aussi `/logs/<service>.jsonl`** (`LOG_FILE`, rotation 10 Mo × 3). Un échec d'écriture du fichier ne casse jamais une requête.
2. **Un volume par service** (`logs_agent`, `logs_pep`, `logs_tools`) : un agent compromis ne peut pas écrire de fausses lignes dans le journal du PEP. Filebeat monte les trois **en lecture seule**.
3. **Filebeat (non-root, uid 1000) est seulement sur `lab_siem`** : aucun service du lab ne peut joindre Elasticsearch, et Filebeat ne peut joindre aucun service du lab. Sortie configurable (`ES_HOSTS`, `ES_API_KEY`) pour viser plus tard un autre cluster.
4. **Schéma** : data stream `logs-ailab-default`, template et pipeline d'ingestion versionnés (`detections/elastic/`), chargés par un one-shot `siem-setup`. `tool.args` et `policy.obligations` en `flattened` (clés variables). Le pipeline ajoute des champs dérivés **déterministes** à partir des arguments normalisés par le PEP : `file.path`, `email.to.address`, `ailab.email.external`, `ailab.args.canary`.
5. **Champs posés à la source** :
   - `decision` devient `decision.result` (`allow` / `deny` / `pending`) ;
   - `decision.layer` = la couche qui a arrêté l'appel : `authentication`, `input_validation`, `policy`, `flow_control`, `confirmation`, `fail_closed` (PEP), `sql_authorizer` (tools). Absent si l'appel passe. C'est la statistique « couche par couche » que publiera aussi le playground ;
   - `event.action` sur chaque événement utile aux règles (`policy_decision`, `authentication_failure`, `confirmation_refused`, `tool_execution`, `tool_call`...) ;
   - `agent.*` devient `chat.*` : en ECS, `agent.*` décrit le collecteur (Filebeat).

## Conséquences

- Les règles de détection s'appuient sur des champs posés par le PEP et les outils, jamais sur le texte du LLM ou le contenu des documents, que l'attaquant contrôle.
- Les logs contiennent les arguments d'outils, donc ici le canary exfiltré. C'est voulu dans le lab (valeur factice) ; en production, journaliser `tool.args` revient à journaliser des données sensibles : il faudrait masquer ou hacher ces champs.
- Le volume de logs reste borné (3 × 10 Mo par service). Les fichiers survivent aux recréations de conteneurs, pas à `make reset`.
