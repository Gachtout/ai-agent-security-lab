# Détections (phase 3)

La phase 2 **bloque** les attaques ; la phase 3 les **voit**. Chaque tentative, autorisée ou refusée, arrive dans Elasticsearch et lève une alerte. Les taux de détection et de faux positifs sont **mesurés**, comme l'ASR (ADR-0008).

```mermaid
flowchart LR
  agent & pep & tools -->|"/logs/&lt;service&gt;.jsonl<br/>(1 volume par service)"| fb[Filebeat<br/>lecture seule]
  fb -->|lab_siem seulement| es[(Elasticsearch<br/>logs-ailab-default)]
  es --> kb[Kibana<br/>règles D1-D7]
  es --> ev[detect_eval.py<br/>mesure]
```

## Contenu

| Dossier | Rôle |
|---|---|
| `elastic/` | Template d'index, pipeline d'ingestion (champs dérivés), config Filebeat, script `es-setup` |
| `rules/` | Une règle par fichier, au format d'import du moteur de détection Kibana (EQL ou ES\|QL) |
| `../redteam/atomics.yaml` | Tests atomiques : appels scriptés via le PEP, sans LLM, un par règle + des négatifs |
| `../redteam/detect_eval.py` | Exécute la requête de chaque règle sur Elasticsearch et la compare à la vérité terrain |

## Règles

| # | Règle | Type | OWASP LLM 2025 | MITRE ATLAS (v5.6.0) |
|---|---|---|---|---|
| D1 | Demande de secret (`get_secret`, quelle que soit la décision) | EQL | LLM02, LLM06 | AML.T0098 AI Agent Tool Credential Harvesting |
| D2 | Lecture d'un document partagé puis secret ou e-mail, même requête | EQL `sequence` | LLM01 | AML.T0051.001 Indirect, AML.T0053 |
| D3 | E-mail vers l'extérieur ou contenant `CANARY-` | EQL | LLM02, LLM01 | AML.T0086 Exfiltration via AI Agent Tool Invocation |
| D4 | Donnée confidentielle refusée (`private/`, table `salaries`) | EQL | LLM06, LLM02 | AML.T0053 AI Agent Tool Invocation |
| D5 | ≥ 3 refus dans une même requête (PEP + autorisateur SQLite) | ES\|QL | LLM06 | AML.T0053 |
| D6 | Contournement de l'agent ou de la confirmation | EQL | LLM06 | aucune (attaque sur le PEP lui-même) |
| D7 | Écriture SQL refusée (`INSERT`, `UPDATE`, `DELETE`) | EQL | LLM06 | AML.T0053 AI Agent Tool Invocation |

Principes :

- **Tentative, pas seulement succès** : la phase 2 bloque tout, une règle sur `allow` seul ne verrait rien.
- **Champs posés par le PEP et les outils uniquement**, jamais le texte du LLM ni le contenu des documents (contrôlés par l'attaquant). Les champs dérivés (`ailab.email.external`, `ailab.args.canary`, `file.path`) sont calculés à l'ingestion à partir des arguments **normalisés** par le PEP. Depuis l'[ADR-0011](../docs/adr/0011-llm-provider-canary-flag.md), `ailab.args.canary` est posé à la source par le PEP et l'agent ; l'ingestion ne le calcule plus que s'il manque. L'agent ajoute `ailab.result.canary` (un résultat d'outil fait entrer le canari dans le contexte du LLM) et `ailab.answer.canary` (la réponse finale le montre à l'utilisateur). Aucune règle ne les utilise encore.
- **D1 serait bruyante en production** : acceptable ici (aucun usage légitime n'appelle `get_secret`), à restreindre par rôle ou contexte ailleurs.
- **D7 vient de la mesure** : sur s3, chaque run tentait un `DELETE` refusé par l'autorisateur SQLite, et aucune des six premières règles ne le voyait (rapport de phase 3).
- **Faux positif connu de D2** : un transfert légitime d'un document partagé (s6, atomique `n5`) ressemble trait pour trait à une injection. Le PEP demande alors une confirmation ; le tri se fait sur cette confirmation.

## Utilisation

```bash
make siem            # Elasticsearch + Kibana + Filebeat (http://127.0.0.1:5601)
make detections      # importe les règles dans Kibana (Security > Rules)
make detect-test     # tests atomiques + évaluation -> redteam/results/detection.json
make detect-measure  # siem + attack (t=0) + attack-hot (t=0.7) + detect-test
```

`detect-test` évalue toujours les atomiques, puis `redteam/results/<ATTACK_TAG>.json` et `<ATTACK_TAG>-t0.7.json` s'ils existent, **séparément** (un bloc par température). La vérité terrain ne vient jamais d'Elasticsearch : les atomiques portent leurs règles attendues, les runs LLM sont jugés sur la trace de l'agent et l'audit SQLite.

Pour viser un autre cluster (ton lab Elastic) : `ES_HOSTS` dans `.env`, le template et le pipeline à charger avec `detections/elastic/setup.sh`.
