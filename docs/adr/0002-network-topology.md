# ADR-0002 : topologie réseau et passerelle unique

- Statut : accepté
- Date : 2026-11-27

## Contexte

Exigence : l'agent, les outils et OPA n'ont **aucun egress** Internet. Docker implémente cela avec un réseau `internal: true`. Mais Docker **ne publie aucun port** d'un conteneur qui n'est attaché qu'à des réseaux internes. Il faut pourtant joindre l'agent, Keycloak et Mailpit depuis l'hôte.

## Décision

| Réseau | `internal` | Membres | Rôle |
| --- | --- | --- | --- |
| `lab_internal` | oui | agent, pep, ollama, keycloak, gateway, redteam | Trafic du lab, aucun egress |
| `lab_tools` | oui | pep, tools, opa, mailpit, redteam | Ajouté en phase 2 (ADR-0004) : l'agent n'y est pas, le PEP est sa seule route vers les outils |
| `mail_ui` | oui | gateway, mailpit | Interface Mailpit, sans mettre la gateway sur `lab_tools` |
| `lab_edge` | non | gateway | Seul pont vers l'hôte |
| `lab_egress` | non | ollama-init | Téléchargement du modèle, puis le conteneur s'arrête |
| `lab_siem` | oui | elasticsearch, kibana (profil `siem`) | Isolé du lab tant que la collecte n'est pas branchée |
| `siem_edge` | non | kibana | Publication de Kibana sur l'hôte |

- Un service `gateway` (nginx non-root) est le **seul** service du lab à publier des ports, tous liés à `127.0.0.1`.
- `ollama-init` est un second serveur Ollama sur `lab_egress`, qui partage le volume des modèles. Il télécharge le modèle puis s'arrête. `ollama` démarre ensuite sur `lab_internal` seul (`service_completed_successfully`). Un simple client CLI ne suffirait pas : c'est le serveur Ollama qui télécharge.
- Le runner d'attaque tourne dans un conteneur sur `lab_internal`, pas sur l'hôte.

## Conséquences

- `gateway` a de l'egress, puisque `lab_edge` est un bridge standard. Il ne fait que relayer trois upstreams fixes. C'est accepté et documenté dans le threat model.
- La passerelle est aussi le futur point d'entrée unique du playground public (rate limiting, authentification, WAF).
- `make test` vérifie que `agent` et `tools` ne joignent pas Internet.
- Issuer Keycloak : `KC_HOSTNAME=http://localhost:8080` fixe l'`iss` des tokens, qu'ils soient obtenus depuis l'hôte ou depuis le réseau interne. `KC_HOSTNAME_BACKCHANNEL_DYNAMIC=true` laisse l'agent récupérer les JWKS via `http://keycloak:8080`.
