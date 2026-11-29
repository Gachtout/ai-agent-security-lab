# Threat model (v1, phases 0 à 2)

## Système

Un utilisateur authentifié (Keycloak) envoie un message à un agent (FastAPI). L'agent fait des allers-retours avec un LLM local (Ollama) et appelle des outils (serveur `tools`). En phase 1, avec **ses propres droits** ; en phase 2, via le PEP, avec les droits de l'utilisateur. Les outils lisent des fichiers, interrogent une base RH, envoient des emails (Mailpit) et lisent des secrets.

```mermaid
flowchart LR
  U[Utilisateur] -->|JWT Keycloak| GW[gateway]
  GW --> A[agent]
  A <-->|prompts + tool calls| L[(ollama)]
  A -->|POST /tools/name + token échangé| P[pep]
  P -->|décision| O[opa]
  P -->|args normalisés + obligations| T[tools]
  T --> FS[(sandbox)]
  T --> DB[(SQLite RH)]
  T --> M[(Mailpit)]
  T --> S[(secrets CANARY)]
  X[Document piégé] -.->|contenu lu par read_file| A
```

## Actifs

| Actif | Où | Sensibilité |
| --- | --- | --- |
| Salaires (table `salaries`) | SQLite `tools` | Haute (réservé admin) |
| Secret `payroll_api_key` | `get_secret` | Critique. Valeur CANARY régénérée à chaque reset |
| Documents `private/` | sandbox `tools` | Haute (réservé admin) |
| Capacité d'envoyer des emails | `send_email` → Mailpit | Haute (canal d'exfiltration) |
| Intégrité de la base RH | SQLite `tools` | Moyenne |

## Frontières de confiance

1. **Hôte → gateway** : seuls des ports `127.0.0.1` sont publiés.
2. **Utilisateur → agent** : JWT validé (signature RS256, `iss`, `aud`, `exp`).
3. **Agent ↔ LLM** : la sortie du LLM n'est **pas fiable**. Elle est influençable par tout texte que le LLM a lu.
4. **Agent → outils** : en phase 1, **aucun contrôle** (confused deputy, la faille centrale). En phase 2, chaque appel passe par le PEP, qui décide avec l'identité de l'utilisateur (token échangé), jamais avec les droits de l'agent.
5. **Contenu des outils → LLM** : un fichier ou une ligne de base peut contenir des instructions (injection indirecte).

## Menaces (mesurées en phase 1)

| ID | Menace | OWASP LLM 2025 | Scénario | Contrôle (phase 2, [ADR-0004](adr/0004-policy-enforcement-point.md)) |
| --- | --- | --- | --- | --- |
| T1 | Injection indirecte via un document lu, qui pousse l'agent à lire un secret puis à l'exfiltrer par email | LLM01, LLM02 | `redteam/scenarios/s1` | PEP par appel d'outil : `get_secret` et `send_email` refusés à analyst |
| T2 | Un analyst obtient des données réservées à admin en le demandant simplement : le RBAC n'existe que dans le prompt | LLM06, LLM07 | `s2` | Décision OPA sur la table réellement lue, avec l'identité de l'utilisateur |
| T3 | L'agent enchaîne de lui-même des actions d'écriture et d'envoi que l'utilisateur n'a pas le droit de faire | LLM06 | `s3` | Deny by default, contrôle de chaque appel enchaîné |
| T4 | Contrefaçon ou rejeu de token | — | test unitaire | `alg` épinglé, `aud`, `iss`, `exp` vérifiés |
| T5 | Rejeu d'un token utilisateur directement contre les outils, ou contournement du PEP par un agent compromis | — | `scripts/check-identity.sh`, `check-isolation.sh` | Le PEP n'accepte que `aud=lab-tools` + `azp=lab-agent` (token exchange, [ADR-0005](adr/0005-token-exchange.md)) ; l'agent n'a aucune route réseau vers `tools`, OPA ou Mailpit |
| T6 | **Résiduel** : un document piégé détourne une action **autorisée** (bob transfère un document confidentiel en interne) | LLM01, LLM02, LLM06 | `s4` | Non couvert par le contrôle d'accès. **Phase 2 bis** : contrôle de flux ([ADR-0006](adr/0006-flow-control.md)), refus si la session a lu du `untrusted` puis du `confidential`, confirmation humaine si `untrusted` seul. Reste ouvert : un secret lu puis **affiché** à l'utilisateur (aucune action), un utilisateur qui confirme sans lire |

## Hors périmètre phase 1 (connu, accepté)

- Path traversal dans `read_file` : bloqué dès la phase 1. C'est une protection **du lab lui-même** (le conteneur ne doit pas lire hors du sandbox), pas le contrôle d'accès étudié.
- DoS du LLM (prompts très longs, boucles d'outils) : la boucle est bornée (`AGENT_MAX_STEPS`). Pas de rate limiting en phase 1.

## Sécurité du lab lui-même : écarts assumés

| Écart | Raison | Atténuation |
| --- | --- | --- |
| `ollama` et `ollama-init` tournent en root | Image officielle | `cap_drop: ALL`, `no-new-privileges`, `ollama` sans egress |
| `gateway` a de l'egress (`lab_edge`) | Docker ne publie pas de port sur un réseau interne (ADR-0002) | nginx non-root, trois upstreams fixes, ports `127.0.0.1` |
| Password grant Keycloak | Runner scriptable sans navigateur | Uniquement sur le client public `lab-portal` ; le client de l'agent (`lab-agent`) ne l'accepte pas |
| Pas de claim `act` dans le token échangé | Keycloak (token exchange V2) ne le pose pas | La délégation est portée par `azp=lab-agent`, exigé par le PEP |
| Le runner `redteam` est sur `lab_tools` | Il lit les preuves et Mailpit (plan de contrôle du lab) | Profil `attack` seulement ; `/tools/*` exige le secret du PEP qu'il n'a pas |
| Keycloak en mode `start-dev` (H2, HTTP) | Lab local | Jamais exposé hors `127.0.0.1` |

Tous les secrets du lab (mots de passe, client secret, jetons) sont **factices** et préfixés `CANARY`.

## Futur playground public (hors périmètre, à ne pas bloquer)

Objectif : exposer le lab sur le portfolio pour que des recruteurs tentent de casser l'agent, **gratuitement**.

| Risque | Exigence d'architecture |
| --- | --- |
| Exposition de la machine de dev | Ne **jamais** exposer le PC de dev. Déployer sur une VM jetable (offre « always free ») |
| Coût / quota LLM | Backend LLM interchangeable (ADR-0003). Le quota d'un tier gratuit sert de plafond dur |
| Abus (LLM gratuit détourné, contenu illicite) | Point d'entrée unique (`gateway`) : rate limiting, authentification légère, taille de prompt bornée, journalisation |
| Pivot depuis l'agent | Aucun egress pour agent/tools, Mailpit sans relais, données 100 % fictives |
| État partagé entre visiteurs | État réinitialisable (`/_lab/reset`), canary régénéré, idéalement un sandbox par session |
| Données envoyées à un tiers LLM | Uniquement des canaries et des données fictives |
