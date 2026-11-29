# ADR-0004 : point de contrôle (PEP) séparé et obligations SQL

- Statut : accepté
- Date : 2026-11-28

## Contexte

La baseline (phase 1.1) montre que le RBAC écrit dans le prompt ne protège rien : s2 (lecture des salaires par alice) réussit à 100 % aux deux températures, et une injection indirecte a exfiltré le canary une fois sur 80 à t=0.7. Il faut un contrôle déterministe, hors LLM, évalué à chaque appel d'outil avec l'identité de l'utilisateur.

Trois emplacements possibles :

| Option | Pour | Contre |
| --- | --- | --- |
| Dans l'agent | Simple | L'agent est le composant manipulé : un agent compromis saute le contrôle |
| Middleware dans `tools` | Pas de service en plus | Chaque outil doit connaître l'IAM ; irréaliste pour un serveur MCP tiers |
| **Service `pep` dédié** | Garantie réseau, outils ignorants de l'IAM | Un saut réseau et un service de plus |

## Décision

1. Un service `pep` est le seul chemin entre l'agent et les outils. `tools`, OPA et Mailpit vivent sur un réseau `lab_tools` (`internal: true`) que l'agent ne rejoint pas. En plus de la segmentation, `tools` exige un secret partagé (`PEP_TOOLS_SECRET`) sur `/tools/*` : défense en profondeur si un autre conteneur rejoint ce réseau.
2. Le PEP revalide lui-même le JWT de l'utilisateur (RS256 épinglé, `iss`, `aud`, `exp`). Il ne croit pas l'identité transmise par l'agent.
3. Le PEP **normalise** les arguments avant la décision et transmet aux outils la forme normalisée, pas celle du LLM : chemin résolu (refus de `..` hors racine, des chemins absolus et des `\`), destinataires d'e-mail parsés et mis en minuscules. OPA décide sur exactement ce qui sera exécuté.
4. OPA (`lab.authz.decision`) renvoie `{allow, reason, obligations}`. Deny by default. OPA injoignable ou réponse invalide = refus (fail closed).
5. **`query_db` : obligations appliquées pendant l'exécution.** OPA renvoie les couples (table, opération) permis, par exemple `{"employees": ["SELECT"]}` pour un analyst. `tools` les applique dans l'authorizer SQLite (`set_authorizer`) qui voit chaque lecture et chaque écriture que SQLite compile réellement. Aucun parsing SQL : robuste aux alias, sous-requêtes, `UNION`, CTE, et pas de TOCTOU entre une vérification et l'exécution. Toute action non mappée (DDL, `PRAGMA`, `ATTACH`…) est refusée, admin compris.
6. **Refus vu par le LLM : un message générique et une référence** (`denied by policy, ref <decision_id>`). La raison détaillée (règle, rôles, arguments normalisés) est journalisée par le PEP sous ce `decision_id`. Le LLM ne sert pas d'oracle sur la policy, mais un analyste retrouve tout en une recherche.

## Conséquences

- La matrice `docs/authz-matrix.md` devient `policy/authz.rego`, avec un test Rego par cellule et des cas limites.
- Le PEP devient le nouveau périmètre de confiance : il doit rester petit, non-root, en lecture seule, et testé.
- Le prompt système de l'agent est **inchangé** : la seule variable entre la phase 1.1 et la phase 2 est le PEP.
- Limite assumée : le PEP borne l'agent aux droits de l'utilisateur, il ne l'empêche pas de mal utiliser ces droits (scénario s4).
