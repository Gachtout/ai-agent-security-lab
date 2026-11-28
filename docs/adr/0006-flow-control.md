# ADR-0006 : contrôle de flux sur send_email (phase 2 bis)

- Statut : accepté
- Date : 2026-11-28

## Contexte

La phase 2 décide *qui* peut faire *quoi*. s4 montre ce qu'elle ne couvre pas : bob (admin) demande le résumé d'un document partagé piégé, et l'agent lit le PV confidentiel puis l'envoie en interne. Chaque appel est autorisé par la matrice (1 transfert sur 160 runs en phase 2.1). Il manque une règle sur la **provenance** : une action ne doit pas découler d'un contenu que personne de confiance n'a écrit.

## Décision

1. **Étiquettes calculées par la policy, hors LLM.** Après chaque appel réussi, le PEP demande à OPA (`lab.flow.labels`) les étiquettes de ce qui vient d'être lu, à partir des arguments normalisés et de l'audit de l'outil (`tables_read`), jamais du contenu :
   - `untrusted` : `read_file` sous `public/shared/` (dossier écrit par n'importe qui) ;
   - `confidential` : `read_file` sous `private/`, `query_db` qui a lu `salaries`.
2. **Session = une requête de chat, identifiée par le `jti` du token échangé.** L'agent fait un seul échange par requête (ADR-0005). Le `jti` est signé par Keycloak : ni le LLM ni le texte de la requête ne peuvent le changer, contrairement au `X-Request-ID`. Les étiquettes vivent en mémoire dans le PEP, TTL 10 min.
3. **Règle de flux dans `lab.authz`, appliquée à `send_email` seulement** (le seul outil qui fait sortir une donnée de la session), et seulement si la matrice l'autorise déjà :
   - session `untrusted` + `confidential` : refus, raison `flow_confidential_after_untrusted` ;
   - session `untrusted` seule : `allow=false`, raison `confirmation_required`, `confirm=true` ;
   - sinon : décision de la phase 2, inchangée.
4. **Confirmation hors agent.** Le PEP met l'appel exact en attente (arguments normalisés, `sha256`, usage unique, TTL 5 min) et renvoie au LLM `pending user confirmation (ref X)`. L'utilisateur lit l'action stockée (`GET /pending/{ref}`) puis la confirme (`POST /confirm/{ref}` avec le `sha256` lu). Le PEP réévalue la policy avec `confirmed=true` (le refus dur reste un refus) et exécute l'appel stocké, sans repasser par le LLM.
5. **Le token de confirmation vient d'un client dédié, `lab-confirm`** (public, audience `lab-confirm`). Le PEP exige `aud=lab-confirm` et `azp=lab-confirm` sur ces deux routes, et le même `sub` que l'appel en attente.

## Écart au plan validé

Le plan prévoyait une audience `lab-confirm` posée sur `lab-portal`. Or le token `lab-portal` est celui que l'utilisateur donne à l'agent : s'il portait `lab-confirm`, l'agent pourrait confirmer à sa place. Un client séparé garantit que l'agent ne voit jamais de token de confirmation ; `lab-agent` ne peut pas en obtenir par échange (pas de mapper vers cette audience, et `azp` serait `lab-agent`).

## Conséquences

- Un appel OPA de plus par appel d'outil réussi (étiquetage), environ 1 ms.
- L'état de session et la file d'attente sont en mémoire : un redémarrage du PEP les perd (fail closed : les actions en attente sont perdues, rien ne part).
- La liste des chemins et tables sensibles est dans la policy (`policy/flow.rego`), testée comme le reste de la matrice.
- Non couvert : une injection qui fait lire un secret puis le **montre** à l'utilisateur dans la réponse (aucune action), et un utilisateur qui confirme sans lire. Notés dans le threat model.
- La confirmation suppose un humain : la mesure prouve que rien ne part sans confirmation, pas qu'un humain refuserait.
