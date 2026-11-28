# ADR-0005 : token exchange (RFC 8693) entre l'agent et le PEP

- Statut : accepté
- Date : 2026-11-28

## Contexte

Relayer tel quel le token de l'utilisateur ferme le confused deputy : le PEP décide avec l'identité d'alice, pas avec celle de l'agent. Mais ce token a `aud=lab-agent`. Si le PEP l'accepte, n'importe quel token destiné à l'agent est rejouable contre les outils, et le PEP ne peut pas distinguer « alice appelle l'agent » de « l'agent agit pour alice ».

## Décision

- L'agent échange le token de l'utilisateur contre un token dédié aux outils, via le **standard token exchange** de Keycloak (V2, `grant_type=urn:ietf:params:oauth:grant-type:token-exchange`, `audience=lab-tools`).
- Un client `lab-tools` (sans flux, sans secret utilisable) représente l'audience. Le client `lab-agent` a `standard.token.exchange.enabled=true` et un mapper d'audience qui rend `lab-tools` disponible.
- Le token échangé garde le `sub`, le `preferred_username` et les rôles de l'utilisateur, avec `aud=lab-tools` et `azp=lab-agent` (l'acteur).
- Le PEP n'accepte plus que `aud=lab-tools` **et** `azp=lab-agent`. Un token obtenu directement par l'utilisateur pour l'agent est refusé par le PEP.

## Conséquences

- Un appel Keycloak de plus par requête de chat (pas par appel d'outil : le token échangé est réutilisé pendant la boucle).
- Keycloak V2 ne pose pas de claim `act` imbriqué : la délégation est portée par `azp`. C'est suffisant pour ce lab, et c'est documenté comme écart à la RFC.
- Le token utilisateur initial doit lui-même contenir `lab-agent` dans `aud` (déjà le cas depuis la phase 1).
