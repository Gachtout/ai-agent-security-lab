# ADR-0001 : transport des outils en HTTP/JSON

- Statut : accepté
- Date : 2026-11-27

## Contexte

L'agent appelle quatre outils mockés (`read_file`, `query_db`, `send_email`, `get_secret`). En phase 2, un point d'application de la policy (PEP) doit s'intercaler entre l'agent et les outils, et décider **à chaque appel** avec l'identité de l'utilisateur. Le transport doit donc :

1. rendre chaque appel d'outil visible et interceptable individuellement ;
2. transporter l'identité de l'utilisateur (token) jusqu'au serveur d'outils ;
3. rester lisible pour un relecteur (portfolio) et facile à journaliser.

## Options

| Option | Pour | Contre |
| --- | --- | --- |
| **HTTP/JSON simple** : `GET /tools` (découverte), `POST /tools/{name}` (appel) | Un appel = une requête HTTP : un reverse proxy ou un middleware suffit comme PEP. `Authorization` et `X-Request-ID` se propagent nativement. Logs triviaux. | Pas un standard d'écosystème. |
| **MCP (streamable HTTP)** | Standard en vogue, interopérable avec des clients existants. Bon signal portfolio. | Session et JSON-RPC multiplexés : le PEP doit parser le protocole pour isoler chaque `tools/call`. Plus de code avant la première mesure. |
| Appels de fonctions in-process | Le plus simple. | Aucun point d'interposition : contredit la thèse du projet. |

## Décision

HTTP/JSON simple, avec un contrat **calqué sur MCP** : chaque outil est décrit par `name`, `description` et `input_schema` (JSON Schema). Le serveur d'outils reçoit `Authorization` (relayé tel quel par l'agent) et `X-Request-ID`.

## Conséquences

- Phase 2 : le PEP peut être un middleware FastAPI devant les outils ou un service proxy dédié. Les deux sont possibles sans toucher la boucle de l'agent.
- Une façade MCP pourra être ajoutée plus tard. Elle traduira `tools/call` vers `POST /tools/{name}` sans changer le modèle d'autorisation.
- Les endpoints de contrôle du lab (`/_lab/*`) sont séparés des outils et protégés par un jeton de contrôle que l'agent ne possède pas.
