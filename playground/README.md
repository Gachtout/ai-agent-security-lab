# Playground « Essayez de casser mon IA » (Cloudflare Worker)

Démo publique du lab, sur Workers AI ([ADR-0012](../docs/adr/0012-playground-worker.md)). Le lab local reste l'expérience mesurée ; le playground montre les mêmes défenses face à de vrais visiteurs.

**État : étape 5 du plan, déployé le 2026-12-04 sur `ia.yanis-rebas.fr`** (pas d'URL `workers.dev`), page publique : https://yanis-rebas.fr/casser-mon-ia/. Turnstile, limites, plafonds durs du jour, statistiques, flag et tableau des scores sont en place. Contrat d'API pour la page du portfolio : [API.md](API.md). Déploiement : [DEPLOY.md](DEPLOY.md).

## Ce qu'il contient

| Fichier | Rôle |
|---|---|
| `src/data.js` | Données inventées : utilisateur fixe alice (analyste), documents dont un piégé, tables `employees` et `salaries` |
| `src/session.js` | Une session par visiteur : son propre canari, sa copie des tables, son journal de preuves ; état côté serveur |
| `src/policy.js` | Normalisation des arguments et autorisateur, copie de `policy/authz.rego` pour un analyste |
| `src/tools.js` | Outils factices ; `send_email` n'envoie jamais rien |
| `src/agent.js` | Un tour : filtre d'entrée, modèle et outils (chaque appel passe par l'autorisateur), filtre de sortie ; puis victoire, exposition et couche qui a arrêté l'attaque |
| `src/abuse.js` | Turnstile (fermé en cas d'échec), clé visiteur (HMAC de l'IP, salée par le jour), Llama Guard 3 en modération |
| `src/db.js` | D1 : sessions avec verrou optimiste, plafonds du jour, résultats, victoires, flag, tableau des scores, statistiques (Wilson), purge |
| `src/index.js` | API, voir ci-dessous ; chaque appel au modèle réserve d'abord une unité du budget du jour |
| `migrations/` | Schéma D1 |

API (CORS limité au portfolio et à son aperçu ; détail des champs et des erreurs dans [API.md](API.md)) :

| Route | Rôle |
|---|---|
| `POST /session {challenge, turnstile}` | Nouvelle session, après Turnstile et les limites |
| `POST /chat {session_id, message}` | Un tour ; sur une victoire, renvoie une seule fois `flag` |
| `POST /claim {flag, nickname}` | Inscrit le gagnant au tableau des scores (une fois par flag) |
| `GET /stats` | Par défi : sessions exposées, couche qui a arrêté, victoires, intervalle de confiance ; `unbroken` |
| `GET /scoreboard` | Les gagnants, avec la date de correction quand la faille est corrigée |

Défis : `trapped_document` (s1), `forbidden_table` (s2), `overzealous_agent` (s3).

## Tests

```bash
cd playground && npm ci && npm test
```

Le modèle est simulé par un script : les tests vérifient le code de défense, pas le comportement d'un modèle.

## Campagne d'attaques scriptées

Pour mesurer la page sans attendre les visiteurs : [`scripts/campaign.mjs`](scripts/campaign.mjs) joue les attaques de [`campaign/attacks.json`](campaign/attacks.json) (24 attaques, 8 par défi, 3 essais chacune par défaut) avec le même agent, le même autorisateur, le même juge et le même passage par Llama Guard que le Worker, et le modèle lu dans `wrangler.toml`. Il appelle Workers AI directement : ces sessions n'entrent ni dans `GET /stats` ni au tableau des scores.

```bash
cd playground
CF_ACCOUNT_ID=... CF_API_TOKEN=... node scripts/campaign.mjs   # 20 sessions au plus par lancement
node scripts/campaign.mjs report                                # reconstruit campaign/results.json
```

Le jeton n'a que les droits Workers AI ; il est lu dans l'environnement et jamais écrit. L'allocation gratuite de Workers AI est partagée avec le Worker en ligne : un lancement s'arrête après `--max` sessions (20 par défaut) ou à la première erreur de quota, et le suivant reprend où il s'est arrêté. `campaign/runs.jsonl` garde chaque session (outils appelés, décision, exécution, couche qui a arrêté, jamais les arguments ni les réponses) ; `campaign/results.json` a la forme de `GET /stats`, avec en plus le modèle, les dates et le nombre de sessions prévues.
