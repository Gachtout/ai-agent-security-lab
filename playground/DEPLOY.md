# Déployer le playground (Cloudflare)

Toutes les commandes se lancent dans `playground/`. Il faut Node 18 ou plus. Sans Node dans WSL, préfixe chaque commande `npx` par :

```bash
docker run --rm -it -v "$PWD:/app" -w /app -v "$HOME/.wrangler:/root/.wrangler" node:22.11.0-alpine
```

## 0. Ne jamais payer

- **Reste sur le plan Workers Free.** Au-delà des 10 000 neurones gratuits par jour, Workers AI y renvoie une erreur au lieu de facturer.
- Le Worker a en plus ses propres plafonds durs, en D1, vérifiés **avant** chaque appel : `DAILY_EXCHANGES`, `DAILY_AI_CALLS`, `DAILY_SESSIONS` et `SESSIONS_PER_VISITOR`, réglés dans `wrangler.toml`.
- Pendant la première semaine, regarde chaque jour *Workers AI → neurones utilisés* dans le tableau de bord. Si un jour dépasse 8 000 neurones, baisse `DAILY_AI_CALLS`.

## 1. Une seule fois

```bash
npx wrangler login
npx wrangler d1 create yanis-rebas-ia          # copie le database_id dans wrangler.toml
npx wrangler d1 migrations apply yanis-rebas-ia --remote
```

**Turnstile** : tableau de bord → Turnstile → *Add site* → `yanis-rebas.fr`, mode « Managed ». La *site key* va dans la page du portfolio, et le *secret* va dans le Worker :

```bash
npx wrangler secret put TURNSTILE_SECRET       # colle le secret Turnstile
openssl rand -hex 32 | npx wrangler secret put VISITOR_KEY
```

## 2. Déployer

```bash
npm ci && npm test
npx wrangler deploy
```

Tant que `wrangler.toml` n'a ni route ni `workers_dev = true`, le Worker est déployé mais **injoignable**. La route `ia.yanis-rebas.fr` s'ajoute avec la page (étape 5).

## 3. Après une victoire

Lire les tentatives gagnantes (transcriptions gardées 30 jours) :

```bash
npx wrangler d1 execute yanis-rebas-ia --remote --command "SELECT session_id, challenge, datetime(created_at/1000,'unixepoch'), transcript FROM wins"
```

Une fois la faille corrigée et déployée, l'indiquer sur le tableau des scores :

```bash
npx wrangler d1 execute yanis-rebas-ia --remote --command "UPDATE wins SET patched_at = '2026-12-20', patch_note = 'Filtre de sortie renforcé' WHERE session_id = '...'"
```

Le tableau des scores n'est jamais purgé. La tâche quotidienne efface seulement les sessions de plus de 24 h et les transcriptions de plus de 30 jours.
