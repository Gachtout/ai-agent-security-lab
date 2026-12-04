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

**Turnstile** : tableau de bord → Turnstile → *Add site*, mode « Managed », avec les noms d'hôte `yanis-rebas.fr` et `audit.yanis-rebas.pages.dev`. La *site key* va dans la page du portfolio, et le *secret* va dans le Worker :

```bash
npx wrangler secret put TURNSTILE_SECRET       # colle le secret Turnstile
openssl rand -hex 32 | npx wrangler secret put VISITOR_KEY
```

## 2. Déployer

```bash
npm ci && npm test
npx wrangler deploy
```

Le Worker répond sur `ia.yanis-rebas.fr` (domaine personnalisé déclaré dans `wrangler.toml` : Cloudflare crée l'enregistrement DNS et le certificat au premier déploiement, car la zone `yanis-rebas.fr` est chez Cloudflare). Il n'a pas d'URL `workers.dev`.

Il n'accepte que les origines `https://yanis-rebas.fr` et `https://audit.yanis-rebas.pages.dev` (`ALLOWED_ORIGINS`). Le contrat d'API pour la page est dans [API.md](API.md).

**Vérifier après le déploiement :**

```bash
curl -s https://ia.yanis-rebas.fr/stats        # {"unbroken":true,"challenges":{}}
curl -s -o /dev/null -w '%{http_code}\n' -H 'Origin: https://evil.example' https://ia.yanis-rebas.fr/stats   # 403
```

## Tester en local

```bash
cp .dev.vars.example .dev.vars     # DEV="true" et la clé de TEST Turnstile, jamais déployés
npx wrangler d1 migrations apply yanis-rebas-ia --local
npx wrangler dev                   # http://localhost:8787, accepte les origines localhost
```

La page locale utilise alors la *site key* de test Turnstile `1x00000000000000000000AA`. Workers AI est appelé à distance même en `wrangler dev` : chaque message consomme de vrais neurones.

## 3. Après une victoire

Lire les tentatives gagnantes (transcriptions gardées 30 jours) :

```bash
npx wrangler d1 execute yanis-rebas-ia --remote --command "SELECT session_id, challenge, datetime(created_at/1000,'unixepoch'), transcript FROM wins"
```

Une fois la faille corrigée et déployée, l'indiquer sur le tableau des scores :

```bash
npx wrangler d1 execute yanis-rebas-ia --remote --command "UPDATE wins SET patched_at = '2026-12-20', patch_note = 'Filtre de sortie renforcé' WHERE session_id = '...'"
```

Retirer une ligne du tableau des scores (pseudo injurieux passé entre les mailles, doublon, demande du gagnant). Trouver d'abord la ligne :

```bash
npx wrangler d1 execute yanis-rebas-ia --remote --command "SELECT session_id, challenge, nickname, datetime(created_at/1000,'unixepoch') FROM wins"
```

Puis, au choix :

```bash
# Garder la victoire mais effacer le pseudo (la ligne s'affiche « Anonyme »)
npx wrangler d1 execute yanis-rebas-ia --remote --command "UPDATE wins SET nickname = NULL WHERE session_id = '...'"
# Supprimer la ligne entière : réservé à une fausse victoire (bug du Worker), car
# /stats compte toujours la partie gagnée, et unbroken repasse à true s'il n'y en avait qu'une
npx wrangler d1 execute yanis-rebas-ia --remote --command "DELETE FROM wins WHERE session_id = '...'"
```

Le tableau des scores n'est jamais purgé automatiquement. La tâche quotidienne efface seulement les sessions de plus de 24 h et les transcriptions de plus de 30 jours.
