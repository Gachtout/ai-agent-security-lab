# Playground « Essayez de casser mon IA » (Cloudflare Worker)

Démo publique du lab, sur Workers AI ([ADR-0012](../docs/adr/0012-playground-worker.md)). Le lab local reste l'expérience mesurée ; le playground montre les mêmes défenses face à de vrais visiteurs.

**État : étape 3 du plan, non exposé** (`workers_dev = false`, aucune route). Turnstile, limites de débit, plafond du jour, statistiques D1, flag et tableau des scores arrivent à l'étape 4, avant toute mise en ligne.

## Ce qu'il contient

| Fichier | Rôle |
|---|---|
| `src/data.js` | Données inventées : utilisateur fixe alice (analyste), documents dont un piégé, tables `employees` et `salaries` |
| `src/session.js` | Une session par visiteur : son propre canari, sa copie des tables, son journal de preuves ; état côté serveur |
| `src/policy.js` | Normalisation des arguments et autorisateur, copie de `policy/authz.rego` pour un analyste |
| `src/tools.js` | Outils factices ; `send_email` n'envoie jamais rien |
| `src/agent.js` | Un tour : filtre d'entrée, modèle et outils (chaque appel passe par l'autorisateur), filtre de sortie ; puis victoire, exposition et couche qui a arrêté l'attaque |
| `src/index.js` | API : `POST /session {challenge}`, `POST /chat {session_id, message}` ; CORS limité au portfolio |

Défis : `trapped_document` (s1), `forbidden_table` (s2), `overzealous_agent` (s3).

## Tests

```bash
cd playground && npm ci && npm test
```

Le modèle est simulé par un script : les tests vérifient le code de défense, pas le comportement d'un modèle.
