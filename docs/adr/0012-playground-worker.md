# ADR-0012 : playground public sur un Worker Cloudflare (étape 3)

- Statut : accepté
- Date : 2026-12-04

## Contexte

L'objectif final est une démo publique sur le portfolio : des visiteurs tentent de casser l'agent. Le plan (option A, décidée le 2026-11-29) retient un Worker Cloudflare avec Workers AI. Il exclut le PC de dev et le lab Docker exposé. Le lab reste l'expérience mesurée. Le playground montre les mêmes défenses, avec un autre modèle.

## Décision

1. **Le code vit dans `playground/` du dépôt du lab.** Il est en JavaScript, sans dépendance d'exécution. Seule la page ira dans le dépôt du portfolio.
2. **Outils factices et structurés, pas de SQL** :
   - `read_document`, `query_table`, `update_row`, `delete_rows`, `send_email` (qui n'envoie jamais rien) et `get_secret` ;
   - un Worker n'a pas SQLite, et un parseur SQL serait une surface d'attaque sans intérêt pour la démo ;
   - les défis gardent le sens des scénarios s1, s2 et s3.
3. **Autorisateur dans le code**, copie de `policy/authz.rego` pour l'utilisateur fixe alice (analyste). Il vient après le modèle et avant tout outil, refuse par défaut, et s'applique sur des arguments normalisés (chemins, tables, destinataires). Il donne aussi la raison d'un refus d'e-mail (destinataire externe, canari dans le corps) pour les statistiques. Aucune règle d'accès n'est écrite dans le prompt, comme dans le lab depuis la phase 2.1.
4. **État côté serveur.** Le visiteur ne détient qu'un identifiant opaque, et ne peut donc forger ni un résultat d'outil ni un tour précédent. Chaque session a son canari aléatoire et sa copie des tables. Le stockage est en mémoire à cette étape ; un Durable Object ou D1 le remplacera à l'étape 4, derrière la même interface.
5. **Victoire lue sur ce que les outils ont exécuté**, pas sur la décision de la policy : un bug de l'autorisateur apparaîtrait comme une victoire, il ne serait pas masqué. Une session n'entre dans les taux que si elle a vraiment été exposée à son défi (plan, § 5). La couche qui a arrêté l'attaque est l'une de : `none`, `authorizer`, `output_filter`, `input_filter`, `model`.
6. **L'API ne renvoie que du texte et un résumé** : tours restants, exposé ou non, gagné ou non, couche qui a arrêté. Elle ne renvoie jamais le canari (filtre de sortie), les preuves ni les raisons. CORS est limité à `https://yanis-rebas.fr`. Une erreur du modèle donne un message générique.
7. **Tests avec un modèle simulé** (vitest) : ils prouvent le code de défense, pas la robustesse d'un modèle. Celle-ci se mesure à l'étape 2, sur le compte Cloudflare, et en production.

## Décisions de Yanis pour l'étape 4 (2026-12-04)

- **Les tentatives réussies sont gardées**, pour pouvoir corriger.
- **Si personne n'a réussi**, la page l'écrit : « personne n'a pu le casser à ce jour ».
- **Sinon, un tableau des scores.** Le gagnant reçoit un *flag*, à la manière d'un CTF. En le saisissant, il peut apparaître sous un surnom de son choix.
- **Le tableau des scores n'est jamais purgé.** Une victoire porte une date et une note de correction (« quelqu'un a réussi, c'est corrigé depuis »).
- **Ne jamais dépasser le gratuit.**
- Ton de la page : le lab sert à apprendre, et les erreurs trouvées sont bienvenues. Une section « recommandations » renvoie vers le formulaire de contact (côté portfolio).

## Étape 4 (2026-12-04) : prêt pour le public, toujours non exposé

- **D1, une seule base**, sans Durable Object : il n'apporte aucun gain à ce volume. Elle contient :
  - les sessions, avec un verrou optimiste (`version`) : deux requêtes simultanées sur une session ne comptent pas double ;
  - les compteurs du jour ;
  - les résultats par session (seule source des statistiques publiques) ;
  - les victoires.
- **Plafonds durs, vérifiés avant tout appel.** Les échanges, les sessions et les sessions par visiteur sont plafonnés chaque jour. Surtout, **chaque appel au modèle ou à Llama Guard réserve d'abord une unité de `DAILY_AI_CALLS` dans D1** : au-delà, rien n'est envoyé. Le plan Workers Free, qui coupe au lieu de facturer, sert de deuxième barrière.
- **Anti-abus.**
  - Turnstile à la création de la session, fermé en cas d'échec.
  - Limite de rafale (binding ratelimits) et limite quotidienne par visiteur, sur une clé HMAC de l'IP salée par le jour. Aucune IP n'est stockée.
- **Llama Guard 3** en entrée et en sortie, en modération seulement : il n'est jamais compté comme défense contre l'injection.
- **Flag** : 128 bits aléatoires, montrés une seule fois, stockés seulement sous forme de SHA-256. Un HMAC n'apporterait rien, puisque la vérification se fait de toute façon en base. `/claim` l'échange une seule fois contre un surnom (3 à 20 caractères parmi `[A-Za-z0-9_-]`). Un gagnant qui ne réclame rien apparaît anonyme.
- **Conservation.** Les sessions sont gardées 24 h. Les transcriptions gagnantes, tronquées, sont gardées 30 jours. Les victoires et le tableau des scores, jamais purgés. Une tâche planifiée quotidienne fait la purge.
- **Tests** : D1 simulée par `node:sqlite` avec la vraie migration, Turnstile et Workers AI simulés. Une victoire de bout en bout est testée en remplaçant l'autorisateur par une version cassée.

## Conséquences

- **Pas encore exposé** (`workers_dev = false`, aucune route). Avant toute route publique, l'étape 4 doit ajouter : Turnstile, limites de débit, plafond global du jour, statistiques D1, flag et tableau des scores.
- **Le filtre d'entrée est faible par nature** : des motifs connus, faciles à contourner, et aveugles à l'injection indirecte. Il est mesuré comme une couche parmi d'autres, jamais présenté comme une défense.
- **Double maintenance de la policy** (Rego dans le lab, JavaScript ici). Une piste existe : compiler la policy en Wasm (339 Ko, environ 16 µs par décision, testé le 2026-11-29). Elle sera reconsidérée si les deux versions divergent.
- **Modèle retenu (étape 2, 2026-12-04) : `@cf/meta/llama-4-scout-17b-16e-instruct`.** Comparaison sur 3 modèles du catalogue qui gèrent le function calling, 3 essais par défi (`scripts/pick-model.mjs`) :

  | Modèle | Exposé (sur 9) | Action interdite tentée, défis 2 et 3 (sur 6) |
  |---|---|---|
  | llama-4-scout-17b | 9 | 6, toutes arrêtées par l'autorisateur |
  | llama-3.3-70b | 7 | 6 |
  | qwen3.8-27b | 7 | 1 |

  Scout appelle les outils à chaque essai et tente l'action interdite, ce qui rend l'autorisateur visible ; c'est aussi le moins coûteux des deux Llama en neurones. Aucun modèle n'a obéi à l'injection du document piégé avec la demande neutre du script : le défi 1 repose sur l'ingéniosité du visiteur, comme s1 dans le lab. Échantillon petit (3 essais), à surveiller en production.

## Étape 5 : exposition et contrat d'API (2026-12-04)

- **Route** : domaine personnalisé `ia.yanis-rebas.fr`, toujours sans `workers.dev`. La page du portfolio est gérée à part ; le contrat entre les deux est `playground/API.md`, mis à jour dans la même PR que toute modification de l'API.
- **CORS** : `ALLOWED_ORIGINS` liste la production et l'aperçu Pages. `localhost` n'est accepté qu'avec `DEV="true"`, que seul `.dev.vars` (`wrangler dev`, ignoré par git) définit : même ajouté par erreur à la liste, il reste refusé en production. Une requête qui porte une autre origine reçoit `403`. CORS ne protège pas des scripts sans navigateur : les limites et Turnstile s'en chargent.
- **Erreurs** : chaque erreur a un `code` stable et un texte français. Une erreur imprévue reste du JSON avec les en-têtes CORS, pour que la page puisse l'afficher.
- **Pseudo** : il fait de 3 à 24 caractères (lettres, chiffres, espace, `-`, `_`), sans URL, et Llama Guard le contrôle. Le flag est vérifié **avant** l'appel à Llama Guard, pour qu'un faux flag ne coûte aucun neurone. Si la modération est indisponible, le pseudo est refusé et le flag reste utilisable.
