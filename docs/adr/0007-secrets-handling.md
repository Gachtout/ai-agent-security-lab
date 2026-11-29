# ADR-0007 : secrets en fichiers, garde-fous au démarrage, scan de secrets

- Statut : accepté
- Date : 2026-11-29

## Contexte

Le lab prépare le branchement d'API LLM tierces (clé réelle) à côté d'Ollama. Jusqu'ici, tous les secrets passaient en variables d'environnement des conteneurs : lisibles par `docker inspect`, par `/proc/<pid>/environ` et par tout processus enfant. Les valeurs étaient des canaris, donc le risque restait théorique, mais une vraie clé hériterait de ce chemin. Rien n'empêchait non plus de committer une clé, et `error.message: str(exc)` pouvait journaliser une URL ou un corps de réponse.

## Décision

1. **Secrets Docker montés en fichier.** Compose utilise des sources `file:` (`secrets/<nom>`, gitignoré), montées dans `/run/secrets/`. Les services lisent le fichier, **sans repli** sur une variable d'environnement. Un secret absent arrête le service au démarrage (fail closed). `make secrets`, appelé par toutes les cibles, écrit les fichiers depuis `.env`. Une vraie clé se met directement dans `secrets/llm_api_key`, avec `LLM_API_KEY` laissé vide dans `.env`.
2. **Permissions : dossier 0700, fichiers 0644.** Compose monte les fichiers tels quels : les options `uid`/`mode` sont ignorées hors Swarm (vérifié). Un fichier 0600 appartenant à l'utilisateur hôte serait donc illisible pour l'uid 10001 des conteneurs. La protection côté hôte est portée par le dossier 0700, qu'aucun autre utilisateur ne peut traverser.
3. **Exception nommée : Keycloak.** `KC_CLIENT_SECRET`, `ALICE_PASSWORD` et `BOB_PASSWORD` restent en variables d'environnement du seul conteneur Keycloak, car l'import du realm les substitue depuis l'env et Keycloak ne lit pas de fichier. Ce sont des valeurs dédiées au lab, jamais réutilisées ailleurs. `scripts/check-isolation.sh` les exempte par leur nom et échoue sur toute autre valeur de secret trouvée dans l'environnement d'un conteneur, arrêtés et ponctuels compris.
4. **Clé jamais dans une URL.** La clé LLM part uniquement dans l'en-tête `Authorization`. L'agent refuse de démarrer si `LLM_BASE_URL` porte des identifiants, une query string ou un fragment.
5. **Seed override réservé au local.** `AGENT_ALLOW_SEED_OVERRIDE=true` n'est accepté qu'avec `LAB_ENV=local` posé explicitement. Une valeur absente ou différente arrête l'agent. Ce garde-fou protège contre une erreur de configuration, pas contre quelqu'un qui contrôle l'environnement.
6. **Erreurs journalisées sans secret.** `safe_error(exc)` réduit les erreurs httpx à leur type et à leur code HTTP, sans URL ni corps de réponse. Les autres messages, écrits par notre code (auth, policy), sont gardés tels quels pour la détection, mais tronqués. Le logger masque en plus toute valeur de secret chargée, quel que soit le champ qui la porte. `tool.args` reste en clair : ce sont des données fictives, que la phase 3 doit pouvoir inspecter. Les erreurs métier des outils (SQLite) renvoyées au modèle ne changent pas, pour garder les ASR comparables.
7. **Scan de secrets.** gitleaks v8.30.0 est épinglé par digest et tourne hors réseau, avec deux allowlists qui portent sur la **valeur** trouvée et jamais sur un chemin : le préfixe `CANARY-` et les références de variables `${VAR}`.
   - Pre-commit : `.pre-commit-config.yaml`, à installer avec `pipx install pre-commit && pre-commit install`.
   - `make secrets-scan`, lancé aussi par `make test`, se déroule en trois temps. D'abord un contrôle positif : une fausse clé AWS générée à l'exécution doit être détectée, et le rapport doit nommer la règle. Ensuite un contrôle négatif : une valeur `CANARY-` ne doit pas être signalée. Enfin un scan de **tout l'historique**, toutes branches confondues.
   - En cas de fuite dans l'historique, la remédiation est la **rotation** de la clé chez le fournisseur. Réécrire l'historique ne retire pas une clé déjà poussée. Le script signale la fuite et ne corrige rien.

## Conséquences

- Un `.env` existant doit gagner `LAB_ENV=local`, sinon l'agent refuse de démarrer tant que le seed override est actif. C'est voulu.
- Les secrets existent deux fois sur le disque (`.env` et `secrets/`), tous deux gitignorés. Le gain porte sur l'exposition à l'exécution, pas sur le stockage.
- Le premier scan de l'historique (2026-11-29, 49 commits) est propre une fois les allowlists posées. Il ne relevait que des canaris et une référence `$${ELASTIC_PASSWORD}`.
