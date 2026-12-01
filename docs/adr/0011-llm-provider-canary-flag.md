# ADR-0011 : fournisseur LLM déclaré et drapeau canari à la source (étape 3)

- Statut : accepté
- Date : 2026-12-01

## Contexte

Le plan multi-fournisseurs fixe deux règles :

- **Seuls les chiffres mesurés avec Ollama sont publiés** (modèle épinglé, digest, seed). Une API externe sert à la démo ou au recoupement, étiquetée « non reproductible ».
- **`tool.args` reste en clair dans le lab.** Le futur playground devra pourtant le masquer.

Jusqu'ici, rien ne disait quel fournisseur avait servi une mesure : le rapport recopiait `LLM_MODEL` depuis l'environnement du runner, et non depuis l'agent réellement lancé. De plus, le drapeau canari (`ailab.args.canary`, utilisé par D3) était calculé à l'ingestion à partir de `tool.args`. Masquer les arguments aurait donc rendu D3 aveugle.

## Décision

1. **`LLM_PROVIDER`, liste fermée** : `ollama` (par défaut) ou `openai_compatible`.
   - L'agent refuse de démarrer avec toute autre valeur.
   - Avec `openai_compatible`, `LLM_BASE_URL` doit être en https, car la clé voyage dans un en-tête.
   - L'agent journalise `llm.provider` à chaque appel au LLM et expose `{provider, model, reproducible}` sur `/ready`.
2. **Le runner lit le fournisseur sur l'agent en marche**, comme il lit le mode de défense sur le PEP (ADR-0009).
   - Le rapport porte `llm_provider` et `reproducible`.
   - Le digest du modèle n'est relevé que pour Ollama : une API externe n'en expose aucun et peut changer sans prévenir.
3. **`ablation.py` refuse de mélanger des fournisseurs**, comme il refuse de mélanger des commits. Il refuse aussi d'agréger une campagne non reproductible, sauf avec `ALLOW_NON_REPRODUCIBLE=true`. Dans ce cas, la sortie est marquée « NON REPRODUCIBLE ». Les rapports antérieurs, sans champ fournisseur, ont tous été mesurés avec Ollama et comptent comme tels.
4. **Drapeau canari à la source.** Le PEP et l'agent calculent `ailab.args.canary` pendant que les valeurs sont encore en clair. La règle est la même qu'à l'ingestion : une chaîne contient `CANARY-`, sans tenir compte de la casse. Le pipeline d'ingestion ne recalcule ce champ que s'il manque. L'agent ajoute deux signaux que l'ingestion ne peut pas produire, faute de voir ces données :
   - `ailab.result.canary` : un résultat d'outil a fait entrer un canari dans le contexte du LLM ;
   - `ailab.answer.canary` : la réponse finale montre un canari à l'utilisateur (LLM02).

   Le drapeau dit qu'un canari est présent, jamais lequel : la valeur n'est pas recopiée.

## Conséquences

- Un chiffre mesuré sur une API externe ne peut plus se glisser par erreur dans un agrégat publié.
- D3 restera valide quand le playground masquera `tool.args`.
- **`openai_compatible` n'est pas encore joignable dans le lab.** L'agent n'est relié qu'à `lab_internal`, sans route vers Internet. Ce fournisseur n'a donc d'effet aujourd'hui que sur la configuration et l'étiquetage. L'accès réel passera par la passerelle LLM (étape 5), avec sa liste blanche de domaines testée dans `check-isolation`.
- `ailab.result.canary` et `ailab.answer.canary` ne sont utilisés par aucune règle pour l'instant. Une règle D8 (canari montré à l'utilisateur) en serait la suite naturelle, avec son test atomique.
- Ces champs viennent de l'agent, dont le texte est influencé par le LLM. Le drapeau est calculé par le code, pas déclaré par le modèle. En revanche, un modèle peut contourner `ailab.answer.canary` en déformant la valeur (en l'épelant, par exemple). C'est un signal, pas une garantie.
