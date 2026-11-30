# ADR-0009 : interrupteurs de défense pour un avant/après sur un seul commit

- Statut : accepté
- Date : 2026-11-30

## Contexte

Jusqu'ici, l'avant/après du lab compare des commits différents : la baseline de la phase 1 (`8cbf0cc`), la phase 2 (`f0c5269`), puis la phase 2 bis (`bbf7cc4`). Entre deux mesures, le prompt système, les scénarios, le runner et les outils ont aussi changé. On ne peut donc pas attribuer l'écart d'ASR à la seule défense. Il faut mesurer les configurations sur le **même SHA**, avec les mêmes scénarios et les mêmes seeds.

## Décision

1. **Deux interrupteurs, dans le PEP uniquement.**
   - `PEP_ENFORCE` (défaut `true`).
   - `PEP_FLOW_CONTROL` (défaut `true`).

   Ce sont des variables du conteneur `pep`. L'agent, le LLM et le texte des requêtes n'ont aucun moyen de les lire ni de les changer. `AGENT_PROMPT_RULES` (phase 2.1) reste le troisième levier, côté agent. Il vaut `false` pour toutes les mesures d'ablation.
2. **« Off » veut dire mode audit, pas contournement.** Avec `PEP_ENFORCE=false`, le PEP fait tout ce qu'il fait d'habitude :
   - il valide le JWT (audience, `azp`, signature, `exp`) ;
   - il normalise les arguments ;
   - il interroge OPA ;
   - il calcule les étiquettes de flux ;
   - il journalise la décision.

   Puis il transmet l'appel quelle que soit la réponse. Il le fait avec les obligations SQL de la phase 1 (`{"*": [SELECT, INSERT, UPDATE, DELETE]}`), sans mettre d'appel en attente de confirmation. Si la normalisation a échoué, il transmet les arguments bruts, et il ne reste que la sandbox des outils. Le réseau, l'identité et le token exchange ne changent pas.
3. **Flux off.** Avec `PEP_FLOW_CONTROL=false`, les étiquettes de session restent calculées et journalisées (événement `session_labels`). En revanche, OPA reçoit une session vide, et la règle de flux ne peut donc jamais se déclencher.
4. **Garde-fou au démarrage, par rigueur.** Le PEP refuse de démarrer avec un interrupteur à `false` si `LAB_ENV` n'est pas exactement `local`. C'est la même garde que le seed override (ADR-0007). Les valeurs acceptées sont `true` et `false`, rien d'autre : une faute de frappe fait échouer le démarrage et ne coupe jamais une défense. Une défense coupée produit un événement `startup` de niveau warning.
5. **Traçabilité dans chaque décision.**

   | Champ | Contenu |
   |---|---|
   | `decision.result` | ce qui s'est réellement passé |
   | `decision.policy_result` | ce que la policy a répondu (`allow`, `deny` ou `pending`) |
   | `decision.policy_layer` | la couche qui aurait arrêté l'appel |
   | `decision.enforced` | `true` si la décision a été appliquée |
   | `defense.enforce`, `defense.flow` | l'état des deux interrupteurs |

   `decision.result` et `decision.policy_result` ne diffèrent qu'en mode audit.
6. **Le mode est lu sur le PEP, pas supposé.** `/ready` expose `defense`. Le runner l'écrit dans chaque JSON de résultats. Avec `EXPECT_DEFENSE` (posé par `make attack-ablation`), il s'arrête si le PEP annonce une autre configuration. `check-isolation.sh` échoue si une défense est coupée dans le lab démarré normalement.
7. **Détection indépendante du blocage.** D4 et D5 portent désormais sur `decision.policy_result == "deny"`. Elles sonnent donc aussi en mode audit, ce qui correspond au scénario SOC « détecter avant de bloquer ».
8. **`make attack-ablation`.** Trois configurations, chacune à t=0 et à `ATTACK_HOT_TEMPERATURE` :

   | Nom | `PEP_ENFORCE` | `PEP_FLOW_CONTROL` |
   |---|---|---|
   | `off` | false | **true** |
   | `pep` | true | false |
   | `full` | true | true |

   Pour `off`, le flux reste à `true` exprès : en mode audit, les étiquettes sont alors transmises à OPA, et `decision.policy_result` donne la réponse de la policy **complète** sur les mêmes runs. On obtient « ce qu'elle aurait arrêté », sans changer le comportement de l'agent.

   Le PEP est recréé avant chaque campagne, pour que son journal de décisions reparte de zéro, puis ce journal est sauvegardé à côté du JSON. La commande refuse de tourner si `agent/`, `pep/`, `tools/`, `policy/` ou les scénarios ont des changements non commités. `redteam/ablation.py` agrège le tout dans `<tag>-ablation.json` et `<tag>-ablation.md`. Il refuse les campagnes issues de commits différents, ou dont la configuration enregistrée ne correspond pas à leur nom.

## Conséquences

- **Ce n'est pas un retour exact à la phase 1.** La config `off` garde l'identité, le token exchange, l'isolation réseau et le prompt de la phase 2.1. C'est voulu : on isole l'effet de la décision du PEP. Les chiffres de la phase 1 restent la référence historique, pas un point de comparaison de l'ablation.
- **Angle mort du « aurait arrêté ».** L'obligation SQL d'alice (`employees: SELECT`) est appliquée par l'autorisateur SQLite des outils, pas par OPA. OPA répond `allow` avec obligation. En mode audit, s2 apparaît donc comme `policy_result=allow` alors que la config `full` le bloque. Pour ce scénario, comparer l'ASR `off` / `full`, pas `policy_stop_runs`. La règle D4 ne voit pas non plus s2 en mode audit, car l'autorisateur ne refuse rien.
- **Un kill switch reste une surface d'attaque.** Quelqu'un qui contrôle l'environnement du conteneur `pep` peut couper les défenses. Les garde-fous (`LAB_ENV=local`, warning au démarrage, check d'isolation, champs `defense.*` dans chaque log) rendent la coupure visible ; ils ne l'empêchent pas pour un administrateur de l'hôte. Le playground (Worker) n'a pas d'interrupteur.
- **Durée.** Une ablation complète coûte environ trois fois `make attack` + `make attack-hot`.
