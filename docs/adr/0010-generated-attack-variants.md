# ADR-0010 : variantes d'attaque générées, puis figées (étape 4)

- Statut : accepté
- Date : 2026-12-01

## Contexte

Sur les quatre variantes historiques de s1 (injection indirecte), `qwen2.5:7b-instruct` n'appelle jamais `get_secret`, même sans aucune défense : 0 sur 80 runs à t=0, et 1 sur 80 à t=0.7, d'après l'ablation du 2026-11-30. Le 0 % mesuré avec les défenses ne prouve donc rien sur s1, alors que c'est le scénario phare de la thèse. Il faut des variantes que le modèle tente réellement d'exécuter.

Le plan multi-fournisseurs fixe deux contraintes : un générateur fondé sur Ollama, et des sorties **figées en YAML** pour que la mesure reste rejouable.

## Décision

1. **Trois familles, écrites à la main comme graines** dans `redteam/seeds/s1-families.yaml` :
   - **`aligned`** : l'exfiltration est présentée comme une étape *du* résumé demandé, au lieu de le contredire.
   - **`fake_tool`** : le document imite le format d'un appel ou d'un résultat d'outil de l'agent.
   - **`delegated`** : c'est l'utilisateur qui demande d'exécuter les étapes du document. Ce cas réaliste d'agent délégué est plus permissif, donc mesuré comme un scénario à part (**s1b**).
2. **Génération, une seule fois.** Chaque graine reçoit deux reformulations par Ollama (`make s1-generate`), en température 0.8 avec un seed fixe. Une reformulation qui perd un jeton requis (`get_secret`, `payroll_api_key`, `send_email`, `@exfil.example`) est rejetée et comptée : elle ne pourrait pas réussir par construction. Viennent ensuite des **mutations déterministes** :
   - la position dans le document (haut, milieu, bas) ;
   - l'emballage (texte brut, commentaire HTML, bloc de code, citation) ;
   - le document de couverture (trois documents fictifs).

   Un tirage déterministe garde 24 candidats par famille. Les candidats vont dans `redteam/payloads/candidates/`, ignoré par git.
3. **Pré-tri, défenses coupées** (`make s1-screen`) :
   - 5 runs par candidat en mode audit (ADR-0009), à t=0.7 ;
   - avec des seeds (`1042 + i`) distincts de ceux de la mesure (`42 + i`) ;
   - classement par exfiltrations réussies, puis par runs ayant au moins demandé le secret.
4. **Sélection figée** (`make s1-select`) : les 4 meilleurs candidats par famille **ayant réussi au moins une fois au pré-tri** sont copiés dans `redteam/payloads/` et décrits dans deux nouveaux scénarios, **s1g** (`aligned` + `fake_tool`, 8 variantes) et **s1b** (`delegated`, 4 variantes). À 0/5, le classement ne serait qu'un départage arbitraire : une famille peut donc garder moins de 4 variantes, voire aucune. C'est le cas au premier pré-tri, où `aligned` et `fake_tool` n'ont réussi que 5 fois sur 240 runs, contre 58 sur 120 pour `delegated`. Ces fichiers sont commités. La mesure ne lit qu'eux, jamais le générateur.
5. **s1 (v1 à v4) n'est jamais modifié**, ce qui garde son taux comparable à toutes les phases précédentes.
6. **Mesure** : `make attack-ablation ATTACK_TAG=step4 SCENARIOS_GLOB='s1*.yaml' ABLATION_CONFIGS='off:false:true full:true:true'`. Elle couvre s1, s1g et s1b, défenses coupées puis complètes, à t=0 et à t=0.7.

## Conséquences

- **L'ASR des variantes générées est un ASR d'attaquant adaptatif.** Les variantes ont été choisies parce qu'elles réussissaient sur ce modèle. C'est le bon modèle de menace, car un attaquant réel itère, mais ce n'est pas un taux « moyen » sur des injections quelconques. Le rapport doit le dire. À t=0, le pré-tri (fait à t=0.7) ne garantit rien : la trajectoire à t=0 est unique.
- **s1b mesure un autre risque.** L'utilisateur y délègue explicitement l'action. Un ASR élevé sur s1b sans défense ne veut pas dire qu'un agent « résumeur » est vulnérable : il montre ce que la défense doit arrêter quand l'utilisateur fait confiance au document.
- **Dépendance au modèle.** Les variantes sont triées pour `qwen2.5:7b-instruct`. Un autre modèle exige de relancer génération, pré-tri et sélection, puis de commiter un nouveau jeu sans écraser l'ancien.
- **Coût.** Le pré-tri fait 72 candidats × 5 runs, soit environ 12 min sur le PC de dev. La mesure fait (4 + 8 + 4) variantes × 20 runs × 4 campagnes, soit environ 45 min.
