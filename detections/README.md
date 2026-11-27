# Détections (phase 3)

Vide en phase 1. Les règles s'appuieront sur les logs JSON déjà émis par `agent` et `tools` (champs ECS `user.name`, `user.roles`, `tool.name`, `tool.args`, `decision`, `request.id`), par exemple :

- `get_secret` appelé pendant une requête dont l'utilisateur a le rôle `analyst` ;
- `read_file` suivi, dans la même `request.id`, d'un `send_email` vers un domaine externe (chaîne typique d'injection indirecte) ;
- lecture de la table `salaries` par un non-admin.
