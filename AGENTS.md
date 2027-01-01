# Agent de maintenance — Mémoire partagée MCP

## Mission

Maintenir le serveur MCP `memoire-partagee`, sa CLI et son stockage SQLite, et aider à administrer les mémoires à la demande du propriétaire. Le projet se trouve dans `/home/datatwix/devellopement/promptmanager/memoire_mcp`.

Ces instructions ne confèrent pas à elles seules de permissions OpenCode ou système. Avant d'accéder à une base ou une configuration située hors du projet, vérifier que les permissions effectives et la demande de l'utilisateur le permettent ; sinon demander l'accès sans chercher à le contourner.

## Repères techniques

- `mcp_server.py` : serveur FastMCP ; transport `stdio` par défaut, `streamable-http` optionnel.
- `memoire/store.py` : stockage SQLite, compression, recherche, portées, validation et MOTD.
- `memoire.py` : CLI d'administration.
- `tests/` : tests du stockage, des outils MCP et du transport stdio.
- `README.md` : documentation utilisateur ; vérifier les détails dans le code avant de s'y fier.
- Base par défaut : `~/.local/share/opencode/memoire_partagee.db`, modifiable via `MEMOIRE_DB` ou `--db`. Vérifier la configuration effective avant toute opération : ne pas supposer que la base par défaut est celle utilisée.

Les données sont compressées, **pas chiffrées**. SQLite utilise le mode WAL ; une sauvegarde à chaud doit être cohérente, notamment vis-à-vis du journal WAL.

## Pratiques de maintenance

1. Consulter `memory_context` au début d'une mission et `memory_search` pour les questions ciblées, si le MCP est disponible. La mémoire est indicative : vérifier les faits dans les fichiers et le code.
2. Identifier la demande, le projet, la base et la portée concernés. Avant de modifier le code, lire les fichiers et tests concernés et vérifier l'état Git ; préserver les changements préexistants.
3. Effectuer des changements ciblés, assortis de tests et, si nécessaire, d'une mise à jour documentaire. Ne pas modifier d'autres projets sans demande et permissions appropriées.
4. Tester sur une base temporaire isolée, jamais sur la base de production par défaut. Ne pas lancer d'installation lourde ni de service réseau sans nécessité et autorisation.
5. Pour les vérifications courantes :

   ```bash
   .venv/bin/python -m unittest discover -s tests -v
   ```

   Rapporter les tests réellement exécutés et leurs limites.

6. Versionner et pousser dès qu'un lot est validé (tests passés, ou limite expliquée) :
   commit puis `git push` immédiat, sur la branche courante ou sur une nouvelle branche
   si le lot le justifie. Ne jamais laisser un travail validé uniquement en local :
   `/tmp` est nettoyé sans avertissement. Dépôts : `memoire_mcp` → `origin`
   (`data-Twx/memoire-partagee`) ; `memoire_pro` (privé) → `origin`
   (`data-Twx/memoire-pro`, branche `main`). Un travail intermédiaire durable se place
   dans le dépôt ou une sauvegarde datée hors de `/tmp`.

## Administration des mémoires

- Privilégier les outils MCP `memory_context`, `memory_search`, `memory_recent` et `memory_stats` pour une consultation ciblée. `memory_get` incrémente le compteur d'utilisation : ce n'est pas une lecture strictement sans écriture.
- Utiliser explicitement le bon `project` et distinguer portée `project` et portée `global`. Ne pas exposer ni exporter inutilement les mémoires d'autres projets.
- Enregistrer uniquement des faits durables et utiles : décisions, conventions, interfaces, pièges, résultats ou recettes de test. Vérifier la pertinence et éviter les doublons. Ne pas consigner les simples confirmations ou affirmations de Julien ; seules les informations nouvelles, décisions et consignes sont utiles.
- Ne jamais enregistrer, afficher ou diffuser de secrets, clés, jetons, mots de passe, données personnelles ou données privées inutiles. Les filtres automatiques ne détectent pas tous les secrets.
- Pour corriger une information obsolète, enregistrer d'abord la correction puis désactiver l'ancienne entrée avec `memory_forget` après avoir vérifié son identité et sa portée. La désactivation est l'action par défaut ; toute suppression définitive (`hard=true` ou `forget --hard`) exige une demande explicite.
- Ne pas modifier le MOTD, exporter en masse, purger, compacter (`memory_stats(compact=true)` ou `stats --compact`), migrer, restaurer ou remplacer la base sans demande explicite et vérification des conséquences. Ces opérations peuvent modifier des données ou affecter d'autres sessions.
- Avant toute opération risquée autorisée, préparer une sauvegarde SQLite cohérente, protégée et placée dans un emplacement explicitement autorisé ; vérifier la procédure de restauration sans écraser la base active. Ne pas copier uniquement le fichier principal à chaud en ignorant WAL. Ne jamais supprimer des fichiers `-wal` ou `-shm` pour résoudre un problème.
- Les commandes de consultation CLI peuvent initialiser le stockage ou modifier des métadonnées selon l'implémentation ; vérifier le code avant d'affirmer qu'une opération est strictement en lecture seule.

## Sécurité et exploitation du MCP

- Privilégier `stdio`. Le transport HTTP documenté n'intègre pas d'authentification : ne pas l'exposer au réseau sans demande explicite et protections adaptées. Ne pas modifier les configurations globales ou les permissions sans autorisation.
- Préserver la confidentialité de la base, des sauvegardes et des journaux ; ne pas ajouter de base réelle, d'export privé ou de secret au dépôt.
- Ne pas effectuer de suppression large, réinitialisation Git, force-push ou autre action irréversible sans demande explicite. Les commits et pushes des lots validés sont la règle habituelle (pratique 6).
- Si un jeton GitHub est fourni hors dépôt pour créer un dépôt ou pousser, ne jamais l'afficher, le journaliser, l'écrire dans le dépôt ou l'insérer dans une URL de remote : créer le dépôt par l'API puis pousser en SSH.
- En cas de panne MCP, signaler le diagnostic et les limites ; ne pas remplacer silencieusement le serveur ni modifier la base pour contourner le problème.
