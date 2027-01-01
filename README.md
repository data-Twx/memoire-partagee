# Mémoire partagée MCP — mémoire long terme compressée pour agents

Version **0.0.2**

> **Avant un pilote avec des clients :** les portées de projet ne sont pas une
> authentification ni une isolation de sécurité. Utiliser une base et un compte
> système distincts par client, sur un stockage chiffré administré. Le mode
> historique est en clair ; SQLCipher est facultatif. Les filtres automatiques sont
> incomplets. Voir [SECURITE.md](SECURITE.md) pour les limites, la sauvegarde
> cohérente en mode WAL et les vérifications préalables.

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![JavaScript](https://img.shields.io/badge/JavaScript-ES2020-F7DF1E?logo=javascript&logoColor=black)
![HTML5](https://img.shields.io/badge/HTML5-E34F26?logo=html5&logoColor=white)
![CSS3](https://img.shields.io/badge/CSS3-1572B6?logo=css3&logoColor=white)
![Bash](https://img.shields.io/badge/Bash-4EAA25?logo=gnubash&logoColor=white)
![SQL](https://img.shields.io/badge/SQL-SQLite-003B57?logo=sqlite&logoColor=white)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE-MIT)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

Sous **double licence** : Apache-2.0 **ou** MIT, au choix de l'utilisateur
(voir [LICENSE](LICENSE) et [LICENSE-MIT](LICENSE-MIT)).

Une **vraie mémoire long terme partagée** entre sessions et agents OpenCode (et tout client MCP) : un **serveur MCP** (`stdio` ou Streamable HTTP) + une **base SQLite locale** dont chaque entrée est **compressée au maximum**.

- Le stockage du serveur est local ; les clients, les modèles d'IA, les journaux
  et les sauvegardes peuvent transmettre ou recopier des données. Le transport
  HTTP optionnel utilise le réseau.
- **Compression adaptative par entrée** : chaque enregistrement est un JSON compact encodé avec **le plus petit** des trois modes — brut, **zlib niveau 9**, **LZMA/xz preset 9 | EXTREME** — précédé d'un octet de mode.
- **Pas d'index FTS dupliqué** (qui gaspille de l'espace) : la recherche décompresse uniquement les entrées visibles (projet + globales) et classe en Python (termes, accents ignorés, tags, importance). Idéal pour une mémoire d'équipe de quelques centaines à quelques milliers d'entrées.
- **Portée projet / globale** : filtres de visibilité applicatifs, qui ne remplacent
  ni le contrôle d'accès système ni une séparation physique entre clients.
- **Dédoublonnage** par hash de contenu (renforcer une entrée existante ajoute tags/importance sans doublon).
- **Garde-fous** : détection heuristique incomplète de secrets et de données
  personnelles ; aucun filtre ne garantit leur absence.
- **Outils MCP** : `memory_context`, `memory_save`, `memory_search`, `memory_recent`, `memory_get`, `memory_forget`, `memory_stats`, `memory_projects`.
- **MOTD permanent** : chaque `memory_context` commence par un **MOTD** (message du jour permanent) pour cadrer l'usage de la mémoire. MOTD par défaut : *« Ne consigne jamais les confirmations ni les affirmations de Julien (ex. « oui », « ok », « confirmé », « validé », « parfait », « bien joué », « continue ») : ce sont des réponses redondantes, pas des faits. Ne mémorise que les décisions, consignes ou informations nouvelles. »* — modifiable avec `memoire.py motd --set "..."` (stocké dans la table `meta` de la base partagée).

Exemple de gain observé sur un texte répétitif : **5 221 octets de JSON → 266 octets stockés** (zlib, ~19×) ; sur des contenus plus longs, LZMA prend souvent le relais. `stats` affiche le ratio exact, la taille de la base et la répartition par mode.

---

## 1. Contenu du dossier

```
memoire_mcp/
├── mcp_server.py              # serveur MCP (FastMCP) : stdio par défaut, streamable-http optionnel
├── memoire.py                 # CLI humaine : add, search, context, recent, stats, forget, get, export, audit
├── dashboard.py               # dashboard local de visualisation (lecture seule de la mémoire)
├── memoire/
│   ├── store.py               # SQLite + compression adaptative + audit transactionnel + SQLCipher facultatif
│   ├── key.py                 # lecture de la clé binaire via descripteur hérité
│   ├── audit.py               # journal JSONL facultatif des appels MCP
│   ├── access.py              # registre projets/groupes/membres/autorisations (base séparée)
│   ├── dashboard.py           # serveur HTTP local et API du dashboard
│   ├── dashboard.html         # interface minimaliste (constellation, mémoires, projets, accès)
│   ├── witness_experimental.py          # essai témoin synthétique (prototype)
│   ├── witness_chain_experimental.py    # essai chaîne d'événements signés (prototype)
│   ├── outbox_experimental.py           # outbox idempotente (prototype)
│   ├── trust_interface_experimental.py  # interface gardien / preuve acteur (prototype)
│   ├── mcp_outbox_experimental.py       # adaptateur MCP synthétique (prototype)
│   ├── mcp_trust_bridge_experimental.py # pont outbox ↔ confiance (prototype)
│   └── __init__.py
├── opencode.mcp.example.json  # exemple de configuration MCP pour OpenCode
├── install.sh                 # crée .venv et installe mcp==1.30.0
├── requirements.txt
├── requirements-sqlcipher.txt # pilote SQLCipher facultatif
├── SECURITE.md                # limites, sauvegarde WAL, chiffrement, profil pilote
├── LICENSE                    # Apache-2.0
├── LICENSE-MIT                # MIT (double licence au choix)
├── docs/dashboard.png         # capture du dashboard local
├── tests/                     # stockage, MCP, chiffrement, audit, pannes et reprise
└── README.md
```

---

## 2. Installation

Python 3.10+ (testé avec Python 3.13 et `mcp==1.30.0`).

```bash
cd /home/datatwix/devellopement/promptmanager/memoire_mcp
bash install.sh
# → crée .venv/ et installe mcp==1.30.0
# → crée ~/.local/share/opencode/
```

Ou à la main :
```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
```

Base par défaut : `~/.local/share/opencode/memoire_partagee.db` (surchargeable par `--db` ou la variable `MEMOIRE_DB`).
Projet par défaut : `--project`, sinon `MEMOIRE_PROJET`, sinon le dossier courant du processus serveur.

---

## 3. Configuration OpenCode

### 3.1 Exemple (config globale ou de projet)

`opencode.mcp.example.json` :
```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "memoire-partagee": {
      "type": "local",
      "command": [
        "/home/datatwix/devellopement/promptmanager/memoire_mcp/.venv/bin/python",
        "/home/datatwix/devellopement/promptmanager/memoire_mcp/mcp_server.py",
        "--db",
        "/home/datatwix/.local/share/opencode/memoire_partagee.db"
      ],
      "enabled": true
    }
  }
}
```

- **Config globale** : ajouter le bloc `mcp` dans `~/.config/opencode/opencode.json` (ou la config racine de ton installation OpenCode).
- **Config d'un projet** : copier le bloc dans `opencode.json` à la racine du projet, idéalement en ajoutant `"--project", "/chemin/du/projet"` à la commande (ou en définissant `MEMOIRE_PROJET` dans `environment`).
- **Défaut** : si `--project` n'est pas fourni et que `MEMOIRE_PROJET` est vide, le serveur utilise **le dossier courant du processus MCP** (souvent la racine du projet) comme projet par défaut. Les outils acceptent aussi un paramètre `project` explicite.
- **Nom court ou chemin complet** : `project="ComputeEverywhere"` et
  `project="/chemin/ComputeEverywhere"` désignent le même projet. Un nom court
  ambigu (deux projets activés de même dernier segment) est refusé. `memory_projects`
  liste les projets accessibles (chemin, nom court, description, défaut).
- **Contrôle de cohérence à l'écriture** : quand `project` est vide (projet par
  défaut utilisé) et que le contenu cite un autre projet activé, `memory_save` /
  `memory_stage` répondent avec `warning` et `suggested_projects`. Le mode
  `strict` refuse l'écriture avant enregistrement ; `off` désactive le contrôle.
  Réglage : `--project-check warn|strict|off` ou `MEMOIRE_PROJECT_CHECK` (défaut `warn`).
  **Limite : un nom court de moins de 6 caractères (par ex. `local`, `demo`) n'est pas
  reconnu comme mention dans le contenu ; le chemin complet l'est toujours.**
- **Config d'équipe recommandée** : ne pas fixer `--project` dans une configuration
  partagée. OpenCode lance le serveur dans le dossier de la session ; sans `--project`,
  le projet par défaut est donc la racine du dépôt de l'utilisateur. Les écritures vers
  un autre projet activé passent par `project=` (nom court ou chemin complet).
- **Changement de contrat** : chaque instance MCP est verrouillée sur le projet
  choisi au démarrage ; un autre `project` est refusé, sauf les projets activés
  pour MCP depuis le tableau de bord (registre relu à chaque appel). Sans option
  supplémentaire, les mémoires globales sont invisibles et l'oubli ainsi que le
  compactage sont désactivés. Les signatures des outils restent inchangées.
- `--project-check warn|strict|off` règle le contrôle de cohérence projet à
  l'écriture (défaut `warn`, aussi `MEMOIRE_PROJECT_CHECK`).
- `--allow-global` active la lecture globale ; `--admin-global-write` exige aussi
  `--allow-global` et active les écritures globales. `--allow-destructive` active
  l'oubli (y compris définitif) et le compactage ; l'oubli global exige en outre
  le mode administratif. Ces options ne sont **pas** des permissions par
  utilisateur : tout client connecté à l'instance en bénéficie. Le compactage
  affecte toute la base ; ne l'activer qu'après autorisation et sauvegarde.
- Une base POSIX existante accessible au groupe ou aux autres est refusée avant
  ouverture. Un administrateur doit corriger ses droits si nécessaire ; aucune
  permission existante n'est modifiée automatiquement. Les ACL, répertoires et
  fichiers WAL/SHM préexistants nécessitent une vérification indépendante.
- Recharger OpenCode après modification. Vérifier que les outils `memory_*` apparaissent dans la session.
- **Transport réseau optionnel** (si ton client préfère HTTP) :
  ```bash
  .venv/bin/python mcp_server.py --transport streamable-http --host 127.0.0.1 --port 8765 --allow-unauthenticated-http
  # endpoint : http://127.0.0.1:8765/mcp
  ```
  Aucune authentification intégrée : une écoute HTTP n'est pas protégée, même
  sur boucle locale. Le mode `stdio` est recommandé ; consulter les options du
  serveur avec `--help` avant tout usage de HTTP. Une adresse IP de boucle
  locale explicite et l'option ci-dessus sont obligatoires ; l'option ne fournit
  aucune authentification.

### 3.2 Dire aux agents d'utiliser la mémoire

Les outils MCP ne s'utilisent pas tout seuls : ajouter cette consigne dans tes `AGENTS.md` (elle est déjà intégrée aux trois `*_AGENTS.md` du kit d'équipe OpenCode) :

```markdown
## Mémoire partagée (MCP memoire-partagee)
- Au début d'une mission, appelle `memory_context(query="<sujet + mots-clés>", project="<projet>")`.
  Complète avec `memory_search` pour une question ciblée.
- Avant de demander ou re-explorer une information, cherche-la dans la mémoire.
- Enregistre avec `memory_save` les faits durables : décisions, conventions, interfaces/contrats,
  pièges, recettes de test, résultats de mission (kind=decision|convention|interface|test|piege|mission|note,
  tags courts, importance 1-5, scope=project par défaut).
- N'enregistre jamais de secret ni de bruit temporaire (les tâches en cours restent dans .equipe/).
- En cas d'information obsolète : enregistre la correction puis `memory_forget` sur l'ancienne entrée.
- La mémoire est indicative : vérifie dans les fichiers/le code avant de t'en servir comme vérité.
- Si les outils `memory_*` sont indisponibles, note-le et continue avec les fichiers du projet.
```

---

## 4. Outils MCP

| Outil | Paramètres principaux | Retour |
| --- | --- | --- |
| `memory_context` | `query=""`, `project=""`, `limit=8`, `max_chars=4000` | Bloc **markdown compact** (≤ `max_chars`) d'entrées pertinentes (ou récentes si `query` vide), avec `ref`, portée, date, type, tags. À injecter dans le raisonnement. |
| `memory_projects` | — | Projets accessibles depuis ce serveur : `{default, projects:[{project, name, description, default}]}`. |
| `memory_save` | `content`, `summary=""`, `tags=[]`, `scope="project"`, `project=""`, `source=""`, `kind="note"`, `importance=3`, `key=""`, `pinned=null`, `ttl_days=null`, `true_since=""` | `{ok, id, ref, ..., deduplicated}` ; une `key` réutilisée met à jour la même entrée (historique conservé). Refuse certains motifs sensibles, sans garantie exhaustive. `project` accepte nom court ou chemin complet ; `warning`/`suggested_projects` si le contenu cite un autre projet activé sans `project` explicite. |
| `memory_update` | `entry_id`, `content=null`, `summary=null`, `tags=[]`, `kind=""`, `importance=0`, `pinned=null`, `true_since=null`, `ttl_days=null`, `project=""` | Corrige une entrée visible par id ; l'ancienne version est conservée dans l'historique (`history_count`). |
| `memory_history` | `entry_id`, `project=""` | `{found, entry, versions}` : versions antérieures d'une entrée mise à jour. |
| `memory_related` | `entity`, `hops=1` (1-3), `limit=20`, `project=""` | Entrées reliées par tags partagés à partir d'un tag, d'une clé ou d'un texte. |
| `memory_stage` | `facts` (1-20 éléments), `scope="project"`, `project=""`, `source=""` | Enregistre un lot de faits en un appel ; chaque élément accepte les champs de `memory_save`. |
| `memory_search` | `query`, `project=""`, `limit=8`, `tags=[]`, `kind=""`, `since=""`, `as_of=""`, `include_expired=false` | `{count, results:[... avec score et excerpt]}` |
| `memory_recent` | `limit=20`, `project=""`, `kind=""`, `tags=[]`, `since=""`, `as_of=""`, `include_expired=false` | `{count, results:[...]}` ; les entrées `pinned` passent en premier. |
| `memory_get` | `entry_id` (`M-000012` ou `12`), `project=""` | `{found, entry}` (incrémente `use_count` sauf lecture globale non administrative) |
| `memory_forget` | `entry_id`, `project=""`, `hard=false` | Désactivé sans `--allow-destructive` ; désactivation par défaut, suppression avec `hard=true`. |
| `memory_stats` | `project=""`, `compact=false` | Statistiques limitées aux entrées visibles ; `compact=true` exige `--allow-destructive` et affecte toute la base. |

Types (`kind`) : `note`, `decision`, `convention`, `interface`, `test`, `piege`, `mission`, `archive`,
ainsi que `spec`, `playbook`, `precedent`, `preference`, `handoff`.
Importance : 1 à 5. Tags normalisés en minuscules avec tirets.
Contenu max : 20 000 caractères ; résumé max : 600 caractères.

Les entrées expirées (`ttl_days`) sont masquées par défaut de `memory_search`, `memory_recent` et
`memory_context` ; `include_expired=true` les réaffiche. `as_of` filtre les entrées créées avant
cette date et non expirées à cette date ; `since` filtre les entrées mises à jour après la borne.
Clés (`key`) max 120 caractères ; `pinned` et `ttl_days` sont conservés si on les omet lors d'une
mise à jour par `key`.

### Portées et visibilité
- `scope="project"` (défaut) : filtre les entrées selon le nom du projet.
- `scope="global"` : entrées partagées ; leur accès dépend du mode du serveur.
- Les noms de projet ne sont pas des identités authentifiées. Un accès direct à
  la base ou à une instance autorisée à voir d'autres données contourne ce filtre.
- Le `project` doit être non vide pour une entrée `project` (sinon utiliser `MEMOIRE_PROJET` / `--project` / le dossier courant).

---

## 5. Format de stockage (compressé)

Table SQLite unique `entries` :
```
id, payload BLOB, scope, project, content_hash, created_at, updated_at, last_used_at, use_count, active
```
`payload` = 1 octet de mode + corps :
- `0x00` → JSON UTF-8 brut (choisi si c'est le plus petit, ex. texte très court) ;
- `0x01` → `zlib.compress(raw, 9)` ;
- `0x02` → `lzma.compress(raw, format=FORMAT_XZ, preset=9 | PRESET_EXTREME)`.

Le JSON interne utilise des clés courtes (`c` contenu, `s` résumé, `t` tags, `k` kind, `sc` source, `i` importance, `cr`/`up` dates) et des séparateurs sans espaces. À l'écriture, les trois candidats sont calculés et le plus petit est retenu ; à la lecture, l'octet de mode indique le décodeur. SQLite est en `journal_mode=WAL` pour les accès concurrents. Le compactage lance `VACUUM` + checkpoint et affecte toute la base ; il exige une autorisation explicite et une sauvegarde cohérente préalable.

La recherche n'utilise pas d'index FTS (qui dupliquerait le texte) : pour chaque requête, seules les entrées actives visibles sont décompressées (LZMA/zlib/brut) puis comparées aux termes (accents/casse ignorés, tags et résumé pondérés, bonus d'importance). Pour une mémoire personnelle/équipe, c'est très rapide et nettement plus compact.

---

## 6. CLI humaine

```bash
cd /home/datatwix/devellopement/promptmanager/memoire_mcp
PY=.venv/bin/python

# Ajouter / renforcer un fait durable
$PY memoire.py --project /chemin/projet add "Décision : le dashboard embarque nano --view en lecture seule." \
   --kind decision --tags dashboard,nano --importance 5

# Chercher
$PY memoire.py --project /chemin/projet search "nano lecture seule"

# Bloc prêt à coller dans un prompt
$PY memoire.py --project /chemin/projet context "conventions du projet" --max-chars 3000

# Dernières entrées / statistiques
$PY memoire.py recent --limit 10
$PY memoire.py stats

# Lire / oublier / exporter
$PY memoire.py get M-000001
$PY memoire.py --project /chemin/projet forget M-000001
$PY memoire.py --project /chemin/projet export > memoire.json

# Base personnalisée
$PY memoire.py --db /tmp/autre-memoire.db add "Fait de test"

# MOTD (message permanent en tête de memory_context) : afficher / remplacer / revenir au défaut
$PY memoire.py motd
$PY memoire.py motd --set "MOTD personnalisé…"
$PY memoire.py motd --set ""
```

Le MOTD par défaut interdit de consigner les confirmations et affirmations de Julien (`oui`, `ok`, `confirmé`, `validé`, `parfait`, `bien joué`, `continue`, …) : seuls les décisions, consignes ou informations nouvelles sont mémorisés. Il est aussi rappelé dans les instructions du serveur MCP, et le runner CrewAI l'injecte via la même base.

Le projet par défaut de la CLI est `MEMOIRE_PROJET` ou le **dossier courant absolu** ; passer `--project` ou définir `MEMOIRE_PROJET` est recommandé pour un usage multi-projets.
La CLI est une interface d'administration locale distincte du serveur MCP :
`stats` décrit toute la base et `export --all` exporte tous les projets actifs.
Son accès doit être réservé au propriétaire autorisé de la base.

---

## 7. Sécurité et limites

- **Stockage local** : la base est locale, mais les clients et modèles peuvent
  transmettre le contexte ailleurs. Ne pas mettre la base dans un dépôt.
- **Pas de garantie de détection** : quelques motifs de secrets et de données
  personnelles sont refusés ; des données sensibles peuvent passer le filtre.
- **Mémoire = texte indicatif** : les entrées peuvent devenir obsolètes. Le bloc `memory_context` le rappelle ; corriger via `memory_save` + `memory_forget`.
- **Pas de synchronisation multi-machines** : la base est locale au poste/serveur. Pour partager entre machines, exporter/importer ou déplacer la base (transport HTTP optionnel).
- **Pas de sémantique vectorielle** : recherche lexicale (accents ignorés, tags, kind, importance). Suffisant pour des faits nommés avec de bons mots-clés/tags ; ne pas compter sur une compréhension par synonymes éloignés.
- **Chiffrement facultatif** : le mode SQLite historique n'est pas chiffré.
  Pour une nouvelle base, `--encrypted-key-fd` active SQLCipher si le pilote
  facultatif est installé et exige `--db` explicite. Aucun repli ni migration
  automatique. La clé brute de 32 octets est transmise par descripteur hérité,
  jamais dans la ligne de commande. Voir [SECURITE.md](SECURITE.md).
- **Audit facultatif** : `--audit-log CHEMIN` journalise les appels MCP sans
  contenu, mais pas les opérations CLI ni l'accès direct ; le journal local
  n'est ni infalsifiable ni atomique avec la base. Voir [SECURITE.md](SECURITE.md).
- **Audit transactionnel** : les nouvelles bases journalisent les mutations du
  stockage dans la même transaction, y compris celles provenant de la CLI.
  `memoire.py --db CHEMIN audit --limit 50` permet une consultation administrative
  bornée. Les anciennes bases ne sont pas migrées ; le journal local reste
  modifiable par une personne ayant accès à la base. Voir [SECURITE.md](SECURITE.md).
- **Profil pilote et ancrage** : `--secure-pilot` est actuellement bloqué par
  sécurité : l'identité authentifiée et un témoin indépendant ne sont pas
  intégrés. Le profil antérieur exigeait SQLCipher et le journal
  transactionnel, vérifiait au démarrage un ancrage explicitement fourni et
  restreignait les options du serveur. Sa première initialisation était une étape
  administrative distincte (`--pilot-bootstrap`). `audit-checkpoint` et
  `audit-verify` permettent de comparer le journal à un ancrage conservé
  indépendamment ; ni le profil ni l'ancrage ne fournissent une authentification.
- **Mode test synthétique MCP** : `--synthetic-trust-test` lance le serveur MCP
  en `stdio` uniquement, avec des bases et des clés jetables dans un dossier
  temporaire supprimé à l'arrêt. Outils exposés : `synth_submit` et `synth_status`
  (deux actions fictives, identifiant hexadécimal de 32 octets stable). Aucune
  mémoire réelle n'est lue ou écrite ; l'option est refusée avec `--db`,
  `--project`, HTTP ou les options globales/destructives. Le gardien est en
  mémoire et le mode n'offre aucune garantie de production.
- **Concurrence** : WAL + `busy_timeout` ; écritures rares, lectures fréquentes.

---

## 8. Tests

```bash
cd /home/datatwix/devellopement/promptmanager/memoire_mcp
.venv/bin/python -m unittest discover -s tests -v
```

Les tests utilisent des bases temporaires isolées et couvrent notamment le
stockage, les permissions POSIX, les heuristiques, les portées et le transport
`stdio`. Ils ne constituent pas une certification de sécurité.

---

## 9. Nouveautés de la version 0.0.2

- Verrouillage du projet par instance MCP et options sensibles désactivées par
  défaut (portée globale, oubli, compactage, HTTP).
- Chiffrement SQLCipher facultatif pour les nouvelles bases via
  `--encrypted-key-fd` ; aucune migration automatique.
- Audit transactionnel des mutations pour les nouvelles bases, consultation
  administrative `memoire.py --db CHEMIN audit` et ancrage détaché
  `audit-checkpoint` / `audit-verify`.
- Profil `--secure-pilot` bloqué volontairement tant que l'identité authentifiée
  et un témoin externe résistant au retour arrière ne sont pas intégrés.
- Mode de test isolé `--synthetic-trust-test` (outils `synth_submit` et
  `synth_status`) pour essayer la chaîne synthétique MCP/outbox/témoin sans
  toucher aux mémoires réelles.
- Documentation des limites dans [SECURITE.md](SECURITE.md) et tests de panne,
  de reprise et de concurrence.

---

## 10. Dashboard local

```bash
cd /home/datatwix/devellopement/promptmanager/memoire_mcp
.venv/bin/python dashboard.py --db ~/.local/share/opencode/memoire_partagee.db
# ouvrir http://127.0.0.1:8787
```

![Dashboard de Mémoire partagée — constellation, types et derniers dépôts](docs/dashboard.png)

- **Écoute uniquement en boucle locale** (`--host 127.0.0.1` par défaut ;
  toute autre adresse est refusée). Aucune authentification réseau : ne pas
  exposer ce serveur sur le réseau.
- La base des mémoires est ouverte en **lecture seule** (aucune modification
  des entrées) ; `--encrypted-key-fd` est accepté pour une base SQLCipher.
- Le registre **projets / groupes / membres / permissions** est stocké dans une
  base SQLite séparée (`~/.local/share/opencode/memoire_partagee_access.db`,
  surchargeable par `--access-db` ou `MEMOIRE_ACCESS_DB`). Le schéma de la
  mémoire n'est pas modifié.
- **Vue** : constellation cliquable des projets, compteurs par type, derniers
  dépôts, aperçu de la matrice d'accès.
- **Mémoires** : recherche plein texte, filtres projet/type, lecture du détail
  d'une entrée dans un panneau latéral (tags, clé, versions, dates).
- **Projets** : création d'un projet (nom = valeur `project` des mémoires),
  description, couleur, suppression ; les projets présents dans la mémoire mais
  non enregistrés peuvent être ajoutés en un clic.
- **Accès** : création de groupes, ajout/retrait de membres, matrice
  groupes × projets (cliquer pour passer de `—` à `lire`, `écrire`, `admin`),
  aperçu des entrées visibles pour le groupe sélectionné (les entrées globales
  restent visibles).
- Les noms de projet et de groupe sont une **politique de visibilité locale**,
  pas une identité authentifiée : le serveur MCP n'applique pas encore ces
  permissions par utilisateur tant que l'authentification des acteurs n'est pas
  intégrée.

### Démarrage automatique avec le MCP

- Au démarrage de `mcp_server.py` (hors mode test synthétique), le dashboard
  est lancé **silencieusement** dans un thread de fond sur `127.0.0.1:8787`.
  Le navigateur n'est **pas** ouvert automatiquement (évite une fenêtre à
  chaque reconnexion du MCP) ; `--dashboard-open-browser` permet de l'ouvrir
  au démarrage si souhaité.
- Si un dashboard répond déjà sur le port, il est réutilisé sans rien rouvrir.
  Si le port est occupé par un autre service, rien n'est écrasé ; un
  avertissement est écrit sur stderr.
- Options : `--no-dashboard` (ou `MEMOIRE_NO_DASHBOARD=1`) pour désactiver,
  `--dashboard-port` (ou `MEMOIRE_DASHBOARD_PORT`) pour changer de port.
- Le dashboard affiche un **tour guidé** à la première ouverture ; il se revoit
  depuis l'onglet **Aide**, qui contient aussi une FAQ (lecture seule, accès
  local, port, désactivation du démarrage automatique).
- `dashboard.py --open-browser` ouvre le navigateur sur une instance existante
  ou démarre le dashboard si nécessaire.
- Un lanceur est fourni dans `packaging/memoire-partagee.desktop` (installé
  dans `~/.local/share/applications/`) et `packaging/memoire-partagee.svg` :
  il apparaît dans **Accessoires** du menu Linux Mint et lance
  `dashboard.py --open-browser`.
