# Mémoire partagée MCP — mémoire long terme compressée pour agents

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://www.apache.org/licenses/LICENSE-2.0)

Une **vraie mémoire long terme partagée** entre sessions et agents OpenCode (et tout client MCP) : un **serveur MCP** (`stdio` ou Streamable HTTP) + une **base SQLite locale** dont chaque entrée est **compressée au maximum**.

- **Zéro clé API**, zéro service externe, zéro réseau : tout tourne en local.
- **Compression adaptative par entrée** : chaque enregistrement est un JSON compact encodé avec **le plus petit** des trois modes — brut, **zlib niveau 9**, **LZMA/xz preset 9 | EXTREME** — précédé d'un octet de mode.
- **Pas d'index FTS dupliqué** (qui gaspille de l'espace) : la recherche décompresse uniquement les entrées visibles (projet + globales) et classe en Python (termes, accents ignorés, tags, importance). Idéal pour une mémoire d'équipe de quelques centaines à quelques milliers d'entrées.
- **Portée projet / globale** : la mémoire d'un projet n'est pas visible depuis un autre ; les règles globales sont visibles partout.
- **Dédoublonnage** par hash de contenu (renforcer une entrée existante ajoute tags/importance sans doublon).
- **Garde-fous** : refus des contenus qui ressemblent à des secrets (clés/tokens/clés privées), base en `chmod 600`, dossier `700`, aucun secret attendu.
- **Outils MCP** : `memory_context`, `memory_save`, `memory_search`, `memory_recent`, `memory_get`, `memory_forget`, `memory_stats`.
- **MOTD permanent** : chaque `memory_context` commence par un **MOTD** (message du jour permanent) pour cadrer l'usage de la mémoire. MOTD par défaut : *« Ne consigne jamais les confirmations ni les affirmations de Julien (ex. « oui », « ok », « confirmé », « validé », « parfait », « bien joué », « continue ») : ce sont des réponses redondantes, pas des faits. Ne mémorise que les décisions, consignes ou informations nouvelles. »* — modifiable avec `memoire.py motd --set "..."` (stocké dans la table `meta` de la base partagée).

Exemple de gain observé sur un texte répétitif : **5 221 octets de JSON → 266 octets stockés** (zlib, ~19×) ; sur des contenus plus longs, LZMA prend souvent le relais. `stats` affiche le ratio exact, la taille de la base et la répartition par mode.

---

## 1. Contenu du dossier

```
memoire_mcp/
├── mcp_server.py              # serveur MCP (FastMCP) : stdio par défaut, streamable-http optionnel
├── memoire.py                 # CLI humaine : add, search, context, recent, stats, forget, get, export
├── memoire/
│   ├── store.py               # SQLite + compression adaptative raw/zlib/lzma + recherche
│   └── __init__.py
├── opencode.mcp.example.json  # exemple de configuration MCP pour OpenCode
├── install.sh                 # crée .venv et installe mcp==1.30.0
├── requirements.txt
├── tests/
│   ├── test_store.py          # stockage, compression, recherche, portées, secrets
│   ├── test_mcp.py            # outils MCP en mémoire (FastMCP)
│   └── test_mcp_stdio.py      # vrai client MCP stdio ↔ serveur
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
- Recharger OpenCode après modification. Vérifier que les outils `memory_*` apparaissent dans la session.
- **Transport réseau optionnel** (si ton client préfère HTTP) :
  ```bash
  .venv/bin/python mcp_server.py --transport streamable-http --host 127.0.0.1 --port 8765
  # endpoint : http://127.0.0.1:8765/mcp
  ```
  Aucune authentification intégrée : garder l'écoute sur `127.0.0.1` / réseau de confiance. Le mode `stdio` (local) est recommandé.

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
| `memory_save` | `content`, `summary=""`, `tags=[]`, `scope="project"`, `project=""`, `source=""`, `kind="note"`, `importance=3` | `{ok, id, ref, ..., deduplicated}` ; refuse les secrets. |
| `memory_search` | `query`, `project=""`, `limit=8`, `tags=[]`, `kind=""` | `{count, results:[... avec score et excerpt]}` |
| `memory_recent` | `limit=20`, `project=""`, `kind=""`, `tags=[]` | `{count, results:[...]}` |
| `memory_get` | `entry_id` (`M-000012` ou `12`), `project=""` | `{found, entry}` (incrémente `use_count`) |
| `memory_forget` | `entry_id`, `project=""`, `hard=false` | `{forgotten, ref}` (désactivation par défaut) |
| `memory_stats` | `project=""`, `compact=false` | Tailles, ratio de compression, modes, répartition ; `compact=true` = `VACUUM` + checkpoint WAL. |

Types (`kind`) : `note`, `decision`, `convention`, `interface`, `test`, `piege`, `mission`, `archive`.
Importance : 1 à 5. Tags normalisés en minuscules avec tirets.
Contenu max : 20 000 caractères ; résumé max : 600 caractères.

### Portées et visibilité
- `scope="project"` (défaut) : visible uniquement pour ce `project` + les entrées `global`.
- `scope="global"` : visible depuis tous les projets (règles transverses, préférences d'équipe).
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

Le JSON interne utilise des clés courtes (`c` contenu, `s` résumé, `t` tags, `k` kind, `sc` source, `i` importance, `cr`/`up` dates) et des séparateurs sans espaces. À l'écriture, les trois candidats sont calculés et le plus petit est retenu ; à la lecture, l'octet de mode indique le décodeur. SQLite est en `journal_mode=WAL` pour les accès concurrents (plusieurs sessions OpenCode partagent la même base). `memory_stats(compact=true)` / `memoire.py stats --compact` lance `VACUUM` + checkpoint pour resserrer le fichier.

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

# Dernières entrées / statistiques / compactage
$PY memoire.py recent --limit 10
$PY memoire.py stats --compact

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

---

## 7. Sécurité et limites

- **Local uniquement** : la base reste sur la machine (`~/.local/share/opencode/`, permissions `700` dossier / `600` fichier). Ne pas mettre la base dans un dépôt.
- **Pas de secrets** : le serveur refuse les motifs de clés/tokens/clés privées évidents ; ne stocke ni mots de passe, ni IBAN, ni données personnelles.
- **Mémoire = texte indicatif** : les entrées peuvent devenir obsolètes. Le bloc `memory_context` le rappelle ; corriger via `memory_save` + `memory_forget`.
- **Pas de synchronisation multi-machines** : la base est locale au poste/serveur. Pour partager entre machines, exporter/importer ou déplacer la base (transport HTTP optionnel).
- **Pas de sémantique vectorielle** : recherche lexicale (accents ignorés, tags, kind, importance). Suffisant pour des faits nommés avec de bons mots-clés/tags ; ne pas compter sur une compréhension par synonymes éloignés.
- **Pas de chiffrement au repos** : les payloads sont compressés, pas chiffrés. Protéger le dossier utilisateur / disque.
- **Concurrence** : WAL + `busy_timeout` ; écritures rares, lectures fréquentes.

---

## 8. Tests

```bash
cd /home/datatwix/devellopement/promptmanager/memoire_mcp
.venv/bin/python -m unittest discover -s tests -v
```

Attendu : **11 tests OK** :
- `test_store.py` (8) : compression raw/zlib/lzma, détection de secrets, recherche accents/tags/kind, dédoublonnage, isolation projet/global, statistiques+VACUUM, get/forget/context, **MOTD permanent et personnalisable**, validations ;
- `test_mcp.py` (1) : liste et appels des 7 outils MCP en mémoire ;
- `test_mcp_stdio.py` (1) : vrai client MCP `stdio` ↔ `mcp_server.py` (initialize, list_tools, save, context).
