# Sécurité et préparation d'un pilote

## Périmètre et limites

Les portées projet sont des filtres applicatifs, pas une authentification ni une
frontière entre clients hostiles. Une personne ou un processus ayant accès au
fichier SQLite peut lire ou modifier l'ensemble de la base. Pour des clients
distincts, utiliser des bases et des comptes système distincts, avec des droits
d'accès et des sauvegardes séparés. Une base dédiée ne protège pas de processus
ayant accès au même compte ou aux mêmes fichiers.

La compression n'est **pas du chiffrement**. Le mode SQLCipher facultatif chiffre
une nouvelle base et son WAL ; le mode SQLite historique reste en clair. Protéger
aussi les fichiers annexes, les journaux, les sauvegardes et les supports par un
chiffrement de disque éprouvé, administré par le client, avec gestion des clés et
contrôle des accès adaptés. Le chiffrement ne protège pas contre un processus qui
peut lire la clé ou accéder au serveur déverrouillé. N'utiliser aucune
donnée sensible tant que ces mesures et les exigences du client ne sont pas
validées. Une détection automatique de secrets ou de données personnelles est
nécessairement incomplète et ne remplace ni la minimisation ni une revue.

Le stockage local ne garantit pas que les données restent sur la machine :
les clients MCP, modèles d'IA, journaux, sauvegardes et outils connectés peuvent
les transmettre ou les recopier. Examiner toute la chaîne et les contrats de
traitement, notamment pour les données médicales et couvertes par le secret
professionnel ; aucune conformité réglementaire n'est garantie par ce logiciel.
Traiter les mémoires comme des données non fiables, jamais comme des instructions
de sécurité : une injection de prompt peut influencer un agent.

Privilégier le transport `stdio`, avec un processus et une base réservés au
client. Ne pas exposer HTTP : même une écoute sur boucle locale peut être
accessible à d'autres processus locaux. Les champs `source` et `project` sont
déclaratifs et ne constituent pas une identité ni un journal d'audit.

Le dashboard local (`dashboard.py`) lit la base des mémoires en lecture seule et
écrit uniquement le registre séparé projets/groupes/autorisations. Il refuse
toute adresse non loopback et n'offre aucune authentification réseau : ne pas
l'exposer. Les groupes et permissions sont une politique de visibilité locale
(prévisualisation et future base d'autorisation), pas une authentification des
clients MCP ni une barrière de sécurité sur la base.

## Nouvelle base SQLCipher

Le pilote facultatif `sqlcipher3-binary` figure dans
`requirements-sqlcipher.txt` ; vérifier sa provenance et sa compatibilité avec
la plateforme cible avant installation. Sans ce pilote, le mode chiffré échoue :
il ne revient pas silencieusement à SQLite. Le mode historique sans option reste
en clair. Une base SQLite existante en clair est refusée en mode chiffré ; aucune
migration automatique n'est effectuée. Les copies existantes restent en clair.

Fournir au serveur ou à la CLI `--db` explicitement et
`--encrypted-key-fd N`, avec un descripteur hérité supérieur ou égal à 3 qui
fournit les **32 octets binaires** d'une clé aléatoire issue d'un système de
gestion de clés. Les 32 premiers octets sont consommés ; stdin est réservé au
protocole MCP. Ne pas mettre la clé dans les arguments, variables d'environnement,
dépôt, journaux ou fichiers non protégés. Le numéro du descripteur n'est pas la
clé. L'intégrateur doit vérifier que son lanceur transmet le descripteur ouvert ;
beaucoup de clients MCP ferment les descripteurs supplémentaires.

Sans `--encrypted-key-fd`, une base nouvellement créée est en clair ; ce n'est
pas une détection automatique du chiffrement du volume. Cette option ne doit
pas être omise si SQLCipher est une exigence de déploiement.

### Profil pilote strict

**Profil actuellement bloqué par sécurité.** Le serveur refuse le démarrage
`--secure-pilot`, y compris l'initialisation, tant qu'une identité d'acteur
vérifiable et un témoin indépendant authentifié ne sont pas intégrés. Les
commandes ci-dessous décrivent le mécanisme précédent d'ancrage local et ne
permettent pas actuellement de lancer le profil.
Une instance déjà en cours continue d'exécuter l'ancien code tant qu'un
administrateur ne l'arrête ou ne la redémarre pas.

Le module `memoire/witness_experimental.py` est un prototype de tests synthétiques,
non connecté au stockage ni au serveur. Il ne prouve pas l'identité de l'acteur
d'une mutation, l'indépendance du témoin, la continuité d'un journal d'audit ou
la résistance au retour arrière de son propre stockage. Il ne doit pas servir
en production, ni recevoir de données ou de clés réelles.
Les tests démontrent notamment qu'un témoin recevant une empreinte opaque ne
peut pas vérifier le prolongement du journal, et que restaurer son propre état
et ses nonces peut permettre un rejeu. Un processus témoin séparé sur la même
machine ne constitue pas un domaine de confiance indépendant.

Le second prototype `memoire/witness_chain_experimental.py` teste un événement
à champs synthétiques fixes signé par une clé d'acteur de test. Le témoin
recalcule le digest depuis l'événement signé et la tête précédente, puis stocke
l'événement et son reçu pour vérification ultérieure par les clés publiques
épinglées. Le client conserve également cette preuve après réception ; chacun
vérifie son préfixe avant un nouvel ajout. La signature prouve seulement la
possession de la clé de test, pas l'identité d'une personne ni la réalité d'une
mutation MCP. Ce code n'est pas
intégré à l'audit applicatif et ne doit pas recevoir de données ou de clés réelles.
La perte de réponse, l'idempotence, la reprise et la protection du stockage du
témoin contre sa propre restauration restent non résolues.

Une expérience distincte, `memoire/outbox_experimental.py`, explore la reprise
avec une outbox SQLite, un identifiant d'opération stable et des reçus conservés.
Elle est limitée aux opérations et clés synthétiques ; elle n'est reliée ni au
serveur MCP principal ni aux mémoires réelles. Sa mutation locale peut être
présente alors que la confirmation du témoin est encore en attente : cet état
ne doit pas être présenté comme confirmé. Les essais ne prouvent ni
l'indépendance du témoin, ni la résistance au retour arrière de ses sauvegardes,
ni l'authentification d'un acteur réel, ni la sûreté d'une reprise en production.
Dans l'adaptateur MCP de test, le statut `absent` signifie seulement qu'aucune
trace locale n'a été trouvée ; ce n'est pas une preuve d'absence chez le témoin.
L'adaptateur `memoire/mcp_outbox_experimental.py` expose uniquement deux actions
fictives. Des tests utilisent un vrai client MCP `stdio` et des processus
synthétiques distincts pour le signataire et le témoin. Le signataire de test
n'authentifie pas l'appelant MCP : sa signature ne prouve donc pas l'identité
de cet appelant. Ces processus sur un même hôte ne constituent pas une
infrastructure indépendante et ne doivent pas traiter de données réelles.

En cas de réponse perdue, le mécanisme synthétique fonctionne ainsi :

1. L'appelant conserve l'identifiant de l'opération avant son premier appel.
2. La mutation fictive, l'événement signé exact et l'état `pending` sont
   enregistrés ensemble avant l'envoi au témoin.
3. Après une panne, l'appelant consulte l'état avec cet identifiant puis
   réessaie **le même événement et le même identifiant**, jamais un nouvel ID.
4. Le témoin retourne son reçu enregistré si l'opération identique a déjà été
   validée ; une réutilisation contradictoire du même ID est refusée.
5. Le client vérifie le reçu, le conserve et marque l'opération `confirmed`
   dans une transaction. Sans reçu vérifié, le résultat reste incertain et
   aucune nouvelle mutation ne démarre dans cette expérience.

Il faut conserver les identifiants et reçus aussi longtemps que des reprises
sont possibles, et définir le traitement de leur expiration avant tout usage
réel. La solution ne rend pas les commits local et distant atomiques.

`memoire/trust_interface_experimental.py` définit séparément une interface de
gardien et un témoin **synthétiques**. L'essai lie une preuve signée à une
opération fictive et vérifie l'historique avant de comparer sa tête avec le
gardien. Après perte d'une réponse, un nouveau défi et la même opération
retrouvent le reçu conservé. Une divergence ou un gardien indisponible bloque
l'essai ; une interruption entre les deux commits exige une investigation.

Le gardien des tests est un processus à part, avec des messages IPC signés et
des clés de fixture publiques. Son état est uniquement en mémoire et son proxy
existe seulement dans les tests. La séparation sur une machine ne prouve pas
l'indépendance ; le retour simultané du témoin et du gardien est effectivement
indétectable dans ce modèle. Le délai testé ne borne pas nécessairement l'envoi
ou la réception d'un message partiel ; les défis n'ont pas d'expiration
temporelle. Cette interface n'est pas branchée au MCP principal et ne doit pas
servir de protocole de production.

La jonction expérimentale de l'outbox et de cette interface vérifie une
liaison explicite entre l'événement outbox signé complet et l'opération du
témoin : les deux formats et leurs têtes ne sont pas interchangeables. Un
adaptateur MCP synthétique distinct revérifie les deux historiques et le
gardien avant d'annoncer `confirmed_trust_verified`. Si cette vérification
échoue ou si le gardien diverge, il répond `unverified_local_confirmation`
ou `uncertain_unverified` au lieu d'une confirmation de confiance. Lorsque le
témoin trust est en avance d'une opération, le statut est `trust_ahead` : la
reprise doit réutiliser le même événement signé et le même identifiant.

Pour réactiver le pilote, il faut définir et intégrer une autorité qui
authentifie l'acteur de chaque opération, des droits et des preuves vérifiables
liées aux événements, ainsi qu'un témoin effectivement indépendant qui vérifie
le prolongement et conserve son état contre le retour arrière. Une identité
déclarée par le client ou celle du seul serveur ne prouve pas celle de l'acteur.
Les validations SQLite et témoin ne sont pas atomiques entre elles : il faut une
procédure de rapprochement et de reprise des résultats indéterminés, puis des
tests de panne avant toute réactivation.
Pour une interface de confiance réelle, l'exploitant doit notamment définir
qui enrôle et révoque les clés d'acteurs, comment une clé est rattachée à une
personne ou un service, et quel domaine indépendant conserve l'état le plus
récent du témoin. Une signature seule démontre la possession d'une clé, pas
l'identité déclarée ni l'indépendance du stockage.

La comparaison avec une référence extérieure ne suffit que sous des hypothèses
explicites : la référence doit être authentique, disponible et protégée contre
son propre retour arrière. Si le témoin et cette référence sont tous deux
restaurés au même état ancien, une simple comparaison interne ne peut pas
révéler la restauration. En cas d'état divergent, de réponse non vérifiable ou
de référence indisponible, le comportement visé est un échec fermé ; aucune
réinitialisation automatique ne doit effacer la preuve d'une divergence.

Avant son blocage, le mécanisme `--secure-pilot` exigeait un chemin de base et un projet
explicites, une clé SQLCipher fournie par descripteur hérité, un journal
transactionnel disponible et un ancrage de confiance fourni explicitement au
démarrage. Il limitait le transport à `stdio` et refusait les
options globales et destructives. Le mode historique reste inchangé. Une base
ancienne sans journal n'était pas migrée par ce profil, qui refusait également
les déclencheurs SQLite sur les tables de stockage, de métadonnées et d'audit.

#### Initialisation et redémarrage

L'initialisation est une opération administrative distincte, explicitement
activée par `--pilot-bootstrap`, pour un chemin de base encore inexistant. Elle
utilise un ancrage vide fourni explicitement, initialise le journal et s'arrête
sans servir de requêtes. L'ancrage vide du format V1 est :

```json
{"version":1,"count":0,"max_id":0,"sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}
```

Après initialisation, un administrateur doit calculer l'ancrage **non vide**
avec `audit-checkpoint`, le conserver dans le système de confiance indépendant
et fournir sa copie au lancement normal, sans `--pilot-bootstrap`. Le chemin du
dernier ancrage de confiance est fourni par `--trusted-checkpoint-file`.
L'initialisation n'est jamais une récupération automatique : une base déjà
présente ne doit pas être remplacée. En cas d'interruption ou d'échec, arrêter
et examiner l'état avec un administrateur avant toute intervention.

Exemple de séquence à adapter, après avoir placé l'ancrage vide dans un fichier
de confiance non modifiable par groupe/autres et avoir préparé la clé :

```bash
# Initialisation uniquement : ne démarre pas le serveur.
.venv/bin/python mcp_server.py --secure-pilot --pilot-bootstrap \
  --db /chemin/prive/nouvelle-base.db --project projet-client \
  --trusted-checkpoint-file /chemin/de/confiance/ancrage-vide.json \
  --encrypted-key-fd 3 3< /chemin/prive/cle-binaire

# Faire publier le résultat JSON dans le stockage indépendant par l'administrateur.
.venv/bin/python memoire.py --db /chemin/prive/nouvelle-base.db \
  --encrypted-key-fd 3 audit-checkpoint 3< /chemin/prive/cle-binaire

# Après publication et vérification de l'ancrage non vide :
.venv/bin/python mcp_server.py --secure-pilot \
  --db /chemin/prive/nouvelle-base.db --project projet-client \
  --trusted-checkpoint-file /chemin/de/confiance/dernier-ancrage.json \
  --encrypted-key-fd 3 3< /chemin/prive/cle-binaire
```

Le fichier fourni doit être régulier, non lié symboliquement sur son dernier
composant et non modifiable par groupe ou autres. Il n'est pas nécessaire que
le serveur en soit propriétaire. Ces tests de permissions ne remplacent pas
l'isolement effectif du stockage.

La vérification au démarrage ne prouve pas que le fichier fourni est le *plus
récent* : seul un système externe authentifié et protégé contre la substitution
et le retour arrière peut garantir sa provenance et sa fraîcheur. Les permissions
et contrôles locaux du fichier ne prouvent pas son indépendance ; vérifier aussi
les ACL, les répertoires, les montages, le lanceur et leurs administrateurs.
Une fois démarré, le serveur ne publie pas automatiquement de nouveaux ancrages.
Il faut définir leur fréquence et surveiller les échecs ; toute modification du
suffixe après le dernier ancrage fiable reste invisible à cet ancien ancrage.
La vérification au démarrage et les accès suivants utilisent plusieurs connexions :
un processus non coopératif capable de modifier ou remplacer la base entre ces
étapes peut contourner le contrôle. Protéger les chemins et interdire cet accès
est une condition d'exploitation, pas une garantie du programme.

Le profil ne fournit ni identité utilisateur authentifiée, ni séparation de
processus ou de comptes système, ni garantie contre une machine compromise.
Il ne configure pas automatiquement de coffre de clés ou d'ancrage externe.
Déployer un compte et une base distincts par client et protéger toute la chaîne
avant tout essai avec des données sensibles. Le lanceur et le système
d'exploitation doivent authentifier les utilisateurs, appliquer leurs droits
et empêcher qu'un autre acteur accède au processus, à la clé ou à la base ;
les champs `project` et `source` ne prouvent pas l'identité de l'acteur.

L'administrateur doit définir génération, distribution, sauvegarde, rotation et
révocation des clés. Leur perte peut rendre la base et ses sauvegardes
irrécupérables. La clé est présente en mémoire pendant l'exécution ; Python ne
garantit pas son effacement. Les dumps mémoire, swaps, sauvegardes de clés,
fichiers temporaires externes et sorties des clients doivent aussi être protégés.
Ne pas traiter cette fonctionnalité comme une certification de sécurité.

## Journal transactionnel des nouvelles bases

Les nouvelles bases créées par cette version comportent un journal local des
mutations applicatives. Les opérations du stockage appelées par MCP ou par la
CLI écrivent leur événement dans la même transaction SQLite que la mutation :
si l'événement ne peut pas être écrit, la mutation est annulée. Les événements
ne contiennent ni contenu des mémoires ni requête. Ils constituent néanmoins
des métadonnées sensibles : identifiant numérique, date, type d'opération et
portée notamment. Protéger la base et ses sauvegardes.

La commande administrative `memoire.py --db CHEMIN audit --limit 50` affiche au
maximum 1 000 événements récents. Elle exige une base existante explicitement
désignée et n'est pas exposée comme outil MCP. Pour une base chiffrée, fournir
également `--encrypted-key-fd`. Cette commande ouvre SQLite en mode lecture seule,
sans initialiser le schéma ; SQLite peut néanmoins nécessiter des fichiers
auxiliaires WAL/SHM selon l'état de la base et son environnement.

Les bases antérieures ne sont **pas migrées** automatiquement et peuvent ne pas
avoir ce journal. Une migration éventuelle exige une demande distincte, une
sauvegarde cohérente et un plan de restauration. `VACUUM`/checkpoint ne peuvent
pas être intégrés à une transaction SQLite ordinaire. Les accès directs à la base,
les anciennes versions du logiciel, les lectures qui ne changent pas le compteur
d'utilisation et les refus non mutateurs ne sont pas couverts par ce journal.
Une ouverture `get` qui incrémente ce compteur y est enregistrée.

La création est coordonnée entre processus coopérants sur POSIX. Une base
préexistante vide ou ne contenant pas les tables essentielles est refusée,
plutôt que réinitialisée silencieusement comme une ancienne base. Une base
reconnue comme auditée refuse les mutations si le marqueur ou la table manque.

Ce journal n'est pas infalsifiable : toute personne capable de modifier la base
peut modifier les événements, les supprimer ou restaurer une ancienne copie,
éventuellement avec son marqueur. Il ne prouve pas l'identité de l'auteur et ne
remplace pas un système indépendant protégé, authentifié et surveillé.

### Ancrage externe du journal transactionnel

Un administrateur peut calculer un engagement JSON compact sur le préfixe actuel :

```bash
.venv/bin/python memoire.py --db /chemin/prive/base.db audit-checkpoint
```

Transmettre et conserver cet engagement dans un système **indépendant et de
confiance**, protégé contre la modification et le retour à une ancienne version.
Pour une base SQLCipher, fournir aussi `--encrypted-key-fd` avant la sous-commande.
Comparer ensuite le journal à une copie fiable de cet engagement :

```bash
.venv/bin/python memoire.py --db /chemin/prive/base.db audit-verify /chemin/autorise/ancrage.json
```

Une vérification valide autorise l'ajout d'événements après le point ancré ; elle
détecte une modification ou suppression dans le préfixe ancré. Le résultat
invalide est signalé par le code de sortie 1. La confiance dépend de la copie
extérieure : un ancrage conservé uniquement à côté d'une base modifiable par le
même acteur ne protège pas contre cet acteur. Vérifier le dernier ancrage connu
avant d'en émettre un nouveau, protéger son transport et surveiller les échecs.
Un ancrage pris sur un journal vide ne couvre aucun événement et ne détecte
aucune troncature ultérieure.
La perte ou la substitution du dernier ancrage, les altérations après son point
de coupure, les écritures directes des autres tables, les accès non journalisés et
les identités ne sont pas détectés. Ce mécanisme ne remplace ni un journal
indépendant authentifié ni une supervision continue.

## Journal des appels MCP facultatif

`--audit-log CHEMIN` active un journal JSONL local pour les appels `memory_*`.
Il consigne date UTC, nom d'opération, phase et identifiant aléatoire de requête,
sans arguments, contenu ni erreur détaillée. Le fichier doit être distinct de la
base et de ses annexes, régulier, non lié symboliquement, détenu par l'utilisateur
effectif et de mode `0600`. Les événements sont sérialisés entre processus et
synchronisés sur disque. Un échec avant l'événement de tentative bloque l'appel.
Les demandes d'oubli définitif et de compactage ont des noms d'opération distincts.

Ce journal **n'est ni infalsifiable ni transactionnel avec SQLite** : une panne
après une mutation peut laisser une tentative sans résultat, et le propriétaire
du fichier peut le modifier ou le supprimer. Les requêtes rejetées avant
traitement, les accès directs à la base et les opérations CLI ne sont pas tracés.
Si l'écriture du résultat final échoue, l'appel signale un résultat incertain :
la mutation peut avoir été validée. Examiner le journal transactionnel et l'état
de la base avant toute nouvelle tentative.
Il n'établit pas l'identité de l'utilisateur. Un résultat `success` indique que
l'appel s'est terminé sans erreur, pas nécessairement qu'une entrée a été trouvée.
Pour une traçabilité opposable, acheminer les événements vers un dispositif
indépendant protégé, avec authentification, surveillance, rétention et contrôles
de complétude définis par l'organisation. Le journal contient des métadonnées :
le stocker aussi sur un support chiffré, avec contrôle d'accès et rétention.

## Sauvegarde SQLite cohérente

Les instructions suivantes sont une procédure administrative, **pas une
opération exécutée par le serveur**. Avant toute intervention, identifier
explicitement la base effective et une destination autorisée, privée, chiffrée
et distincte de la base active. Vérifier les droits et l'espace disponible. Ne
jamais remplacer une sauvegarde existante sans autorisation. Ne pas copier
uniquement le fichier `.db` pendant l'activité : les données récentes peuvent
être dans le WAL. Ne pas supprimer les fichiers `-wal` ou `-shm`.

Pour une base **SQLite en clair**, la méthode recommandée est l'API SQLite
`Connection.backup`, qui prend en compte
les transactions et le WAL. Exemple à adapter par un administrateur : fournir
les chemins absolus **sans données sensibles dans les arguments ou journaux**,
créer préalablement un répertoire de sauvegarde privé et utiliser un nom
inexistant. L'ouverture exclusive évite d'écraser un fichier existant :

```python
import os
import sqlite3
from contextlib import closing
from pathlib import Path

source = Path("/chemin/autorise/base-active.db").resolve(strict=True)
destination = Path("/chemin/autorise/sauvegarde-nouvelle.db")
fd = os.open(destination, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
os.close(fd)
try:
    with closing(sqlite3.connect(source.as_uri() + "?mode=ro", uri=True)) as src:
        with closing(sqlite3.connect(destination)) as dst:
            src.backup(dst)
            result = dst.execute("PRAGMA integrity_check").fetchone()[0]
            if result != "ok":
                raise RuntimeError("Échec du contrôle d'intégrité")
except Exception:
    # La sauvegarde incomplète reste à examiner/supprimer de façon sécurisée.
    raise
```

Le résultat `ok` contrôle l'intégrité SQLite, pas l'exhaustivité fonctionnelle.
Documenter la date, le périmètre et la conservation sans enregistrer le contenu.
Tester la restauration **sur une copie isolée**, avec des contrôles fonctionnels
adaptés et sans jamais écraser la base active. Chiffrer et protéger aussi les
copies de test, puis les éliminer selon la politique du client.

Pour une base SQLCipher, **ne pas utiliser l'exemple SQLite ci-dessus**. Employer
le même pilote SQLCipher pour la source et la destination, initialiser les deux
connexions avec leurs clés avant tout accès, créer la destination exclusivement
avec des permissions privées, puis utiliser `backup`. Une destination non
configurée peut produire une copie en clair. La suite teste une sauvegarde
chiffrée avec une destination initialisée par clé ; la procédure d'exploitation,
les clés et la restauration doivent être validées sur une copie isolée.

## Avant données réelles

Réaliser des tests adversariaux synthétiques, une revue indépendante des accès,
une analyse de risques, une validation juridique et contractuelle, ainsi qu'un
exercice de sauvegarde/restauration. Les tests du dépôt ne constituent ni un
audit complet ni une certification. Un pilote sensible ne doit pas démarrer
avant validation explicite des responsables concernés.
