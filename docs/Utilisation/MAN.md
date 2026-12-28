# Manuel Vaultaire — Documentation Wiki

Ce document est rédigé pour alimenter un **wiki** : il regroupe les commandes d’administration, les **commandes DNS** et la **configuration LDAP** de manière claire et structurée.

---

## Table des matières

1. [Présentation](#1-présentation)
2. [Configuration serveur (YAML)](#2-configuration-serveur-yaml)
3. [Configuration LDAP](#3-configuration-ldap)
4. [Commandes principales](#4-commandes-principales)
5. [create — Création](#5-create--création)
   - [5.0 Modèle des permissions (user)](#50-modèle-des-permissions-user)
   - [5.6 GPO](#56-gpo) — modèle déclaratif, restrictions, définitions
6. [status — État des sessions](#6-status--état-des-sessions)
7. [clear — Nettoyage des sessions](#7-clear--nettoyage-des-sessions)
8. [get — Consultation](#8-get--consultation)
9. [add — Ajout](#9-add--ajout)
10. [remove — Retrait](#10-remove--retrait)
11. [delete — Suppression](#11-delete--suppression)
12. [update — Mise à jour](#12-update--mise-à-jour)
    - [12.3 Mise à jour des actions d'une permission utilisateur (-pu)](#123-mise-à-jour-des-actions-dune-permission-utilisateur--pu)
13. [eyes — Arborescence LDAP](#13-eyes--arborescence-ldap)
14. [Commandes DNS](#14-commandes-dns)
15. [Référence rapide](#15-référence-rapide)
16. [certificate — Certificats TLS](#16-certificate--certificats-tls)
17. [kill — Verrouillage d'urgence](#17-kill--verrouillage-durgence)
18. [mfa — Second facteur et mots de passe](#18-mfa--second-facteur-et-mots-de-passe)
19. [enroll — Clés d'enrôlement](#19-enroll--clés-denrôlement)
20. [gpo — Application et conformité](#20-gpo--application-et-conformité)
21. [cluster — Nœuds du parc](#21-cluster--nœuds-du-parc)
22. [settings — Durées d'exploitation](#22-settings--durées-dexploitation)
23. [version — Version du core](#23-version--version-du-core)
24. [logs — Journal commun des cores](#24-logs--journal-commun-des-cores)
25. [agent — Version attendue des agents](#25-agent--version-attendue-des-agents)

---

## 1. Présentation

Vaultaire est un contrôleur de domaine / annuaire centralisé. Les administrateurs utilisent :

- **vaultaire** (CLI sur le serveur, via socket) pour les commandes ci-dessous.
- **vaultaire_ctl** (vlt) pour les mêmes commandes à distance via l’API (voir [vaultairectl.md](./vaultairectl.md)).
- L’**interface web** (/admin) pour la gestion des utilisateurs, groupes, permissions (utilisateur et client), clients, GPO et DNS.

Le **détail d'un groupe** (`/admin/groups?group=<nom>`) rassemble tout ce qui est
attaché au groupe : membres, clients, permissions utilisateur, permissions
client et GPO — chacun avec son ajout et son retrait, et un lien vers la fiche
de l'élément.

Les entités gérées : **Utilisateurs**, **Groupes**, **Permissions** (user et client), **Clients** (machines), **GPO**, **Zones DNS**.

---

## 2. Configuration serveur (YAML)

Fichier typique : `serveur_conf.yaml` (ou équivalent en déploiement).

### 2.1 Extrait commenté

```yaml
serveurlistenport: "6666"

file-path:
  socketpath: "/opt/vaultaire/vaultaire.sock"
  # Les chemins de clés (privatekeypath, publickeypath, privatekeyforlogintoclient, publickeyforlogintoclient)
  # ne sont plus nécessaires - toutes les clés et certificats sont maintenant stockés en base de données
  # ... autres chemins (clientconfpath, logpath, etc.)
  #
  # servercheckonlinetimer a QUITTÉ ce fichier : les durées d'exploitation
  # vivent en base — voir §22. Une ligne laissée ici produit un avertissement
  # au démarrage plutôt que d'être ignorée en silence.

ldap:
  ldap_enable: true    # LDAP (port 389)
  ldaps_enable: true   # LDAPS (port 636)
  ldap_port: 389
  ldaps_port: 636

dns:
  dns_enable: true     # Active le serveur DNS intégré

database:
  username: root
  password: root
  ip_database: "vaultaire-db"
  port_database: "3306"
  databaseName: "vaultaire"

website:
  website_enable: true
  website_port: 443

api:
  api_enable: true
  api_port: 6643
  limite_rafale: 100       # débit par source, voir vaultairectl.md § Refus et freinage
  limite_par_seconde: 20

administrateur:
  enable: true
  username: admin
  password: CHANGEZ_MOI
  public_key: "ssh-rsa ..."
```

> ⚠️ **La configuration livrée ne fonctionne pas, et c'est voulu.** Le core
> **refuse de démarrer** tant que `administrateur.password` vaut `CHANGEZ_MOI`
> ou l'une des valeurs de démonstration publiées. Posez-y un vrai mot de passe,
> ou la variable `VAULTAIRE_ADMIN_PASSWORD`.
>
> Il doit aussi tenir la règle de robustesse (12 caractères par défaut, voir
> `mfa policy`), et il est **provisoire** : le portail en demandera un autre à la
> première connexion.
>
> `administrateur` et non `administreur` : l'ancienne orthographe n'a jamais été
> lue, et toute la section était ignorée en silence. Le core refuse maintenant de
> démarrer dessus, en la nommant.

**Le portail se protège lui-même** *(2.2, TO-DO 103)*. Chaque formulaire porte
un jeton anti-CSRF, et chaque réponse ces en-têtes : `Content-Security-Policy`
(aucun script en ligne), `X-Frame-Options: DENY`, `X-Content-Type-Options`,
`Referrer-Policy`, `Strict-Transport-Security`. Deux conséquences :

- derrière un **reverse proxy**, laissez passer ces en-têtes tels quels ; un
  proxy qui pose sa propre CSP plus large affaiblit celle du portail ;
- une page restée ouverte après un **changement de mot de passe** ou une
  reconnexion refuse son prochain envoi (« jeton de formulaire absent ou
  expiré ») : rechargez-la.

**À ne pas oublier** : `debug: false` en production, et aucun sous-système réglé
dans `debug.detail` — les lignes DEBUG portent
les DN des binds LDAP, les identifiants de groupe des décisions de permission et
le détail des vérifications de signature ; aucun secret, mais la cartographie
complète de l'annuaire et des droits.

---

## 3. Configuration LDAP

### 3.1 Côté serveur Vaultaire

- Activer LDAP/LDAPS et les ports dans `serveur_conf.yaml` (voir [§2](#2-configuration-serveur-yaml)).
- Créer un **compte dédié** pour l’application qui fera les requêtes LDAP (ex. `proxmox_ldap_account`).
- Définir le **domaine (base DN)** en fonction de l’arborescence des groupes (`vaultaire eyes -g`).  
  Exemple : pour `it.company.com` → base DN `dc=it,dc=company,dc=com`.

### 3.2 Syntaxe du DN

Toujours séparer chaque niveau avec `dc=` :

- Zone `company.com` → `dc=company,dc=com`
- Sous-domaine `it.company.com` → `dc=it,dc=company,dc=com`
- Sous-domaine `infra.it.company.com` → `dc=infra,dc=it,dc=company,dc=com`

### 3.3 Exemple de configuration client (Keycloak)

| Champ                | Valeur type |
|----------------------|-------------|
| **Connection URL**   | `ldap://<ip_ou_fqdn>` ou `ldaps://...` si TLS |
| **Bind DN**          | `cn=proxmox_ldap_account,dc=company,dc=com` |
| **Bind Credentials** | Mot de passe du compte |

**Utilisateurs (Users DN)** :

| Champ                       | Valeur |
|-----------------------------|--------|
| Users DN                    | `dc=it,dc=company,dc=com` |
| Username LDAP attribute     | `uid` |
| RDN / UUID LDAP attribute   | `uid` |
| User object classes         | `inetOrgPerson`, `organizationalPerson`, `person`, `user` |
| Search scope                | `Subtree` — `One Level` ne remonte plus les sous-domaines (point 127) |
| Group member attribute      | `member` |

> ⚠️ **`posixaccount` a été retiré de cette liste** (point 123). Le serveur ne
> l'annonce plus, parce qu'il ne servait aucun attribut POSIX. Keycloak compose
> ces classes en conjonction : **une instance encore configurée avec
> `posixaccount` ne trouvera plus aucun utilisateur**, et une synchronisation
> peut alors supprimer les comptes. Retirez-le de la configuration Keycloak
> **avant** de mettre le core à jour.

**Groupes (Group Mapping)** :

| Champ                      | Valeur |
|----------------------------|--------|
| LDAP Groups DN             | `dc=it,dc=company,dc=com` |
| Group Name LDAP Attribute   | `cn` |
| Group Object Classes       | `groupOfNames` |
| Membership LDAP Attribute  | `member` |
| Membership Attribute Type  | UID |
| Preserve Group Inheritance | OFF |

**Important** : activer la **RFC 2307** quand c’est possible pour que les utilisateurs soient correctement liés aux groupes.

Pour plus de détails et d’exemples : [vaultaireLDAP.md](./vaultaireLDAP.md).

---

## 4. Commandes principales

| Commande | Description |
|----------|-------------|
| `create` | Créer utilisateur, groupe, permission, client, GPO (`-gpo <nom> --scope <machine\|user>`) |
| `status` | Sessions (utilisateurs connectés, clients) |
| `clear`  | Nettoyer les sessions expirées |
| `get`    | Lister / détail utilisateurs, groupes, clients, permissions, GPO |
| `add`    | Ajouter user à un groupe, client à un groupe, permission à un groupe, GPO à un groupe |
| `remove` | Retirer user d’un groupe, client d’un groupe, permission (user/client) d’un groupe, GPO d’un groupe |
| `delete` | Supprimer une entité (user, groupe, permission, client, GPO) |
| `update` | Renommer user, modifier actions d'une permission user (-pu, RBAC / legacy), debug |
| `eyes`   | Arborescence des groupes (forêt LDAP) |
| `dns`    | Gestion DNS (zones, enregistrements, PTR) — voir [§14](#14-commandes-dns) |
| `certificate` | Certificats TLS du serveur : LDAPS, portail web, API — voir [§16](#16-certificate--certificats-tls) |
| `kill`   | Verrouillage d’urgence d’un compte — voir [§17](#17-kill--verrouillage-durgence) |
| `mfa`    | Second facteur et politique d’expiration des mots de passe — voir [§18](#18-mfa--second-facteur-et-mots-de-passe) |
| `enroll` | Clés d’enrôlement des clients **service** — voir [§19](#19-enroll--clés-denrôlement) |
| `gpo`    | État d’application et de conformité des GPO du parc — voir [§20](#20-gpo--application-et-conformité) |
| `version` | Version de ce core — voir [§23](#23-version--version-du-core) |
| `cluster`| Nœuds enregistrés et délai de purge — voir [§21](#21-cluster--nœuds-du-parc) |
| `settings`| Durées d'exploitation du serveur — voir [§22](#22-settings--durées-dexploitation) |
| `logs`   | Journal commun des cores, filtré et paginé — voir [§24](#24-logs--journal-commun-des-cores) |
| `agent`  | Version déclarée et version attendue des agents — voir [§25](#25-agent--version-attendue-des-agents) |
| `help`   | Liste les commandes. Chaque commande accepte `-h`. |

> Chaque commande répond à `-h` avec sa syntaxe à jour. En cas de désaccord entre ce manuel et `vlt <commande> -h`, **c’est l’aide qui fait foi** : elle vit dans le même fichier que le code qui l’applique.

---

## 5. create — Création

### 5.0 Modèle des permissions (user)

Les **permissions utilisateur** contrôlent l’accès aux ressources (SSO, API, LDAP, etc.). Chaque permission possède un ensemble d’**actions** configurables par domaine :

- **Valeur par action** : `nil` (aucun droit), `all` (tous les domaines), `deny` (refus explicite), ou une liste de domaines avec ou sans propagation.

**`nil` et `deny` ne disent pas la même chose** *(2.2, TO-DO 104)*. Un compte
reçoit les droits de **tous** ses groupes :

| Valeur sur un groupe | Si un autre groupe du compte accorde |
|---|---|
| `nil` | **accordé** : `nil` n'accorde rien, il ne retire rien non plus. C'est la valeur de toute action jamais réglée. |
| `deny` | **refusé**, sur tous les domaines, même face à `all`. |

Deux règles encadrent `deny` :

- **Le groupe protégé (`vaultaire`) n'y est jamais soumis.** Sans cela, un
  `deny` sur `write:update:permission` porté par tous les administrateurs ne
  pourrait plus être levé par personne.
- **Poser ou lever un `deny` exige le droit global** (`write:update:permission`
  à `all`). Un refus franchit les domaines — il retire aussi ce qu'un autre
  groupe accorde ailleurs —, il ne relève donc pas d'un délégué.

Le refus est journalisé en `WARNING` avec le groupe qui le pose :
`refus explicite (deny) posé par le groupe N`.
- **Format des domaines** : `(1:domaine.fr)(0:sous.domaine.fr)` — `1:` = avec propagation (sous-domaines inclus), `0:` = sans propagation.

**Actions disponibles** :

| Type | Actions |
|------|--------|
| **Legacy** | `none`, `web_admin`, `auth`, `compare`, `search` |
| **RBAC** | Format `catégorie:action:objet` — ex. `read:get:user`, `write:create:group` |
| **Spécial** | `read:log`, `read:dns`, `write:dns`, `write:mfa`, `write:killswitch`, `read:enrollment`, `read:cluster`, `write:cluster`, `write:relay`, `read:certificate`, `write:certificate`, `write:server` |

**Objets RBAC** : `user`, `group`, `client`, `permission`, `gpo`.  
**Lecture** : `read:get:<objet>`, `read:status:<objet>`.  
**Écriture** : `write:create:<objet>`, `write:delete:<objet>`, `write:update:<objet>`, `write:add:<objet>`.

La configuration se fait via `update -pu` (voir [§12.3](#123-mise-à-jour-des-actions-dune-permission-utilisateur--pu)) ou l’interface web **Admin → Permissions**.

#### Ce qu'un droit sur un domaine précis vous donne

```bash
update -pu lecture read:get:user -a 1 paris.fr   # paris.fr et ses sous-domaines
update -pu lecture read:get:user -a 0 paris.fr   # paris.fr seul
get -u                                            # les utilisateurs de paris.fr
```

| Vous voulez | Il vous faut |
|---|---|
| **lister** des entités | le droit sur **un domaine quelconque** — la liste est réduite à votre périmètre |
| **consulter** une entité | le droit sur **un** de ses domaines |
| **modifier** une entité | le droit sur **tous** ses domaines |

Certains droits ne se délèguent **pas** par domaine et s'accordent avec `all` ou
pas du tout : `web_admin`, `read:log`, `read:dns`, `write:dns`,
`read:enrollment`, `read:cluster`, `write:cluster`, `write:relay`,
`read:certificate`, `write:certificate`, `write:server`.

> 📘 **Détail, exemples et raisons** : [`Group-Permission.md`](./Group-Permission.md).
> **Quel droit pour quelle opération** : [`Actions_et_Permissions.md`](./Actions_et_Permissions.md).

### 5.1 Permission utilisateur

```bash
create -p <nom_permission> <oui|non> [--desc "texte"]
```

Le second argument accorde ou non l’accès à l’**administration web**.

> ⚠️ La syntaxe documentée ici jusqu’à la version 2.1 — `create -p -u "nom" <description>` — n’a jamais existé : `-u` était pris pour le nom de la permission. De même, `<yes|not>` n’est pas accepté : `not` n’a jamais figuré parmi les valeurs booléennes reconnues.

**Valeurs booléennes acceptées**, partout dans `vlt` : `oui|non`, `yes|no`, `true|false`, `on|off`, `1|0`.

Une permission naît **sans aucun droit RBAC** : elle n’autorise rien tant qu’elle n’est pas réglée.

```bash
create -p lecture non --desc "Consultation de l'annuaire"
update -pu lecture read:get:user all      # lui donner un droit
get -p -u lecture                          # vérifier
add -gu IT_Group -p lecture                # la rattacher à un groupe
```

### 5.2 Permission client

```bash
create -pc <nom_permission> <oui|non>
```

Le second argument accorde l’administration aux **machines** du groupe qui portera la permission — ce n’est pas le même privilège que le `web_admin` de `-p`.

```bash
create -pc postes-admin oui
get -p -c postes-admin
add -gc IT_Group -p postes-admin
```

### 5.3 Groupe

```bash
create -g "nom_du_groupe" "domain_name"
```

Exemple : `create -g "IT_Group" "it.company.com"`

- Le domaine est écrit en **minuscules**, avec au moins deux labels
  (`acme.lan`, pas `lan`) ; il est normalisé à la création.
- Les **domaines parents manquants** sont créés avec le groupe, jusqu’au domaine
  principal (les deux derniers labels) : `create -g Web web.cloud.acme.lan`
  crée aussi, s’ils n’existent pas, les groupes `acme.lan` et `cloud.acme.lan`,
  sans membre ni permission. La réponse les nomme.
- Le **dernier** groupe d’un domaine qui a des sous-domaines ne se supprime pas
  (`delete -g`) : le domaine disparaîtrait sous ses enfants.

> Le domaine principal d’un groupe est aussi le seul sous lequel ses membres se
> **connectent** aux machines : un membre de `web.cloud.acme.lan` se connecte
> comme `compte@acme.lan`. Voir [Lexique — domaine principal](./Lexique.md).

### 5.4 Utilisateur

```bash
create -u <identifiant> <domaine> <motdepasse> <JJ/MM/AAAA> [prénom] [nom] [--permanent] [-g <groupe>] [--email <adresse>]
```

Sans prénom ni nom, ils se déduisent d'un identifiant `prénom.nom`. Sans
`--email`, l'adresse est `identifiant@domaine`.

Le mot de passe passe la politique de robustesse : **12 caractères** au moins
par défaut, et ni le nom du compte, ni un libellé de son domaine, ni
« vaultaire », ni un grand classique (« password », « azerty »…). Il est
**provisoire** : valable 24 h, à changer par son titulaire sur le portail.

**`--permanent`** crée un mot de passe **définitif** : c'est celui d'un **compte
de service** — le compte avec lequel Keycloak, GitLab ou une sonde se lient à
l'annuaire. Provisoire, il cesserait de fonctionner le lendemain, et personne ne
viendrait le changer sur le portail. L'option se place n'importe où après
`-u` ; c'est une dérogation, et le journal la porte en `SECURITY`, avec
l'administrateur qui l'a faite (`logs --level WARNING`). Sur le portail : la
liste **Nature du mot de passe** du formulaire de création, sur **Provisoire**
par défaut.

Exemples :

```bash
create -u alice company.com 'Galet-Hibou-Sapin-24' 06/02/1992
create -u bob.lenon company.com 'Brume-Violon-Canal-73' 09/12/1988 Bob Lenon
create -u svc_gitlab company.com 'Rivet-Cobalt-Phare-57' 01/01/2000 --permanent
create -u carla.martin users.admin.local 'Sable-Lynx-Fjord-38' 03/04/1991 -g admin-users
create -u emma.roux company.com 'Ardoise-Merle-Canot-36' 08/09/1993 --email emma.roux@acme.fr
```

**`--email <adresse>`** *(2.3.3)* choisit l'adresse du compte, au lieu de
`identifiant@domaine`. Une adresse nue (`nom@domaine`), rangée en minuscules,
et qui n'appartient à aucun autre compte — sinon rien n'est créé. Elle se change
ensuite par `update -u … --email` (§ 12.1). Sur le portail : le champ
**Adresse e-mail** du formulaire de création.

**`-g <groupe>`** *(2.3.2)* crée le compte **dans** ce groupe, en un seul geste.
C'est ce qui permet à un administrateur **délégué** de créer des comptes : sans
groupe, il faut `write:create:user` global (un compte sans groupe n'a pas de
domaine) ; avec `-g`, il suffit de `write:create:user` et `write:add:user` sur
les domaines du groupe **et** sur le domaine du compte. Un délégué de
`users.admin.local` crée donc `…@users.admin.local` dans ses groupes, et rien
d'autre. Groupe inconnu : rien n'est créé. Rattachement en échec : la création
est annulée. Sur le portail : le champ **Groupe** du formulaire de création.

### 5.5 Client

```bash
create -c <oui|non>
# Option : intégration automatique
create -c <oui|non> -join <hôte[:port]> <Username>
# Option : archive d'installation, à emporter sur le poste
create -c <oui|non> --os <linux|windows> --export <fichier.zip>
# Pour une machine déjà créée
create -export <computeur_id> <fichier.zip> --os <linux|windows>
```

#### L'archive d'installation

`--export` écrit un zip portant **tout** ce dont l'agent a besoin :
`client_software.yaml`, `private_key.pem`, `core_key_fingerprint`,
`client_conf.json`, et sous Linux seulement `gpo_signing_key.pem` et
`pkg_signing_key.pem` (la clé des paquets d'agent, TO-DO 113 — voir
[`Releases.md`](../exploitation/Releases.md)) — l'agent Windows ignore les
trames de politique, et sa mise à jour est un lot à part. Un `LISEZ-MOI.txt` dit ce que l'archive
contient, et nomme ce qui manque si le core n'a pas su le produire.

Le fichier est écrit en **0600**, et il contient la **clé privée de la machine** :
il vaut son identité sur le parc.

`--os` ne décrit que l'archive — quels fichiers y mettre. Il ne renseigne pas la
colonne « OS » de l'inventaire, que l'agent déclare lui-même une fois qu'il
parle : elle doit dire ce qui tourne, pas ce qu'on a demandé.

Les trois fichiers d'accompagnement étaient jusqu'ici produits **uniquement** par
`-join`. Une machine créée autrement naissait donc sans empreinte du core, sans
liste de cores et sans clé de signature — sans que rien ne le dise. Ils sont
maintenant composés à chaque export, à partir de l'état courant du cluster.

Un **client service** ne s'exporte pas : la commande le refuse en nommant son
type. Sa paire naît sur son propre hôte à l'enrôlement, et sa clé privée ne doit
exister nulle part ailleurs.

Depuis le **portail**, page *Clients* : le système se choisit à la création, et le
bouton « Identité » de la liste produit l'archive d'une machine existante. Le lien
de téléchargement ne sert **qu'une fois** et expire en cinq minutes ; chaque
téléchargement laisse une ligne `SECURITY` au journal, avec qui a pris quoi.

Le paramètre `<oui|non>` indique si l'agent tourne sur un serveur membre. Ce
n'est pas un type : c'est le même binaire, qui émet les mêmes trames et ouvre
seulement un tunnel machine en plus.

> ⚠️ Ce manuel écrivait `<yes|not>`. `not` **n'est pas accepté** — les valeurs booléennes reconnues sont `oui|non`, `yes|no`, `true|false`, `on|off`, `1|0`.

Le port de `-join` est facultatif et vaut 22. Une adresse IPv6 suivie d'un port s'écrit entre crochets.

**Distributions installées par `-join`** *(TO-DO 71)* : Rocky Linux (`rocky.sh`),
**Debian et Ubuntu** (`debian.sh`, depuis la 2.3). La distribution est lue sur
la ligne `ID=` de `/etc/os-release` ; toute autre est refusée en la nommant —
une distribution « voisine » ne reçoit pas le script d'une autre, il touche à
PAM. Sur Debian et Ubuntu, `openssh-server` doit être installé, les piles PAM de
la distribution sont **gardées** (une ligne y est insérée, l'original copié sous
`.avant-vaultaire`). Sur Rocky, les piles sont réécrites, mais les originales
sont copiées sous `.avant-vaultaire` *(2.3)*. Les deux scripts s'arrêtent **avant**
de toucher à NSS, SSH et PAM si les modules envoyés ne se chargent pas sur le
poste, et remettent `sshd_config` si `sshd -t` le refuse. Le core envoie un jeu
de modules par famille (`rocky/`, `debian/`), compilé sur sa plus ancienne
version prise en charge *(TO-DO 173)*. Chaque fichier de configuration qu'ils
écrivent porte un marqueur `# vaultaire-conf v<N>` : l'agent le tient ensuite à
jour avec **sa** version (voir `agent`, colonne CONFIGURATION) *(TO-DO 117)*.

**Le type de client n'est plus demandé.** Cette commande ne peut créer qu'un
**agent** — un programme installé sur une machine du parc, dont le core génère la
paire de clés et produit la configuration.

Un **client service** — interface web, proxy, extension — ne se crée pas ici. Il
s'enrôle lui-même en présentant une clé d'enrôlement, et génère sa paire sur son
propre hôte pour que sa clé privée ne voyage jamais :

```bash
enroll create --type vaultaire_web --uses 1 --expires 30m
enroll types      # le catalogue des types connus
```

Voir `enroll -h` et `docs/Developement/Architecture_Services.md`.

### 5.6 GPO

```bash
create -gpo <nom_gpo> --scope <machine|user> [--desc "description"]
```

Exemple : `create -gpo durcissement_ssh --scope machine --desc "Baseline SSH du domaine"`

Une GPO ne contient **jamais** de commande ni de script : elle est une liste de
**modules** choisis dans un catalogue figé côté serveur, chacun paramétré par les
seuls champs de son schéma. Les options `--cmd`, `--ubuntu`, `--debian` et
`--rocky` de l'ancien modèle n'existent plus.

Le **scope** est définitif et détermine deux choses :

| Scope | Quand elle s'applique | Modules disponibles |
|-------|-----------------------|---------------------|
| `machine` | Au démarrage du client puis par rafraîchissement périodique, indépendamment de l'utilisateur connecté | Tous, y compris ceux touchant aux privilèges (SSH serveur, sudo, sysctl, paquets, services) |
| `user` | Après une authentification réussie, pour l'utilisateur authentifié | Uniquement les modules sans effet sur les privilèges (environnement, tâches planifiées user, fichiers sous le home) |

Cette séparation est le garde-fou anti-élévation de privilège : les modules
`machine` sont refusés dans une GPO `user` côté serveur **et** côté agent, même
si la politique est signée par le serveur central.

L'ajout et l'édition des modules se font depuis l'interface web
**Admin → GPO**, où les formulaires sont générés depuis le catalogue.

#### Restrictions et besoins custom

Ce que les modules acceptent comme valeurs n'est pas figé dans le code : les
listes vivent en base et s'éditent dans **Admin → GPO → Restrictions**, page
réservée aux membres du groupe superadmin `vaultaire`. Chaque modification est
journalisée en `SECURITY` avec son auteur.

Chaque champ à domaine dynamique a un **mode** :

| Mode | Comportement | Quand l'utiliser |
|------|--------------|------------------|
| `list` | Seules les valeurs énumérées passent | Cas normal : on déclare explicitement `mon-monitoring.service` ou un paquet interne |
| `pattern` | Toute valeur conforme à une expression régulière passe | Familles de valeurs : `^[a-z0-9@._-]+\.(service\|socket\|timer)$` |
| `free` | Aucune contrainte de domaine | Champ totalement ouvert |

Le **motif d'exclusion** (`deny_pattern`) est prioritaire dans les trois modes :
c'est ce qui permet d'ouvrir largement un champ tout en gardant des refus fermes
(ex. mode motif sur les unités systemd, mais exclusion de `^(sshd|systemd-)`).

Sont également éditables : les emplacements de fichiers autorisés et refusés (par
scope), et les variables d'environnement interdites.

**Où vivent ces valeurs.** Uniquement en base, dans `gpo_restriction`,
`gpo_field_rule` et `gpo_value_definition`. Aucune liste n'existe en dur dans le
code Go. Le socle initial est un script SQL embarqué dans le binaire
(`core/database/db_gpo/seed/gpo_seed.sql`), exécuté **une seule fois** : au
premier démarrage, quand les tables n'existent pas encore. Deux conséquences
pratiques :

- une valeur supprimée depuis l'interface ne réapparaît **jamais** au
  redémarrage — il n'y a rien pour la réécrire ;
- pour revenir au socle initial, il faut le demander explicitement via le bouton
  **Réinitialiser** (purge puis rejeu du script, réservé au groupe superadmin et
  journalisé).

Seule exception : les *règles de champ* (le mode et les motifs) sont vérifiées à
chaque démarrage et créées si absentes. Une règle n'est pas une valeur, c'est la
définition de la façon dont le champ se valide ; un champ ajouté au catalogue
sans règle refuserait tout sur les bases existantes. Les règles déjà présentes,
même modifiées, ne sont jamais écrasées.

**Si la base ne répond pas.** La lecture des restrictions est *fail-closed* :
aucune valeur n'est considérée comme autorisée, donc aucune GPO ne valide ni ne
s'applique, et un bandeau l'indique dans l'interface. Il n'y a volontairement
aucun repli sur un socle interne — un repli rétablirait le temps de la panne des
valeurs que vous auriez retirées.

**Champs à contenu (définitions).** Certains champs ne se contentent pas d'un
nom. Un *jeu de commandes sudo* porte un nom — utilisé comme valeur dans la GPO —
et la liste réelle des commandes qu'il autorise, qui est ce que l'agent rend dans
le fichier `/etc/sudoers.d/` généré. Créer un jeu custom se fait entièrement
depuis l'interface, sans code côté agent :

```
Nom      : monitoring_ops
Contenu  : /usr/bin/systemctl restart mon-monitoring.service
           /usr/bin/journalctl -u mon-monitoring.service
```

Une commande par ligne, chemin absolu obligatoire, arguments fixes acceptés ;
`ALL` seul autorise tout. Les métacaractères shell et les jokers sont refusés :
sans cela, `/bin/sh` ou `/usr/bin/*` rendrait le jeu équivalent à un accès root
complet sans que ce soit visible dans son nom. Une définition encore référencée
par un module de GPO ne peut pas être supprimée.

Le mécanisme est générique : un futur module dont un champ a besoin d'un contenu
se branche en déclarant un `PayloadKind` et son validateur dans
`core/gpo/payload.go` — rien à modifier dans la couche base ni dans l'interface.

**Récapitulatif par module :**

| Module | Champ extensible | Comment |
|--------|------------------|---------|
| Service systemd | `systemd_service/service` | Ajouter l'unité (liste) ou ouvrir une famille (motif), puis en choisir l'état comme n'importe quelle autre |
| Paquet logiciel | `package/package` | Ajouter le nom du paquet ; présence, absence et version épinglée suivent |
| Paramètre noyau | `sysctl/key` et `sysctl/value` | Ajouter la clé ; élargir le motif de `sysctl/value` si elle attend une valeur non numérique |
| Droits sudo | `sudoers_rule/command_set` | Créer une définition : un nom et sa liste de commandes |
| Tâche planifiée user | `user_cron/command_id` | Ajouter l'identifiant — nécessite l'implémentation correspondante côté agent |
| Fichier | (règles de chemin) | Emplacements autorisés / refusés par scope |
| SSH serveur | — | Jeu de directives fixe, volontairement non extensible |
| Variable d'environnement | (liste d'interdits) | Retirer ou ajouter une variable interdite |

#### Identité d'amorçage protégée

L'utilisateur `vaultaire`, le groupe `vaultaire` et les permissions
`vaultaire_all` / `vaultaire_admin` ne sont ni supprimables ni renommables, et le
compte ne peut pas être retiré de son groupe. Les refus sont posés dans la couche
base, donc valent pour le CLI, l'interface web, LDAP et l'API. Le **changement de
mot de passe du compte `vaultaire` reste autorisé** : le compte naît avec un mot
de passe par défaut connu, bloquer sa rotation serait contre-productif.

---

## 6. status — État des sessions

### 6.1 Utilisateurs connectés

```bash
status -u
status -u "username"
status -u -g "group_name"
```

| Colonne | Ce qu'elle dit |
|---|---|
| **Identifiant** | le compte — `vaultaire` est le tunnel de la machine, pas une personne |
| **Machine** | le poste sur lequel la session est ouverte |
| **Jeton valide jusqu'à** | quand la ligne disparaîtra si plus rien ne la prolonge |

Une personne connectée sur trois postes donne **trois lignes** : une session,
c'est « qui, et où ».

**Ce qui fait vivre et mourir une ligne.** Elle naît à l'authentification
(`03_01`), meurt à la déconnexion (`03_11`, émise par la fermeture PAM), et
serait sinon effacée dix minutes après le dernier signe de vie. Ce signe de vie
est le **battement de la machine** : une session utilisateur n'en a pas à elle.
Une révocation (`vlt kill`) la retire aussi — un tableau de bord qui montre
encore comme connecté un compte qu'on vient de couper est un tableau de bord qui
ment.

`status -u` et `status -c` lisent **deux tables différentes** : la première les
sessions ouvertes par PAM, la seconde les tunnels Ducky. Une machine avec trois
personnes connectées reste donc **une** ligne dans `status -c`.

Conséquence à connaître : une machine éteinte voit ses sessions disparaître en
une dizaine de minutes, mais une déconnexion dont la trame de fin s'est perdue
reste affichée tant que le poste tourne. En cas de doute, `status -c` dit si la
machine, elle, parle encore.

> ⚠️ Un poste **Windows** n'émet pas de trame de fin de session : ses sessions
> restent affichées jusqu'à l'extinction du poste. Voir
> [`Installation/Client_Windows.md`](../Installation/Client_Windows.md).

### 6.2 Clients connectés

```bash
status -c
status -c <type_client>
status -c -g "group_name"
```

---

## 7. clear — Nettoyage des sessions

Exécute le nettoyage des sessions inactives (sinon exécuté périodiquement).

```bash
clear
```

---

## 8. get — Consultation

### 8.1 Utilisateurs

```bash
get -u
get -u "username"
get -u -g "group_name"
```

### 8.2 Permissions

```bash
get -p -u
get -p -u "permission_name"
get -p -c
get -p -c "permission_name"
```

### 8.3 Groupes

```bash
get -g
get -g "group_name"
get -g -c "group_name"
get -g -u "group_name"
```

### 8.4 Clients

```bash
get -c
get -c "computeur_id"
get -c "computeur_id" --targets   # les nœuds qu'elle joindra, dans l'ordre
```

`--targets` rend **exactement** la liste que le serveur répond à cette machine
quand elle la demande : rang, adresse, rôle, affinité, priorité, et la raison de
chaque rang. L'agent la parcourt de haut en bas et s'arrête au premier qui répond.

Elle liste aussi les nœuds **annoncés à personne**, avec le motif — hors ligne,
hors rotation, sans port, sans empreinte. Un nœud écarté ne laisse aucune trace
côté agent : il n'apparaît simplement pas. Quand un proxy fraîchement déployé ne
sert personne, c'est ici que la raison se lit.

> Cette vue exige `read:cluster` et non `read:get:client` : ce qu'elle montre est
> la topologie du cluster, pas l'inventaire de la machine. La même liste figure
> sur la fiche de la machine dans **Admin → Machines**.

### 8.5 GPO

```bash
get -gpo              # liste : nom, scope, version, activation, nb de modules, groupes liés
get -gpo "nom_gpo"    # détail : métadonnées, groupes, puis modules dans leur ordre d'application
```

Le détail affiche aussi l'**empreinte** de la politique (SHA-256 de sa forme
canonique). C'est ce hash qui décidera, côté agent, s'il faut réappliquer la GPO :
il change dès qu'un module, un paramètre ou la version bouge, et il est stable
quel que soit l'ordre de lecture en base.

Les droits requis suivent les domaines des groupes liés à la GPO. Une GPO sans
groupe ne couvre aucun domaine : la consultation exige alors le droit global,
pour qu'une GPO en attente de rattachement ne soit pas visible ou modifiable par
n'importe quel délégué.

---

## 9. add — Ajout

### 9.1 Utilisateur dans un groupe

```bash
add -u "username" -g "group_name"
```

### 9.2 Client dans un groupe

```bash
add -c "computeur_id" -g "group_name"
```

### 9.3 Permission (user) à un groupe

```bash
add -gu "group_name" -p "permission_name"
```

### 9.4 Permission (client) à un groupe

```bash
add -gc "group_name" -p "permission_name"
```

### 9.5 GPO à un groupe

```bash
add -gpo "gpo_name" -g "group_name"
```

### 9.6 Clé publique SSH à un compte

```bash
add -u "username" -k "libellé" "ssh-ed25519 AAAAC3Nz…"
```

Le **libellé** est obligatoire : c'est lui qui permettra de retirer la clé plus tard (`remove -u "username" -k <id>`).

> Une clé publique donne un accès SSH au compte **sans mot de passe**, sur toutes les machines du parc où il est provisionné, et son titulaire n'a aucune raison d'aller inspecter la liste de ses clés. L'opération exige donc `write:update:user` sur les domaines du compte visé, et elle est tracée.

**Types acceptés** : `ssh-rsa`, `ssh-ed25519`, `ecdsa-sha2-nistp256|384|521`, et leurs variantes `sk-…@openssh.com`.
`ssh-dss` (DSA) est refusé : OpenSSH le désactive par défaut depuis la version 7.0, et la clé serait acceptée ici pour être ensuite ignorée par le serveur SSH — un échec de connexion sans cause visible.

Une clé n'appartient qu'à **un seul compte** : la contrainte est globale, parce que l'API authentifie par signature SSH. Une clé partagée entre deux comptes permettrait à son porteur d'agir sous l'une ou l'autre identité, au choix, à chaque requête.

**Dix clés au plus par compte, de 4 096 caractères au plus chacune** (une clé RSA de 16 384 bits, la plus longue qu'OpenSSH produise, en fait moins de 2 900). Toutes les clés d'un compte partent aux postes à chaque connexion, dans une seule trame Ducky dont la taille est bornée à 65 535 octets : sans ces bornes, un compte trop garni ne pouvait plus se connecter nulle part. La onzième est refusée, en ligne de commande comme depuis la page de profil ; il faut en retirer une d'abord.

---

## 10. remove — Retrait

Les retraits d’un groupe (10.1 à 10.5) exigent le droit **Détacher** de l’entité
retirée — `write:remove:user`, `write:remove:client`, `write:remove:permission`,
`write:remove:gpo` —, sur les domaines du groupe **et** de l’entité. Ils
n’exigent plus le droit de la supprimer (`write:delete:*`), qu’ils empruntaient
auparavant.

### 10.1 Utilisateur d’un groupe

```bash
remove -u "username" -g "group_name"
```

### 10.2 Client d’un groupe

```bash
remove -c "computeur_id" -g "group_name"
```

### 10.3 Permission user d’un groupe

```bash
remove -gu "group_name" -p "permission_name"
```

### 10.4 Permission client d’un groupe

```bash
remove -gc "group_name" -p "permission_name"
```

> ⚠️ Ce manuel documentait `remove -g "group" -pu "perm"` et `remove -g "group" -pc "perm"`. Ces formes **n’existent pas** : c’est le drapeau du groupe qui porte le type (`-gu` / `-gc`), et `-p` désigne la permission — symétrique de `add`.

### 10.5 GPO d’un groupe

```bash
remove -gpo "gpo_name" -g "group_name"
```

### 10.6 Clé publique SSH d’un compte

```bash
remove -u "username" -k <id_clé>
```

L’identifiant se lit dans `get -u "username"`. Le retrait vérifie que la clé appartient bien au compte visé : sans ce contrôle, un délégué autorisé sur un compte pourrait supprimer la clé d’un autre en devinant un identifiant — un entier, donc facile à parcourir.

> `remove` **détache**, il ne supprime pas. Retirer un utilisateur d’un groupe ne supprime pas son compte : voir [§11](#11-delete--suppression).

---

## 11. delete — Suppression

Supprime l’entité et ses liaisons.

```bash
delete -u "username"        # supprime le compte et le révoque sur tout le parc
delete -g "group_name"
delete -c "computeur_id"    # retire la machine de l'annuaire
delete -p "permission_name" # permission utilisateur
delete -gpo "gpo_name"
```

> ⚠️ Ce manuel documentait `delete -p -u "perm"` et `delete -p -c "perm"`. La première forme prend `-u` pour le nom de la permission ; la seconde n’existe pas — **la suppression d’une permission client n’a pas de commande** et se fait depuis l’interface web (**Admin → Permissions**).

**Notes :**

- `-u` la suppression **révoque** le compte sur les machines : celles qui sont hors ligne le nettoieront à leur reconnexion. Vous ne pouvez pas supprimer votre propre compte.
- `-c` retire la machine de l’annuaire mais **ne désinstalle pas** l’agent, qui reste en place sur le poste.

---

## 12. update — Mise à jour

### 12.1 Changer le mot de passe d’un utilisateur

```bash
update -u "username" [--permanent] -p <nouveau mot de passe>
```

Le mot de passe occupe **tous les arguments restants** : les espaces qu’il contient sont conservés.

Posé par un administrateur, le nouveau mot de passe est **provisoire** (24 h, à
changer par le titulaire). **`--permanent`** le rend **définitif** et lève un
éventuel provisoire en cours : c'est ainsi qu'on renouvelle le secret d'un
compte de service sans le recasser le lendemain. L'option se place **avant**
`-p` — après, elle ferait partie du mot de passe. Journalisé en `SECURITY`.
Sur le portail : la liste **Nature du mot de passe** de la fiche du compte.

```bash
update -u svc_gitlab --permanent -p 'Orage-Tilleul-Vague-84'
```

**Changer l'adresse e-mail** *(2.3.3)* :

```bash
update -u <username> --email <adresse>     # adresse CHOISIE
update -u <username> --email auto          # retour à username@domaine
```

Une adresse **automatique** (`identifiant@domaine`, celle de la création) suit
le compte quand il est renommé ; une adresse **choisie** ne bouge plus, jusqu'au
prochain `--email`. `get -u` dit laquelle des deux (« (automatique) » ou
« (choisie) »). `auto` prend le **premier domaine des groupes** du compte : un
compte sans groupe n'en a pas, il faut alors donner une adresse. Même droit que
pour un renommage, `write:update:user` sur les domaines du compte. Sur le
portail : le champ **Adresse e-mail** de la fiche du compte. C'est l'adresse que
l'annuaire sert (`mail`) et que reprend le marqueur `%m` des GPO.

> Jusqu'en 2.3.2, **tout** changement de mot de passe réécrivait l'adresse en
> `identifiant@<deux derniers labels du domaine>` (`alice@users.admin.local`
> devenait `alice@admin.local`), et échouait pour un compte sans groupe. Ce
> n'est plus le cas : le mot de passe ne touche plus à l'adresse.

> ⚠️ Ce manuel documentait `update -u "username" -uu "new_username"`. Le renommage **n’existe pas en ligne de commande** ; il se fait depuis la page profil ou l’administration web, qui reporte le nom sur les sessions ouvertes et émet un jeton neuf — ce qu’un simple `UPDATE` ne ferait pas.

### 12.2 Mode debug et détail du journal

```bash
update -debug                       # affiche l'état
update -debug true                  # tout le serveur
update -debug false
update -debug ldap debug            # un sous-système à part
update -debug ldap trace
update -debug ldap off
update -debug ldap defaut           # le rend au réglage général
```

Sous-systèmes : `ldap`, `ducky`, `gpo`, `base`. Chacun suit le mode debug, sauf
s'il est réglé à part :

| Niveau | Effet |
| --- | --- |
| `off` | n'écrit rien sous `INFO`, même en mode debug |
| `debug` | écrit ses lignes `DEBUG`, même hors mode debug |
| `trace` | `DEBUG`, plus le déroulé pas à pas |
| `defaut` | retire le réglage : le sous-système suit de nouveau le mode debug |

```text
Mode debug : false.
Détail par sous-système :
  ldap   debug  (réglé à debug)
  ducky  off    (suit le mode debug)
  gpo    off    (suit le mode debug)
  base   off    (suit le mode debug)
```

Régler exige `write:server` ; relire l'état, `read:log`. Le réglage vaut pour
**ce core, jusqu'à son redémarrage** : pour le rendre durable, section
`debug.detail` de `serveur_conf.yaml`. Un nom ou un niveau inconnu est refusé.

Le cas d'usage : le mode debug allumé pour suivre autre chose, et un client LDAP
bavard qui noie le journal — `update -debug ldap off`. Ou l'inverse : comprendre
ce que demande une application sans allumer le reste — `update -debug ldap
debug`, voir [`vaultaireLDAP.md`](./vaultaireLDAP.md).

### 12.3 Mise à jour des actions d'une permission utilisateur (-pu)

Modèle :

```bash
update -pu <PermissionName> <ActionKey> <Arg> [ChildOrAll] [Domain]
```

- **PermissionName** : nom de la permission (ex. LDAP_AdminPanel).
- **ActionKey** : clé d’action (voir [§5.0](#50-modèle-des-permissions-user)).
  - **Legacy** : `none`, `web_admin`, `auth`, `compare`, `search`.
  - **RBAC** : `read:get:user`, `read:status:user`, `write:create:user`, `write:delete:user`, `write:update:user`, `write:add:user`, `write:remove:user` (et idem pour `group`, `client`, `permission`, `gpo`). `add` rattache à un groupe, `remove` en détache.
  - **Spécial** : voir [Actions et permissions](./Actions_et_Permissions.md) (`write:dns`, `read:cluster`, `write:mfa`…). `write:eyes` n'est plus vérifiée.
- **Arg** :
  - `nil` — aucun droit accordé par cette permission (un autre groupe peut accorder).
  - `all` — tous les domaines.
  - `deny` — refus explicite, prioritaire sur les autres groupes. Exige le droit global.
  - `-a` — ajouter un domaine (nécessite ChildOrAll et Domain).
  - `-r` — retirer un domaine (nécessite ChildOrAll et Domain).
- **ChildOrAll** (avec -a ou -r) : `0` = sans propagation, `1` = avec propagation (sous-domaines inclus).
- **Domain** (avec -a ou -r) : nom du domaine (ex. company.fr).

Exemples :

```bash
# Autoriser tous les domaines pour auth
update -pu LDAP_AdminPanel auth all

# Refuser
update -pu LDAP_AdminPanel auth nil

# Ajouter un domaine avec propagation
update -pu LDAP_AdminPanel auth -a 1 company.fr

# Retirer un domaine
update -pu LDAP_AdminPanel auth -r 0 legacy.company.fr

# RBAC : autoriser la lecture des utilisateurs sur tous les domaines
update -pu Inspecteur read:get:user all

# RBAC : autoriser la création de clients sur un domaine (avec propagation)
update -pu DevApp write:create:client -a 1 apps.company.fr
```

Si après un `-r` il ne reste plus aucun domaine, l’action repasse en `nil`.

---

## 13. eyes — Arborescence LDAP

Affiche l’arbre des groupes au format forêt LDAP.

```bash
eyes -g
```

Exemple de sortie :

```
├── data
│   └── solution
│       └── test
│           └── * Group: externe (test.solution.data)
└── fr
    └── vaultaire
        ├── * Group: direction (vaultaire.fr)
        ├── admin
        │   ├── * Group: admin (admin.vaultaire.fr)
        │   └── virtu
        │       └── * Group: admin-virtu (virtu.admin.vaultaire.fr)
        └── audit
            └── * Group: audit (audit.vaultaire.fr)
```

Utile pour définir les base DN des clients LDAP.

---

## 14. Commandes DNS

Les commandes DNS s’appellent via le préfixe **`dns`**. Elles nécessitent la permission **`write:dns`** et que le module DNS soit activé (`dns_enable: true`).

> **La syntaxe a changé.** Elle suit désormais la forme `dns <objet> <verbe>`, comme `enroll create` et `certificate list`.
>
> L’ancienne se contredisait : on créait une zone avec `create_zone` mais on la supprimait avec `delete zone`. Rien ne le laissait deviner.
>
> **Les anciennes formes restent comprises** et répondent avec un avertissement. Aucun script ne casse.

### 14.1 Aide

```bash
dns -h
```

### 14.2 Zones

```bash
dns zone create <nom.zone>     # crée une zone
dns zone list                  # liste les zones
dns zone show <nom.zone>       # affiche les enregistrements
dns zone delete <nom.zone>     # supprime la zone ET son contenu
```

Exemple :

```bash
dns zone create example.com
dns zone show example.com
```

**Nom de zone** : lettres, chiffres et tirets, étiquettes séparées par des points
(`acme.lan`, `mon-site.fr`, `10.in-addr.arpa`), 59 caractères au plus. Tout autre
caractère est refusé : le nom devient celui d'une table en base.

⚠️ `zone delete` emporte tous les enregistrements de la zone. Les noms qu’elle résolvait cessent de l’être, et il n’y a pas de retour en arrière : la zone se recrée, son contenu non.

### 14.3 Enregistrements

```bash
dns record add <fqdn> <type> <données> [ttl] [priorité]
dns record delete <fqdn> <type>
```

- **fqdn** : nom complet (ex. `www.example.com`, ou `@.example.com` pour l’apex).
- **type** : A, CNAME, MX, NS, TXT.
- **données** : IP pour A, FQDN pour CNAME/MX/NS, texte pour TXT.
- **ttl** : **facultatif**, 300 secondes par défaut.
- **priorité** : facultative, pour MX et SRV uniquement.

Le TTL était auparavant obligatoire, ce qui obligeait à saisir `300` sur chaque enregistrement ordinaire. Une valeur tapée à la hâte vaut moins qu’un défaut choisi.

L’enregistrement est placé dans la **zone la plus spécifique** qui contient le FQDN — inutile de nommer la zone.

Exemples :

```bash
dns record add www.example.com A 192.168.1.1
dns record add mail.example.com CNAME srv.example.com 600
dns record add @.example.com MX mail.example.com 300 10
dns record delete www.example.com A
```

### 14.4 Résolution inverse (PTR)

```bash
dns ptr list                   # liste les enregistrements inverses
dns ptr delete <ip>            # supprime celui d’une adresse
```

Les PTR sont créés automatiquement à l’ajout d’un enregistrement A, selon la configuration.

### 14.5 Correspondance avec l’ancienne syntaxe

| Ancienne forme | Nouvelle forme |
|---|---|
| `dns create_zone <zone>` | `dns zone create <zone>` |
| `dns get_zone` | `dns zone list` |
| `dns get_zone <zone>` | `dns zone show <zone>` |
| `dns add_record <fqdn> <type> <data> <ttl>` | `dns record add <fqdn> <type> <data> [ttl]` |
| `dns delete zone <zone>` | `dns zone delete <zone>` |
| `dns delete record <fqdn> <type>` | `dns record delete <fqdn> <type>` |
| `dns get_ptr` | `dns ptr list` |
| `dns delete ptr <ip>` | `dns ptr delete <ip>` |

### 14.6 Droits

Toutes les opérations d’écriture passent par le registre d’actions (`dns.create_zone`, `dns.delete_zone`, `dns.add_record`, `dns.delete_record`, `dns.delete_ptr`) et exigent `write:dns` sur `*`.

Les lectures — `zone list`, `zone show`, `ptr list` — exigent la même clé, faute d’une clé de lecture distincte. Voir `./Actions_et_Permissions.md`.

### 14.7 Types d’enregistrements supportés

| Type  | Validation |
|-------|------------|
| A     | IP valide, FQDN existant dans une zone |
| CNAME | FQDN valide pour nom et cible |
| MX    | Nom type @.zone, cible FQDN |
| NS    | Idem MX |
| TXT   | Nom @ ou FQDN valide |
| PTR   | Géré séparément (get_ptr, delete ptr) |

---

## 15. Référence rapide

| Besoin | Commande type |
|--------|----------------|
| Créer un user | `create -u <id> <domaine> <motdepasse> JJ/MM/AAAA [prénom] [nom] [--permanent] [-g <groupe>] [--email <adresse>]` |
| Créer un groupe | `create -g "Nom" "domain"` |
| Voir les sessions | `status -u` / `status -c` |
| Détail d’un groupe | `get -g "group_name"` |
| Ajouter user au groupe | `add -u "user" -g "group"` |
| Ajouter une clé SSH à un compte | `add -u "user" -k "libellé" "ssh-ed25519 AAAA…"` |
| Permission user : tous domaines (auth) | `update -pu PERM auth all` |
| Permission user : un domaine (auth) | `update -pu PERM auth -a 1 domain.fr` |
| Permission user : lecture utilisateurs (RBAC) | `update -pu PERM read:get:user all` |
| Créer une GPO machine | `create -gpo durcissement_ssh --scope machine --desc "Baseline SSH"` |
| Créer une GPO utilisateur | `create -gpo env_dev --scope user` |
| Lister / détailler les GPO | `get -gpo` ; `get -gpo "nom_gpo"` |
| Lier une GPO à un groupe | `add -gpo "nom_gpo" -g "group"` |
| Délier une GPO d'un groupe | `remove -gpo "nom_gpo" -g "group"` |
| Supprimer une GPO | `delete -gpo "nom_gpo"` |
| Ajouter / éditer les modules d'une GPO | Interface web : **Admin → GPO → détail** |
| Déclarer un service, paquet ou jeu sudo custom | Interface web : **Admin → GPO → Restrictions** (groupe `vaultaire`) |
| Voir tout ce qui est attaché à un groupe | Interface web : **Admin → Groupes → détail** |
| Créer une permission user | `create -p lecture non --desc "Consultation"` |
| Créer une permission client | `create -pc postes-admin oui` |
| Attribuer une permission user à un groupe | `add -gu "group" -p "perm"` |
| Attribuer une permission client à un groupe | `add -gc "group" -p "perm"` |
| Régénérer le certificat du portail | `certificate regenerate web --dns sso.interne.lan` |
| Verrouiller un compte en urgence | `kill -u alice --reason compromised` |
| Imposer le second facteur à un groupe | `mfa -g IT_Group --require` |
| Émettre une clé d'enrôlement de service | `enroll create --type proxy --uses 1 --expires 30m` |
| Machines en écart de conformité GPO | `gpo drift` |
| Forcer un cycle GPO maintenant | `gpo refresh <computeur_id>` ; `gpo refresh --gpo <nom>` ; `gpo refresh --all` |
| Voir les durées d'exploitation | `settings list` |
| Changer une cadence sans redémarrer | `settings set check_online_minutes 5` |
| Agents en retard sur leur version attendue | `agent` ; `agent -g <groupe>` |
| Poser une version attendue | `agent target 2.3.1` ; `agent target -g pilote 2.4.0` ; `agent pin <id> 2.2.0` |
| Relancer une machine en échec | `agent update <id>` ; rétrograder : `agent pin <id> <version> --downgrade` (durable) ou `agent update <id> --downgrade` (poussé maintenant) |
| Arborescence LDAP | `eyes -g` |
| Zone DNS | `dns create_zone example.com` ; `dns get_zone` ; `dns get_zone example.com` |
| Enregistrement DNS | `dns add_record www.example.com A 192.168.1.1 300` |
| Supprimer zone / record | `dns delete zone example.com` ; `dns delete record www.example.com A` |
| Config LDAP serveur | `serveur_conf.yaml` → section `ldap` |
| Config LDAP client | Voir [§3.3](#33-exemple-de-configuration-client-keycloak) et [vaultaireLDAP.md](./vaultaireLDAP.md) |

---

## 16. certificate — Certificats TLS

Les certificats du **LDAPS**, du **portail web** et de l’**API REST** sont auto-signés et conservés en base. Ils sont produits au premier démarrage : une déclaration `web_tls_dns_names` ajoutée ensuite reste sans effet tant que le certificat n’a pas été régénéré.

```bash
certificate list                    # certificats en base et ce qu'ils couvrent
certificate show [ldaps|web|api]    # détail, défauts constatés, PEM à distribuer
certificate fingerprint             # empreinte de la clé du core, attendue par les agents
certificate show login-client       # clé publique à poser sur un poste avant -join
certificate regenerate <cible>      # régénère et remplace en base
```

**Cibles de `regenerate`** : `ldaps`, `web`, `api`, `all`.

**Options** — elles **s’ajoutent** à la configuration et à la détection automatique :

| Option | Effet |
|--------|-------|
| `--dns nom1,nom2` | noms DNS supplémentaires à couvrir |
| `--ip 10.0.0.1`   | adresses supplémentaires à couvrir |

Les noms de la machine et ses adresses sont détectés seuls. Déclarez en plus **tout nom par lequel un client vous joint sans que le serveur le connaisse** : nom de service DNS, nom de conteneur, alias derrière un répartiteur.

> Les clients Java — Keycloak, connecteurs JNDI — ignorent le CommonName depuis le JDK 9 et exigent un nom alternatif (SAN) correspondant. Un certificat sans SAN échoue sur `SSLHandshakeFailed`, sans autre indice.

Le certificat étant auto-signé, il doit aussi être importé dans le magasin de confiance de chaque client : `certificate show` en affiche la partie publique.

```bash
certificate regenerate web --dns sso.interne.lan,vaultaire.exemple.fr
certificate show web
```

> `certificate delete` existe côté action mais est réservé au **groupe protégé** : supprimer un certificat interrompt le service concerné jusqu’au prochain démarrage, et les clients qui avaient importé l’ancien devront réimporter le nouveau.

---

## 17. kill — Verrouillage d'urgence

Coupe l’accès d’un compte **partout à la fois** : portail, LDAP, Ducky. Le refus précède toute évaluation du mot de passe, et le message renvoyé est le même que pour un mot de passe faux — sans quoi le verrouillage deviendrait un moyen de confirmer qu’un compte existe.

```bash
kill -u <username>                  # verrouille (mode par défaut)
kill -u <username> --unlock         # lève le verrouillage
kill -u <username> --hard           # SUPPRIME le compte de l'annuaire et des machines
kill -u <username> --reason <code>  # compromised (défaut) | offboarding | admin_request
kill -u <username> --status         # où en est l'ordre, machine par machine (lecture)
```

> `--hard` est irréversible : il ne verrouille pas, il supprime.

**Ce que fait le mode par défaut, et sur quelles machines** *(TO-DO 133)* :

- le compte ne s'authentifie plus nulle part, et perd ses permissions ;
- ses sessions **Vaultaire** — portail, Ducky — sont fermées tout de suite ;
- sur chaque machine jointe, l'agent **verrouille** le compte local, **puis coupe
  tout ce qu'il y a d'ouvert** : sessions SSH, console et bureau, mais aussi ce
  qui tourne détaché d'un terminal (`tmux`, `nohup`, tâches planifiées). Le
  répertoire personnel reste intact ;
- les machines visées sont celles qui partagent un groupe avec le compte, **et**
  celles où il a une session ouverte au moment de l'ordre.

Le nom se tape **sans domaine** — `kill -u bob.durand` — et désigne tous les
comptes locaux de la personne (`bob.durand@<domaine>`) sur chaque poste.

```text
Ordre 12 — verrouillage du compte sur bob.durand
  Sessions Vaultaire fermées (portail, Ducky) : 2
  Machines visées : 5 — dont 2 où une session du compte est ouverte
  Ordre remis immédiatement : 3 machine(s) en ligne
    chacune verrouille le compte local, puis ferme ses sessions et tue ses processus ;
    son acquittement — ou son échec — se lit avec « kill -u bob.durand --status » ;
    un ordre en échec ou resté sans réponse est rejoué par le core, de plus en plus espacé
  En attente (machines hors ligne) : 2 — l'ordre leur sera remis dès leur retour
  Réversible : kill -u bob.durand --unlock
```

> ⚠️ **« Remis » n'est pas « appliqué ».** Le core sait qu'il a transmis l'ordre ;
> c'est l'agent qui verrouille et coupe, puis acquitte. Tant que la ligne « En
> attente » n'est pas à zéro, le compte travaille peut-être encore sur une
> machine hors ligne : l'ordre y sera appliqué à son retour.
>
> **Le core rejoue de lui-même** *(TO-DO 49)* : un ordre qui n'a pas abouti du
> premier coup — envoi perdu, processus qui refusent de mourir — repart dix
> secondes plus tard, puis de plus en plus espacé, jusqu'à toutes les cinq
> minutes, **sans jamais renoncer**. Au cinquième essai sans réponse, le journal
> du core le dit en WARNING : la révocation n'est pas effective sur cette
> machine. De son côté, un agent connecté redemande ses ordres à chaque tunnel
> rétabli et toutes les dix minutes (TO-DO 134).
>
> **`--unlock` annule ce qui n'était pas encore appliqué.** Une machine restée
> hors ligne pendant tout le verrouillage ne recevra que la levée ; et la levée
> atteint aussi une machine verrouillée que le compte ne partage plus par aucun
> groupe.
>
> **Postes Windows** : le client Windows n'acquitte aucun ordre. Un poste
> Windows visé reste « en attente » indéfiniment *(TO-DO 167)*.

### Où en est l'ordre — `kill -u <compte> --status` *(TO-DO 164)*

Le compte rendu de `kill` dit combien de machines ont **reçu** l'ordre. Ce
qu'elles en ont fait se lit ici, et sur la **fiche du compte** du portail :

```text
Compte bob.durand — VERROUILLÉ

Ordre 20 — verrouillage du compte (compte compromis), par vaultaire le 2026-10-07 17:11:25
  2 machine(s) : 1 en échec, 1 en attente
  MACHINE   ÉTAT        REMISES  DERNIER ÉCHANGE  DÉTAIL
  web01     en échec    2        il y a 13 s      command_failed : bob.durand@acme.lan : verrouillage du mot de passe : …
  poste-42  en attente  0        —                jamais remis : machine hors ligne depuis l'ordre
```

| État | Ce qu'il veut dire |
|---|---|
| **en échec** | la machine a répondu qu'elle n'a pas pu : le compte y est **peut-être encore ouvert**. Le détail est le motif qu'elle a rendu. Le core rejoue |
| **en attente**, 0 remise | la machine est hors ligne depuis l'ordre : il lui sera remis à son retour |
| **en attente**, N remises | la machine est **là, et ne répond pas** — ce n'est pas le même incident : agent bloqué, à aller voir |
| **non pris en charge** | le client de la machine ne sait pas révoquer (agent Windows V1) : le compte y est refusé à la prochaine authentification, mais une session **ouverte** n'y est pas fermée. L'ordre ne lui est plus remis *(TO-DO 167)* |
| **levé avant application** | le verrouillage a été levé avant que la machine ne l'applique : il ne lui sera pas remis |
| **appliqué** | la machine a acquitté |

Un **service** (proxy, Nexus) rangé dans un groupe du compte n'est pas visé : il
ne porte aucun compte local. Seuls les types qui savent acquitter une
révocation le sont — le journal du core nomme les machines écartées.

Ce qui n'est pas réglé est en tête. Les cinq derniers ordres sont détaillés ; un
ordre ancien et réglé tient en une ligne.

- **`--status` est une lecture** et ne se combine avec aucune autre option :
  `kill -u bob --hard --status` est refusé, et rien ne part.
- **Droit** : `read:status:user` sur un domaine du compte — la clé de
  `status -u`, pas `write:killswitch`. Voir où en est un ordre ne donne pas le
  pouvoir d'en émettre un.
- **Périmètre** : seules les machines que vous avez le droit de voir sont
  listées ; les autres sont **comptées**, ordre par ordre. Tant qu'il en reste,
  la commande ne dit pas « réglé partout ».

> ⚠️ **Agents antérieurs à ce correctif** : ils ne verrouillent rien quand le nom
> est donné sans domaine, et ne coupent aucune session. Tant que le parc n'est
> pas à jour, taper la forme complète (`kill -u bob.durand@acme.lan`).

---

## 18. mfa — Second facteur et mots de passe

```bash
mfa -u <user>                          # état du second facteur d'un compte
mfa -u <user> --reset                  # efface son secret            (write:mfa)
mfa -g <groupe> --require              # impose le second facteur     (write:mfa)
mfa -g <groupe> --optional             # le rend facultatif           (write:mfa)
mfa policy                             # lit la politique de mot de passe
mfa policy --max-age <j> --warn <j>    # règle l'expiration       (groupe vaultaire)
mfa policy --min-length <n>            # règle la longueur minimale (groupe vaultaire)
mfa ducky                              # dit si un code est exigé à l'ouverture de session
mfa ducky <on|off>                     # l'exige, ou non          (write:server)
```

L’exigence se pose sur un **groupe**, pas sur un compte : elle s’applique à tous ses membres.

### Le second facteur à l'ouverture de session *(TO-DO 95)*

Depuis la 2.2, SSH, GDM et la tuile Windows demandent un **code à 6 chiffres**
après le mot de passe. Un compte qui n'a pas de second facteur tape `0000` — c'est
ce que dit l'invite, et c'est la seule valeur que le core accepte pour lui.

```bash
mfa ducky            # état, et nombre de comptes ayant enrôlé un second facteur
mfa ducky on         # tout agent doit envoyer un code
mfa ducky off        # retire l'exigence
```

> ⚠️ **Mettez le parc à jour AVANT d'activer.** Un agent d'une version antérieure
> n'envoie aucun code : avec `on`, ses machines ne peuvent plus ouvrir de session.
> `off` retire l'exigence en une commande — c'est ce qui rend l'activation
> réversible. La commande refuse `on` tant qu'aucun compte n'a enrôlé de second
> facteur.
>
> Les comptes qui **ont** un second facteur doivent le fournir dans tous les cas,
> que cette exigence soit active ou non.

**SSH par clé publique** : sshd n'ouvre pas de conversation PAM, donc rien ne peut
être demandé — l'agent envoie `0000`, et une connexion par clé sur un compte à
second facteur est **refusée**. Pour qu'elle fonctionne avec un code :

```
AuthenticationMethods publickey,keyboard-interactive
KbdInteractiveAuthentication yes
```

L'agent le pose pour les seuls comptes du domaine (`Match User *@*`, en fin de
`sshd_config`) ; `root` et les comptes locaux suivent la distribution. Pour une
exception sur un compte du domaine, écrire un bloc `Match` dans
`sshd_config.d/`, lu avant celui de l'agent.

### La robustesse des mots de passe *(TO-DO 100)*

`--min-length` fixe la longueur minimale d'un mot de passe **neuf** (12 par
défaut, **plancher 8 non désactivable**). Sont aussi refusés : l'identifiant du
compte, les libellés de son domaine, le nom du produit et une courte liste de
classiques — comparés après normalisation, `P@ssw0rd` valant `password`.

Aucune règle de complexité : elle produit `Password1!`, qui est dans toutes les
listes. **Une phrase de passe est ce qu'on veut encourager.**

La règle ne touche pas les mots de passe déjà en base : on ne peut pas recalculer
ce qu'on refuserait, le mot de passe n'existant nulle part. Le parc s'y conforme
au premier changement de chacun.

> LDAP n’a aucun champ pour un second facteur. Au bind, un compte soumis au MFA fournit son mot de passe **suivi** du code à 6 chiffres (`MotDePasse123456`) ; le mot de passe seul est refusé. `ldap.mfa_bypass: true` (dans `serveur_conf.yaml`) lève cette exigence pour tout le parc — chaque bind concerné est journalisé. Voir [MFA et expiration](../Developement/how%20it%20work/MFA_et_Expiration.md).

---

## 19. enroll — Clés d'enrôlement

Un client **service** ne se crée pas avec `create -c` : il s’enrôle lui-même, avec sa propre paire de clés, dont la partie privée ne doit jamais quitter l’hôte qui l’utilisera. Ces clés d’enrôlement sont ce qui l’autorise à le faire.

```bash
enroll create --type <type> [--uses N] [--expires 30m] [--label texte] [--groups a,b]
enroll list                      # les clés émises et leur état
enroll show <id>                 # détail d'une clé et services entrés avec
enroll revoke <id>               # neutralise une clé sans effacer sa trace
enroll types                     # catalogue des types de clients
```

`--uses` borne le nombre d’enrôlements, `--expires` la durée de validité. Les deux limitent ce qu’une clé divulguée permet.

Types de service : `vaultaire_proxy`, `vaultaire_web`, `vaultaire_nexus`. Exemple
pour le dépôt de paquets :

```bash
enroll create --type vaultaire_nexus --uses 1 --expires 1h --label nexus-01
```

`enroll types` affiche aussi, pour chaque service qui vérifie des comptes, les
**droits de service** qu'il apprend (`read:nexus`…).

### `--groups` — les groupes de naissance

```bash
enroll create --type vaultaire_proxy --groups lyon
```

Le service enrôlé avec cette clé est ajouté à ces groupes **une seule fois**, à
son enrôlement, et sa ligne de nœud reçoit l'affinité correspondante quand il
s'enregistre. Autrement dit : la clé de Lyon produit un proxy qui **sert** Lyon,
sans aucun geste manuel — ce qui est le seul moyen pour une chaîne de
déploiement, qui n'a que la clé.

Le rattachement n'est **jamais relu** ensuite : une clé modifiée ne change pas
les groupes d'un service déjà en production. Après l'enrôlement, ils se
modifient comme ceux de n'importe quelle machine, avec `add -c` et `remove -c`.

> Une clé porte une **affinité, pas un droit**. Ce que ces groupes permettent se
> décide ailleurs. Un groupe disparu au moment où la clé sert n'empêche pas
> l'enrôlement : le service entre avec ce qui existe encore, et l'absence part
> en `SECURITY`.

Les groupes d'une clé se relisent dans `enroll list` (colonne « groupes de
naissance ») et `enroll show <id>`, comme sur la page web.

> `revoke` **neutralise sans effacer** : la trace de ce qui s’est enrôlé avec cette clé reste consultable, ce qui est précisément ce qu’on cherche après une fuite.

---

## 20. gpo — Application et conformité

```bash
gpo status [--par-nom]     # état d'application et de conformité du parc
gpo status <computeur_id|nom>   # détail d'une machine : modules en échec, écarts
gpo drift [--par-nom]      # uniquement les machines en écart
gpo mode <nom_gpo> <enforce|audit>   # ce qui est fait d'un écart
gpo refresh <computeur_id>           # cycle immédiat sur une machine
gpo refresh --gpo <nom_gpo>          # cycle immédiat sur les machines liées à cette GPO
gpo refresh --all                    # cycle immédiat sur tout le parc connecté
gpo signature                        # les politiques non signées sont-elles refusées ?
gpo signature <on|off>               # les refuser, ou non
```

**Trois informations distinctes, à ne pas confondre :**

| | Ce qu'elle dit |
|---|---|
| **SUIVI**       | la machine parle-t-elle encore ? `à jour`, `en retard`, `jamais` |
| **APPLICATION** | le dernier rapport de l’agent — la politique a-t-elle **pu être posée** ? |
| **CONFORMITÉ**  | le dernier scan de l’agent — est-elle **encore en place** ? |

> « non vérifié » ne veut pas dire conforme : il veut dire que l’agent n’a pas encore rapporté de scan, ou qu’il n’a aucun fichier inventorié. « rien à vérifier » : la portée n'applique plus aucun module.

**Une ligne par machine** *(TO-DO 143)*. Elle porte l'état de sa portée
**machine** ; les comptes passés sur le poste sont résumés dans la colonne
COMPTES. Un compte n'a sa propre ligne, sous sa machine (`↳`), que s'il y a
quelque chose à y lire : un écart, un module en échec, ou une politique jamais
vérifiée.

```text
MACHINE            SUIVI   APPLICATION  MODULES  CONFORMITÉ  COMPTES           VU
PC-02              à jour  applied      3/3      ok (7)      1 en écart sur 2  à l'instant
  ↳ dora@acme.lan          applied      4/4      2 écart(s)                    à l'instant
PC-01              à jour  applied      3/3      ok (7)      2 ok              à l'instant

2 machine(s) sur 2 suivie(s).
2 machine(s) : 1 avec écarts.
```

Il y avait une ligne par **portée** : une machine et trois comptes en faisaient
quatre, et le résumé comptait quatre « machines ». Tous les comptes restent
dans le détail, `gpo status <computeur_id>`.

**SUIVI se juge sur la machine**, pas sur ses comptes : une personne qui ne s'est
pas connectée depuis une semaine n'est pas une machine muette. Et une machine
dont la politique **ne change pas** parle quand même *(TO-DO 166)* : à chaque
cycle elle annonce l'empreinte qu'elle applique, et le core, qui lui répond
« rien à faire », date sa ligne. Jusque-là seule une application la datait — un
parc stable finissait tout entier « en retard », agents en marche.

**Les deux scopes sont vérifiés.** La machine l'est avant chaque cycle machine ;
un compte l'est à sa connexion, au plus une fois par `gpo_user_check_minutes` —
PAM est sollicité à chaque `ssh` mais aussi à chaque déverrouillage d'écran, et
scanner à chaque passage aurait envoyé un rapport à chaque retour de pause.
`gpo status <computeur_id>` affiche donc une ligne de conformité par
utilisateur. Le détail est plus bas :
[Les GPO d'un compte](#les-gpo-dun-compte--vérifiées-à-sa-connexion-to-do-135-142).

Un écart dans un `HOME` est corrigé **à la connexion suivante de ce compte**, pas
au prochain cycle machine : le scan précède le cycle utilisateur, si bien que
l'environnement est remis en état avant que le shell ne démarre.

**« Depuis quand ? »** `gpo status <computeur_id>` termine par une section
**Changements d'état** : une ligne par changement de statut ou d'empreinte, la
plus récente en tête. Une machine saine et stable n'en produit qu'une, à son
premier rapport ; une machine qui casse en produit une le jour où elle casse.
C'est volontairement un historique des **changements** et non un journal des
cycles — sur mille machines qui rapportent toutes les heures, le second ferait
vingt-quatre mille lignes par jour pour dire toujours la même chose.

La conservation se règle avec `gpo_history_retention_days` (90 jours par
défaut). L'état courant, lui, n'est jamais purgé.

### Signer les politiques — `gpo signature`

```bash
gpo signature          # état, et empreinte de la clé du cluster
gpo signature on       # refuser les politiques NON signées
gpo signature off      # les accepter de nouveau
```

Les politiques sont **signées par le cluster** avec une clé qui lui est propre,
distincte de celle du tunnel. Une machine la reçoit à son installation
(`create -c … --join` dépose `gpo_signing_key.pem` à côté de l'empreinte du
core) et vérifie alors chaque politique avant de l'appliquer.

| Machine | Ce qui se passe |
|---|---|
| **installée avant la 2.2** (pas de clé) | applique sans vérifier, même avec `gpo signature on` |
| avec la clé, politique **signée** | la signature doit être valide, toujours — `on` ou `off` |
| avec la clé, politique **non signée** | refusée si `on`, appliquée avec un avertissement si `off` |

> `gpo signature on` ne casse donc **rien** sur un parc ancien : il n'agit que
> sur les machines qui portent la clé. C'est ce qui permet de l'activer avant
> d'avoir fini la migration, puis de vérifier machine par machine dans le
> journal de l'agent.

La commande est **refusée** si ce core n'a pas de clé de signature : l'activer
ferait refuser toutes les politiques du parc, et le message d'erreur arriverait
sur les machines et non devant vous.

Droits : `read:log` pour lire, `write:server` pour régler — c'est un réglage de
serveur, pas une écriture de GPO : il change ce que **tout le parc** accepte de
recevoir.

**La vue part de l’inventaire, pas des rapports.** Une machine créée mais jamais
installée, ou dont l’agent est tombé, apparaît donc — en `jamais` ou en `en
retard`. C’est volontaire : auparavant elle n’apparaissait pas du tout, et son
silence se lisait comme une absence de problème.

`en retard` se déclenche après **trois** cycles manqués. La durée d'un cycle est
le réglage `gpo_refresh_minutes` (`settings`), soit trois heures avec sa valeur
par défaut d'une heure — resserrez la cadence et le seuil suit. Un redémarrage
ou une fenêtre de maintenance coûtent un cycle et ne remontent pas.

### Déclencher un cycle tout de suite — `gpo refresh`

```bash
gpo refresh poste-42          # cette machine redemande sa politique maintenant
gpo refresh --gpo ssh-baseline   # les machines des groupes liés à cette GPO
gpo refresh --all             # toutes les machines connectées
```

*(TO-DO 169.)* Le même geste est sur le **portail** : un bouton « Demander un
cycle » sur la fiche d'une machine (**Admin → Conformité → la machine**) et sur
la fiche d'une GPO de portée machine. Les trois formes passent par la même
boucle, et chaque machine par **son** contrôle de droits
(`write:update:client` sur **tous** ses domaines — un seul suffisait avant la
2.3, TO-DO 150) : celles que vous n'avez pas le droit de toucher sont
comptées, jamais nommées.

Une GPO de **compte** n'a pas de cycle à demander — elle s'applique à
l'ouverture de session. La page le dit à la place du bouton, et
`gpo refresh --gpo` le refuse sans solliciter aucune machine.

Entre la correction d'une GPO et son application, il s'écoule sinon jusqu'à une
cadence entière. `gpo refresh` supprime cette attente : le core pousse une
demande de réveil, et la machine repart sur son cycle **ordinaire** — mêmes
calculs, même empreinte, mêmes rapports. Rien n'est appliqué par un chemin
différent.

| | |
|---|---|
| Machine **hors ligne** | rien n'est mis en file : elle rafraîchira à sa reconnexion, qui déclenche déjà un cycle |
| Machine **connectée, demande non remise** | le message le dit, avec l'erreur : réessayez. Ce n'est pas « hors ligne », la machine ne va pas se reconnecter d'elle-même |
| Machine **en cours de cycle** | la demande est ignorée : un seul cycle machine à la fois |
| `--all` | ne vise que les machines **connectées**, et seulement celles de votre périmètre ; le décompte annonce les deux |

Le droit exigé est `write:update:client` sur les domaines de la machine — et non
`write:update:gpo` : ce qu'on engage, c'est le poste et ses services, pas la
politique. Un administrateur délégué rafraîchit donc ses machines, pas celles
des autres.

**Changer la cadence de tout le parc** relève de `settings` :

```bash
settings set gpo_refresh_minutes 10     # pendant un déploiement
settings reset gpo_refresh_minutes      # retour à une heure
```

La nouvelle valeur part avec les réponses GPO : chaque machine l'applique à son
cycle suivant, sans redémarrage d'agent ni de core.

### Corriger ou seulement constater — `gpo mode`

```bash
gpo mode durcissement_ssh audit     # les écarts sont signalés, rien n'est corrigé
gpo mode durcissement_ssh enforce   # les écarts sont corrigés au cycle suivant
```

**La détection ne change jamais.** Un écart est constaté, journalisé et remonté
dans les deux modes. Seule change la suite : en `enforce`, le module dérivé est
réappliqué au cycle suivant de la machine — jamais immédiatement, pour ne pas
relancer un service pendant qu'on le débogue. En `audit`, rien n'est corrigé.

**Et cela se lit** *(TO-DO 86)* :

| | Dans `gpo status` après le cycle | Dans le détail de la machine |
|---|---|---|
| `enforce` | `ok (N)` — l'écart a été corrigé, l'agent l'a constaté ; il reste au **journal du core** | plus d'écart |
| `audit` | `N écart(s)`, tant qu'il n'est pas réparé à la main | le détail de l'écart commence par `[audit : signale, non corrige]` |

Un écart qui **reste** affiché est donc en `audit`, ou n'a pas pu être corrigé.
Les deux modes affichaient la même ligne : en `enforce`, la machine restait à
« 1 écart(s) » une cadence entière après l'avoir réparé. *(Agent à jour requis.)*

Le mode est porté par la **GPO** et hérité par ses modules. Une machine qui reçoit
une GPO en audit et une autre en enforce applique la règle de chacune sur les
modules qui lui appartiennent : mettre un groupe « laboratoire » en audit ne
désarme donc pas la correction sur le reste du parc.

> `audit` laisse durablement des machines dans un état qui n'est plus celui de la
> politique, tout en les affichant comme telles. À réserver aux parcs où des
> interventions manuelles sont légitimes, et à rendre à `enforce` ensuite.

Le réglage exige `write:update:gpo` sur **chaque** domaine couvert par la GPO, et
laisse une trace `SECURITY`. Il est également accessible depuis **Admin → GPO →
une GPO → Réglages**.

Le défaut est `enforce`, y compris pour toute GPO créée avant l'existence du
réglage.

Le mode se **relit** dans `get -gpo` (colonne « Dérive ») et sur la fiche
`get -gpo "nom"`, comme dans l'onglet Réglages de la page web.

### Quand une GPO modifiée atteint le parc *(TO-DO 86)*

Rien ne part quand on modifie une GPO, un module ou un mode :

| Portée | La modification est appliquée |
|---|---|
| machine | au **prochain cycle** de chaque machine liée — `gpo_refresh_minutes` au plus, une heure par défaut. Ou tout de suite : le bouton « Demander un cycle » de la fiche de la GPO, ou `gpo refresh --gpo <nom>` |
| compte | à la **prochaine ouverture de session** de chaque compte. Une session déjà ouverte ne change pas |

Chaque écriture le rappelle, avec la cadence réellement en vigueur, sur la ligne
de commande comme sur le portail :

```text
Module file_deploy mis à jour. Les machines liées l'appliqueront à leur prochain
cycle, dans 1 h au plus — ou tout de suite : « Demander un cycle » sur la fiche
de la GPO, ou « vlt gpo refresh --gpo ssh-baseline ».
```

**Retirer un module ne défait rien** : ce qu'il avait posé reste sur les postes.
Pour le retirer, passez d'abord le module à l'état `absent`, laissez un cycle
passer, puis retirez-le.

### La même vue sur le portail

**Admin → Conformité** (`/admin/gpo/compliance`) affiche exactement le même état :
résumé du parc, une ligne par machine triée dans le même ordre, les comptes à
signaler en retrait sous la leur, détail d'une machine au clic, et un filtre
« écarts seulement » équivalent à `gpo drift`.

**Le nom d'hôte d'abord** *(2.3, TO-DO 215)*. Chaque machine est désignée par le
nom qu'elle a déclaré à son inventaire, l'identifiant en second — colonne
`NOM` en ligne de commande. Un nom générique (`localhost.localdomain`) ne
désigne aucun poste : il s'affiche « nom par défaut (localhost.localdomain) »,
trié après les vrais noms ; `hostnamectl set-hostname` sur le poste, et il
change au rapport suivant. Une machine qui n'a pas encore envoyé d'inventaire
est « nom inconnu ».

- `gpo status <nom>` accepte un nom d'hôte exact, cherché dans le périmètre de
  l'appelant. Porté par plusieurs postes, ou générique : la commande liste les
  identifiants au lieu de choisir.
- `--par-nom` (portail : **Trier par nom**) range le parc par nom ; sans lui, ce
  qui va mal vient en tête.
- Le portail a une recherche (`?q=`) sur le nom et l'identifiant.

Le tri, les états de fraîcheur et les libellés viennent du **même code** que la
ligne de commande — c'est délibéré. Deux vues qui les recalculeraient séparément
finiraient par ne plus dire la même chose, et personne ne remarquerait l'écart
tant qu'il serait petit. Un test refuse que l'une des deux les réécrive.

Droit : `read:get:gpo`, comme en ligne de commande. La vue est réduite au
périmètre de l'appelant, et le nombre de lignes masquées est annoncé.

Le tri place devant ce dont on ne sait rien — les muettes —, puis les modules en
échec, puis les écarts ; ceux d'un compte font remonter sa machine. Un échec est visible et chiffré ; un silence ne dit rien,
et c’est pour cela qu’il passe en premier.

`gpo drift` ne masque **pas** les machines muettes : elles ont zéro écart
constaté parce que plus personne ne regarde, pas parce qu’elles sont saines. Il
retient aussi une machine dont **seul un compte** a un écart.

### Les GPO d'un compte : vérifiées à sa connexion *(TO-DO 135, 142)*

Le scope machine est vérifié par une boucle, à la cadence `gpo_refresh_minutes`.
Le scope **utilisateur** n'a pas de boucle : il est vérifié quand la personne
s'authentifie sur le poste — `ssh`, console, bureau, déverrouillage d'écran.

À la connexion, si la dernière vérification de ce compte sur ce poste date de
plus de **`gpo_user_check_minutes`** (5 min par défaut), l'agent compare ce que
la politique a posé à ce qui s'y trouve, et **repose ce qui manque avant que la
session ne s'ouvre**. En deçà, il ne vérifie pas.

```bash
settings set gpo_user_check_minutes 1     # pendant une recette
settings reset gpo_user_check_minutes     # retour à cinq minutes
```

Ce qui est vérifié dans un dossier personnel :

| Posé par | Vérifié | Un écart |
|---|---|---|
| `file_deploy`, `templated_file_deploy` | le fichier entier : contenu et droits | supprimé, modifié, droits changés, remplacé par un lien |
| `user_env` | `.vaultaire_env` en entier, et **le bloc** de chargement dans `.bashrc`, `.profile`… | fichier modifié ; bloc retiré ou modifié |
| `user_ssh_client_config` | **le bloc** de l'alias dans `~/.ssh/config` | bloc retiré ou modifié |
| `user_cron` | les deux unités systemd, et **l'activation** du timer | supprimées, modifiées ; timer désactivé ou masqué |
| `user_git_config` | **les clés** posées dans `~/.gitconfig`, une à une | clé retirée, valeur changée |
| `user_password_policy` | la durée maximale et le délai d'avertissement (`chage`) | valeurs changées |
| `file_acl`, `user_shell`, `user_group_membership` | l'état, par la commande système | ACL retirée, shell changé, groupe quitté |

Le reste d'un `.bashrc`, d'un `~/.ssh/config` ou d'un `~/.gitconfig` appartient à
la personne : y ajouter un alias, un hôte ou une clé **n'est pas un écart**.

**Une valeur par personne** *(2.3, TO-DO 211)*. Dans la valeur d'un module
`user_git_config` ou `user_env`, ces marqueurs sont remplacés sur le poste,
pour chaque compte : `%u` (compte court, `alice`), `%U` (`alice@acme.lan`),
`%d` (domaine), `%n` (prénom et nom de l'annuaire), `%m` (adresse de
messagerie), `%%` (un `%`). Exemple : `user.name` = `%n`, `user.email` = `%m`.
Un autre marqueur, ou un `%` final, est refusé à l'enregistrement. Un compte
sans nom ou sans adresse dans l'annuaire fait échouer le module qui demande
`%n` ou `%m` — rien n'est écrit. Changer le nom ou l'adresse d'un compte lui
redistribue la politique.

**Un module sans objet sur le poste** *(2.3)* : `selinux_mode` sur Debian ou
Ubuntu est rapporté **ignoré**, pas en échec. Un module dont l'effet n'existe
pas (règle d'audit sans auditd, serveurs NTP sur une machine à chrony) est en
**échec**, avec la raison — jamais « appliqué ».

*(TO-DO 163.)* `user_git_config`, `user_password_policy` et l'activation de
`user_cron` n'étaient pas vérifiés. Deux limites voulues : le **changement forcé**
du mot de passe à la prochaine connexion n'est pas surveillé — il s'éteint quand
la personne obéit, ce ne serait pas un écart ; et pour un timer, seul ce dont on
est sûr est un écart (lien disparu, ou masqué). Autre chose à sa place est
« non vérifiable ».

**Dans `gpo status`**, la ligne d'un compte passe à `ok (N)` dès sa première
connexion, et y revient après chaque correction. Le résumé du parc ne dit plus
« toutes à jour » quand une portée n'a jamais été vérifiée :

```text
3 machine(s) : 1 avec une portée jamais vérifiée.
```

> **Après la mise à jour de l'agent**, la première connexion de chaque compte
> rejoue une fois tous ses modules — c'est ce qui fait entrer ses fichiers dans
> l'inventaire. Le journal de l'agent le dit. Les modules d'une GPO en `audit`
> ne sont pas rejoués. Cela s'est produit en 2.2, et se reproduit **une fois** en
> 2.3 pour les trois modules ci-dessus.

La création et l’édition des GPO restent en [§5.6](#56-gpo) et dans l’interface web.

---

## 21. cluster — Nœuds du parc

```bash
cluster list                  # tous les nœuds enregistrés
cluster list <role>           # nœuds actifs d'un rôle
cluster show <nœud>           # la fiche d'un nœud : accès, rotation, sessions d'un core
cluster maintenance <nœud> <on|off> [--confirm]   # hors de toutes les listes, sans quitter le cluster
cluster purge <nœud> [--etalement <s>]           # vide un core ou un proxy en maintenance de ses sessions
cluster forget <nœud>         # oublie un nœud hors ligne, sans attendre le délai de purge
cluster purge-delay           # délai avant suppression d'un service ou d'un nœud parti
cluster purge-delay <heures>  # règle ce délai (0 désactive la purge)

cluster metrics-retention           # conservation des mesures remontées par les nœuds
cluster metrics-retention <jours>   # la règle (0 conserve sans limite)

cluster expose <noeud> <adresse> [port]   # par où les AGENTS joignent ce nœud
cluster expose <noeud> --clear            # retire la déclaration
cluster priority <noeud> <valeur>         # ordre de service
cluster rotation <noeud> <in|out>         # annoncer ce nœud aux agents, ou non

cluster refresh <computeur_id>            # la machine redemande la liste des nœuds
cluster refresh -g <groupe>               # les machines d'un groupe
cluster refresh --all                     # toutes les machines connectées

cluster relais <proxy>                    # ce que ce proxy expose, vers quoi, et son état
cluster relais <proxy> set <nom> [options]   # ajoute un relais, ou change celui qui porte ce nom
cluster relais <proxy> remove <nom>       # retire un relais
cluster relais <proxy> release            # rend la main au fichier du proxy
```

### Dire à un nœud par où on le joint

Un nœud déclare l'adresse qu'il voit de **lui-même**. Derrière une redirection
NAT, dans un conteneur ou sur un hôte à plusieurs interfaces, ce n'est pas celle
par laquelle le parc l'atteint — et il n'a aucun moyen de le savoir, puisqu'il ne
voit pas son infrastructure de l'extérieur. Il annonce alors une adresse privée,
que le serveur distribue à toutes les machines, et que personne ne peut joindre.

```bash
cluster expose proxy-paris 203.0.113.5 16666
cluster expose proxy-paris 203.0.113.5        # adresse seule : le port ne change pas
cluster expose proxy-paris --clear            # retour à ce que le nœud annonce
```

L'adresse accepte une **IP ou un nom DNS**. Un nom permet de faire porter une
bascule d'adresse par le DNS sans repasser sur le nœud ; l'authentification du
nœud tient à son empreinte de clé, pas à son adresse.

Le **port est facultatif et indépendant** : ne pas le donner ne l'efface pas.
Sans cela, corriger une adresse remettrait à zéro le port réglé la semaine
précédente. Seul `--clear` retire les deux.

La déclaration l'emporte sur ce que le nœud annonce, et c'est elle que reçoivent
les agents. `cluster list` montre les deux : **ACCÈS AGENTS** est ce qui est
distribué, **VU PAR LE NŒUD** ce que la machine rapporte — renseigné seulement
quand il diffère, parce que c'est leur écart qu'on cherche quand une connexion ne
passe pas.

### Ce que porte un core *(TO-DO 148)*

La colonne **SESSIONS** de `cluster list` porte ce qu'un **core** publie de
lui-même, à chacun de ses battements : ses sessions vivent dans sa mémoire, et
aucun autre core ne les voit.

```
SESSIONS   42 m · 3 c · 2 p   42 machines au tunnel ouvert (une machine compte une fois),
                              3 sessions de compte de l'annuaire, 2 poignées de main en cours
```

`cluster show <nœud>` en donne le détail — dont le nombre de **tunnels**, plus
grand que celui des machines quand des `--fetch-key` de sshd sont en cours — et
l'**âge** de la mesure. Les sessions SSH ouvertes sur les postes ne sont pas des
« sessions de compte » : elles passent dans le tunnel de leur machine.

La colonne est vide pour un proxy, et pour un core qui n'a rien publié depuis
trois battements (trois minutes au moins) : un core arrêté, ou d'une version
antérieure. Jamais zéro par défaut — un nœud qu'on croirait vide est celui
qu'on purgerait. Mesure **déclarative**, comme celle des relais : elle
s'affiche, elle n'ordonne pas la liste servie aux agents. Les lignes vont dans
la même table que les mesures des proxies, purgée par `cluster
metrics-retention`.

### Maintenance, purge, oubli *(TO-DO 146 et 147)*

**`cluster maintenance <nœud> on`** retire le nœud de **toutes** les listes : celle
des agents, celle des proxies (et donc les cibles `source: cores` de leurs relais),
celle des services. Il reste dans le cluster, continue de battre, et `cluster
list` le marque `· maint.`. Sa rotation et sa priorité ne sont pas touchées : `off`
le rend tel qu'il était.

> ⚠️ Le **dernier core** servi ne passe en maintenance qu'avec `--confirm` (ou le
> bouton Confirmer de la page) : sans lui, un poste qui redemande sa liste n'a
> plus que son fichier de configuration.

Les sessions déjà ouvertes **restent** sur un nœud en maintenance. **`cluster
purge <nœud>`** les déplace — sur un core ou un proxy en maintenance :

1. à son prochain battement, le core demande à chaque machine connectée de
   redemander sa liste, en **nommant** le nœud à quitter *(TO-DO 216)* : un agent
   à jour le quitte dans les 20 s (délai tiré au hasard, pour ne pas faire
   reconnecter tout un site d'un coup) et le place en dernier de sa liste
   pendant 15 minutes — il y revient seulement s'il n'a rien d'autre ;
2. une minute après, le reste est fermé, étalé sur 60 s (`--etalement <s>`, de 0
   à 3600) pour ne pas faire reconnecter un site dans la même seconde.

Les sessions du **portail** et de l'**API** ne sont pas touchées : on purge depuis
la page du core qu'on vide. Suivi : `cluster show <nœud>` (purge en cours, puis
terminée avec le nombre de sessions fermées ; le compteur SESSIONS descend). Un
agent qui ne connaît que son fichier de configuration peut revenir : il se voit
dans le compteur.

**Sur un proxy** *(TO-DO 176)*, ce sont les **cores** qui purgent : les sessions
relayées vivent chez eux, avec pour source l'adresse du proxy. Chaque core fait
les deux temps ci-dessus sur la part qui lui arrive par ce proxy — reconnue par
l'adresse que le proxy déclare **et** celle que le core voit à son battement. La
session du proxy lui-même reste ouverte : il bat toujours. `cluster show
<proxy>` cumule les sessions fermées par tous les cores.

> ⚠️ Derrière un **NAT**, d'autres machines qui sortent par la même adresse que le
> proxy sont fermées aussi. Elles se reconnectent aussitôt, à un nœud de leur
> liste.

**`cluster forget <nœud>`** retire un nœud parti sans attendre le délai de purge
(24 h) : un proxy de test démonté, par exemple. Refusé tant que le nœud est en
ligne ou a battu depuis moins de trois minutes. Partent avec lui : son adresse
déclarée, sa priorité, son affinité, sa maintenance et les relais que le core lui
demandait — le compte rendu les nomme. S'il revient, il se réinscrit seul, aux
valeurs par défaut.

### Ce qu'un proxy relaie

Les colonnes **RELAIS** et **TRAFIC** de `cluster list` portent ce que le nœud a
remonté de lui-même, à la cadence de son battement (20 s).

```
RELAIS   3/128 ✗7     3 connexions en cours, 128 relayées depuis le démarrage
                      du proxy, 7 qui ne sont pas passées
TRAFIC   1,4 Gio      les deux sens confondus
```

Le compteur `✗` n'apparaît que s'il est non nul. Il additionne deux causes qui ne
se règlent pas de la même façon — « aucune cible joignable » et « plafond
atteint » : **Admin → Cluster**, fiche du nœud, les sépare et donne le détail
**par relais** (Ducky, HTTPS, LDAPS), ce que l'agrégat ne peut pas dire.

Les deux colonnes sont vides pour un core — il ne relaie rien — et pour un proxy
qui n'a rien remonté depuis plus de trois minutes. C'est voulu : un compteur de
connexions actives vieux d'une heure ne décrit plus rien, et l'afficher se lirait
comme l'état courant.

> **Ces mesures sont montrées, elles n'ordonnent rien.** Un nœud décide de ce
> qu'il déclare : faire dépendre l'ordre de la liste servie aux agents d'un
> chiffre qu'il choisit lui-même reviendrait à le laisser attirer le parc vers
> lui. L'ordre reste celui de l'affinité, de la priorité et de l'état.

La conservation de ces mesures se règle avec `cluster metrics-retention`
(30 jours par défaut).

### Affinité — quel nœud sert quel site

```bash
cluster affinity proxy-paris paris          # les agents du groupe paris le reçoivent en tête
cluster affinity proxy-paris paris lyon     # remplace la liste précédente
cluster affinity proxy-paris --none         # retire toute affinité
```

Sans affinité, tous les agents reçoivent la même liste : rien ne dit qu'un proxy
appartient à un site, et les agents de Lyon peuvent être servis par le proxy de
Paris.

**Ordre servi** : proxies affins, autres proxies, cores affins, autres cores —
puis la priorité, puis le nom.

> **Préférence, pas exclusivité.** Les autres nœuds restent dans la liste, en
> queue. C'est ce qui fait qu'un site dont le proxy est tombé se rabat sur un core
> au lieu de n'avoir plus personne à joindre.

L'affinité passe **avant** la priorité, et c'est voulu : la priorité est un
réglage global. Si elle l'emportait, un proxy mis en tête pour un site passerait
devant le proxy local de tous les autres.

Pour vérifier ce qu'une machine reçoit réellement : `get -c <computeur_id>
--targets`, ou la fiche de la machine dans **Admin → Machines**.

### Ordre et rotation

```bash
cluster priority proxy-paris 10     # plus petit = servi plus tôt
cluster rotation proxy-paris out    # retiré de la liste distribuée
cluster rotation proxy-paris in     # remis
```

`0` en priorité vaut « sans préférence » et se range **après** les valeurs
explicites : sinon, donner une priorité à un seul nœud le reléguerait derrière
tous les autres.

> `rotation out` n'est **pas** un contrôle d'accès. Le nœud disparaît de la liste
> distribuée ; il reste joignable pour qui connaît son adresse. C'est le pare-feu
> qui protège un core. Ce drapeau sert à sortir un nœud pour maintenance sans le
> désenregistrer — ce qui le ferait disparaître des vues de supervision au moment
> précis où on le surveille.

### Faire prendre en compte un changement tout de suite

```bash
cluster refresh poste-042        # une machine
cluster refresh -g paris         # les machines d'un groupe
cluster refresh --all            # toutes les machines connectées
```

Chaque machine redemande la liste des nœuds **toutes les 30 minutes** par défaut
(réglage `node_list_refresh_minutes`, `settings set`). C'est le délai maximal
entre un `cluster expose`, `priority` ou `rotation` fait ici et sa prise en
compte par un poste. Acceptable en régime normal, beaucoup trop long pendant une
bascule de cluster : `cluster refresh` demande l'actualisation **maintenant**.

Si le nœud que la machine utilise n'est plus le mieux placé, elle **rouvre son
tunnel** sur celui qui l'est. À priorité égale elle ne bouge pas : basculer entre
deux nœuds équivalents ne gagne rien et coûte une coupure.

> **Une machine hors ligne n'est pas une erreur.** Elle ne reçoit rien et rien
> n'est mis en attente pour elle : elle relira sa liste à sa reconnexion. Le
> compte-rendu de `--all` et `-g` distingue les machines jointes, hors ligne, et
> hors de votre périmètre.

Ce droit est celui de la **machine** (`write:update:client` sur ses domaines),
et non `write:cluster` : l'action ne modifie rien du cluster, elle engage un
poste. Un délégué peut donc rafraîchir les machines qu'il administre, et
seulement celles-là. Même raisonnement que `gpo refresh`.

Ces trois réglages sont des **décisions d'administrateur** : un nœud qui
redémarre ne les écrase pas. Ils exigent `write:cluster` et laissent une trace
`SECURITY`. Les mêmes champs sont éditables depuis **Admin → Cluster** : cliquez
un nœud de la liste pour ouvrir sa fiche.

**Ils survivent à une absence.** Un nœud muet passe **hors ligne** au bout d'une
minute — il quitte la liste servie aux agents — mais sa ligne et ses réglages
restent. Il n'est **oublié** qu'après le délai de `cluster purge-delay` (24 h par
défaut, 0 = jamais) ; ses réglages partent alors avec lui. Jusqu'au TO-DO 85,
cet oubli intervenait au bout de **cinq minutes** : une veille ou un redémarrage
lent suffisait à perdre l'adresse publique, le port et la priorité.

Un **core** dont la ligne a disparu (oubli, base réinitialisée) se réenregistre
de lui-même au battement suivant, et le journal le dit. Un **proxy** aussi,
depuis le TO-DO 109 : le core répond à son battement par un **refus** qui nomme
la cause, et le proxy se réenregistre à son tour de battement suivant — une
vingtaine de secondes —, sans redémarrage. Ses réglages d'exposition, eux, sont partis avec la ligne — ce que
le core lui demande d'**exposer** (ses relais, ci-dessous) est gardé à part et
lui revient.

### Décider ce qu'un proxy expose *(TO-DO 141)*

```bash
cluster relais proxy-paris
cluster relais proxy-paris set nexus --type https --ecoute :8843 --source service:vaultaire_nexus
cluster relais proxy-paris set ldaps --type ldaps --ecoute :1636
cluster relais proxy-paris set nexus --max 200        # un seul réglage : le reste ne change pas
cluster relais proxy-paris remove nexus
cluster relais proxy-paris release
```

Les relais d'un proxy — Ducky, HTTPS, LDAPS, leur port, leurs cibles, leurs
plafonds — se lisent et se changent ici, ou sur **Admin → Cluster**, fiche du
proxy. Le proxy applique **sans redémarrer** et sans couper les tunnels en
cours, puis dit ce qu'il a obtenu :

| État | Ce que cela veut dire |
|---|---|
| **demandé** | le core le veut ; le proxy n'a pas encore rendu compte |
| **appliqué** | le proxy l'a ouvert, avec cette configuration |
| **refusé** | le proxy ne peut pas — port déjà pris, port bas sans le droit ; le motif est le sien |
| **du fichier** | le core ne pilote pas ce proxy : le relais vient de son `config.yaml` |

| Option de `set` | Valeur |
|---|---|
| `--type` | `ducky`, `https`, `ldaps` — obligatoire à la création |
| `--ecoute` | `[adresse]:port` |
| `--source` | `cores`, `liste`, `service:<type>` |
| `--adresses` | `hôte:port,hôte:port`, pour `--source liste` |
| `--port-cible` | port à joindre sur les cores (636 en `ldaps`) |
| `--delai`, `--inactivite` | secondes : pour joindre une cible ; de silence avant fermeture |
| `--max`, `--max-par-source` | connexions simultanées : au total ; par adresse cliente |

- La **première écriture prend la main** : le core repart de ce que le proxy
  fait tourner, puis sa liste fait foi. `release` la rend au fichier du proxy.
- Le relais **Ducky** ne se retire pas et ne change pas de port : c'est celui
  que le proxy a annoncé au cluster. **LDAP en clair** et HTTP en clair ne se
  relaient pas.
- Un proxy joint par ce core applique dans la seconde ; un proxy raccordé à un
  autre core, ou hors ligne, à son prochain compte rendu (un par minute).
- Un proxy dont le fichier porte `pilotage_par_le_core: false` rend compte et
  **refuse** toute liste : la commande le dit.

**Droits** : `read:cluster` pour consulter, **`write:relay`** pour changer — une
clé distincte de `write:cluster`, parce qu'elle ouvre et ferme des ports sur une
machine d'un autre site. Chaque écriture laisse une ligne `SECURITY` avec l'état
avant et après. Détail : [`proxy/pilotage.md`](../proxy/pilotage.md).

La colonne **VERSION** porte ce que le nœud déclare de lui-même. Elle contenait
auparavant le TYPE du programme, écrit en dur côté serveur — que la colonne
RÔLE affiche déjà.

La colonne **SDK** est vide pour un core : il n'embarque pas le socle réseau.
C'est lui qui juge les clients, il ne partage pas leur socle.

Un nœud qui n'a jamais déclaré sa version affiche « — » : il tourne une version
antérieure à ce dispositif, ou il ne s'est pas réenregistré depuis.

## 22. settings — Durées d'exploitation

Les périodes des boucles du serveur : vérification des machines, purge des
sessions, battement et nettoyage du cluster, balayage des services, durée d'une
session web, synchronisation des groupes.

```bash
settings list                  # les durées, leur valeur et leur défaut
settings set <clé> <valeur>    # règle une durée
settings set <clé> <valeur> --confirm   # la pose malgré un avertissement (ci-dessous)
settings reset <clé>           # la ramène à son défaut codé
```

| Clé | Unité | Défaut | Ce qu'elle gouverne |
|---|---|---|---|
| `check_online_minutes` | min | 2 | vérification des machines en ligne — et, par dérivation, ce qui ferme un tunnel muet (voir ci-dessous) |
| `ducky_session_purge_minutes` | min | 5 | purge des sessions Ducky expirées |
| `cluster_heartbeat_seconds` | s | 30 | battement du nœud vers le cluster |
| `cluster_cleanup_seconds` | s | 30 | mise hors ligne des nœuds silencieux |
| `service_sweep_seconds` | s | 60 | balayage des services hors ligne |
| `web_session_minutes` | min | 30 | durée d'une session du portail |
| `web_session_purge_minutes` | min | 5 | purge des sessions web expirées |
| `group_sync_minutes` | min | 60 | synchronisation des groupes du domaine sur les machines |
| `gpo_refresh_minutes` | min | 60 | rafraîchissement des GPO sur les machines — voir [§20](#20-gpo--application-et-conformité) |
| `gpo_user_check_minutes` | min | 5 | délai minimal entre deux vérifications des GPO d'un même compte à sa connexion — voir [§20](#20-gpo--application-et-conformité) |
| `node_list_refresh_minutes` | min | 30 | rafraîchissement de la liste des cores et proxies sur les machines — voir [§21](#21-cluster--nœuds-du-parc) |
| `log_retention_days` | j | 30 | conservation du journal commun en base — voir [§24](#24-logs--journal-commun-des-cores) |
| `gpo_history_retention_days` | j | 90 | conservation des changements d'état d'application GPO — voir [§20](#20-gpo--application-et-conformité) |
| `log_purge_hours` | h | 24 | purge des lignes du journal plus anciennes que la conservation |

**Les valeurs vivent en base ; les défauts sont codés dans le serveur.** Un
changement prend effet au **prochain tour** de la boucle concernée — aucun
redémarrage, donc aucune coupure du parc pour ajuster une cadence.

`settings list` marque d'une étoile les valeurs écartées du défaut : c'est la
question qu'on se pose devant un serveur qu'on ne connaît pas.

**Droits** : `read:log` pour consulter, `write:server` pour régler.

> ⚠️ `web_session_minutes` fixe la fenêtre pendant laquelle un jeton volé reste
> utilisable. Les sessions **déjà ouvertes** gardent leur échéance : raccourcir
> la durée n'écourte pas les sessions en cours. Après un incident, c'est
> `kill -u` qu'il faut, pas ce réglage.

> ⚠️ `service_sweep_seconds` doit rester **inférieur** au seuil de péremption
> d'un battement, et `cluster_heartbeat_seconds` **nettement inférieur** : sinon
> un service tombé reste affiché en ligne, ou un nœud vivant est déclaré hors
> ligne entre deux battements.

> ⚠️ `check_online_minutes` entraîne **trois délais qui ne se règlent pas** *(TO-DO 110)* :
> le silence toléré sur un tunnel (deux battements plus une minute, cinq minutes
> au moins), la validité d'une session en base (un battement de plus, dix minutes
> au moins), et le délai après lequel un poste ferme lui-même un tunnel muet —
> que le core lui annonce à chaque battement. Jusque-là ces délais étaient fixes
> (5 et 10 min) : un battement de six minutes ou plus coupait tout le parc en
> boucle. **Un agent antérieur à la 2.2 garde ses dix minutes** : ne dépassez pas
> 8 tant que le parc n'est pas à jour.
>
> **Au-delà de 8, le réglage le vérifie** *(TO-DO 161)*. `settings set
> check_online_minutes 10` compte les machines dont la version déclarée est
> antérieure à la 2.2, ou inconnue (jamais déclarée, illisible), en nomme cinq
> avec leur version, et **ne change rien** :
>
> ```
> ⚠ Confirmation requise — check_online_minutes à 10 min : RIEN n'a été changé.
> 2 machine(s) : pc-b (2.1.4), pc-c (jamais déclarée) ne suivent pas cette cadence — …
> Mettez ces machines à jour, ou confirmez : « settings set check_online_minutes 10 --confirm ».
> ```
>
> Ce n'est pas un refus : `--confirm` (ou le bouton de la page des durées) pose
> la valeur, et une ligne `WARNING` du journal dit qui l'a assumée. Une base
> illisible demande aussi confirmation — ne pas pouvoir compter n'est pas
> compter zéro. `settings list` répète l'avertissement sous la valeur, tant que
> des machines ne suivent pas. Proxies et Nexus sont comptés comme les postes :
> ils emploient le même tunnel.

### Ce qui n'est pas ici

Les délais de **protocole** et de **sécurité** — échéances de lecture réseau,
fenêtre anti-rejeu de l'API, barème de la limitation des échecs
d'authentification — restent des constantes du serveur. Seul le **débit par
source de l'API** (`api.limite_rafale`, `api.limite_par_seconde`) se règle, dans
le fichier YAML : il dépend de la cadence des intégrateurs du parc. Ce ne sont pas des préférences d'exploitation mais des
propriétés du protocole : une échéance trop longue ouvre un déni de service,
trop courte casse les connexions lentes.

Les durées de l'**agent** vivent sur la machine du parc et relèvent des GPO.

> Le réglage `servercheckonlinetimer` du fichier YAML **n'est plus lu**. Une
> ligne laissée en place produit un avertissement au démarrage.

---

*Ce manuel est conçu pour être copié dans un wiki (sections, ancres, table des matières). En cas de désaccord avec `vlt <commande> -h`, c’est l’aide en ligne qui fait foi.*

---

## 23. version — Version du core

```bash
version    # version de ce core
```

Rend `2.1.0+g1939a3b (2026-08-14)` : la version **sémantique**, le **commit**
compilé, et la **date** du build.

**Aucun droit n'est exigé.** La commande ne lit ni la base ni l'annuaire — elle
rend une constante du binaire. C'est aussi la première chose qu'on demande
devant un comportement inattendu, et une commande de diagnostic qui exige un
droit est une commande qu'on ne peut pas taper au moment où on en a besoin.

### Lire la version du reste du parc

| | |
|---|---|
| une machine | `get -c <machine>` — agent et SDK |
| tous les agents, face à leur version attendue | `agent` — voir [§25](#25-agent--version-attendue-des-agents) |
| les nœuds du cluster | `cluster list` |

### `(build local)`

Un binaire compilé à la main, hors du script de build, l'affiche. Il ne porte ni
commit ni date, et **se reconnaît** ainsi dans l'inventaire du parc — c'est le
premier binaire qu'on cherche devant une machine qui se comporte mal.

### Aucun refus

Le core ne refuse aucun agent sur sa version. Il compare en deux endroits, pour
**prévenir**, jamais pour fermer : `settings set check_online_minutes` compte
les machines qui ne suivraient pas la cadence (TO-DO 161), et `agent` situe
chaque agent par rapport à la version **qu'on lui a fixée** (§25). Sans cible
posée, il n'annonce ni « à jour » ni « obsolète » : il ne sait pas ce qui existe
ailleurs, et l'inventer serait pire que se taire.

Une règle de comparaison de versions se trompe sur les cas limites, et se
tromper ici voudrait dire fermer la porte à un parc dont le seul outil de
réparation est l'agent qu'on vient de refuser.

---

## 24. logs — Journal commun des cores

Tous les cores écrivent leur journal dans **une même table de la base**, chaque
ligne signée du core qui l'a émise. Une seule commande — et une seule page du
portail, **Admin → Logs** — suffit donc pour lire tout le cluster, sans
deviner quel core a traité la requête.

```bash
logs --level WARNING --since 2h                  # ce qui ne va pas depuis deux heures
logs --core core-2 --since 2026-09-24            # un seul core, depuis minuit
logs --code VLT-AUTH001 --since 3j               # un code précis, trois jours
logs --since "2026-09-24 08:00" --until "2026-09-24 12:00"
logs --per-page 200 --page 2                     # la page suivante, plus ancienne
```

| Option | Rôle |
|---|---|
| `--level` | **seuil** : `WARNING` rend WARNING, ERROR et CRITICAL |
| `--core` | un seul core, par son nom — celui de `cluster list` |
| `--code` | un code d'erreur, ex. `VLT-DB001` |
| `--since` | début, **inclus** : `30m`, `2h`, `3j`, `2026-09-24`, `2026-09-24 14:30` |
| `--until` | fin, **exclue**, mêmes formes |
| `--page` | 1 = la plus récente |
| `--per-page` | 50 par défaut, 500 au plus |

`logs` tapé seul affiche l'aide, comme toutes les commandes : pour la dernière
page sans filtre, `logs --page 1`.

La ligne **la plus récente est en haut**. Quand une suite existe, la réponse
donne la commande exacte pour l'afficher. Les dates absolues de la ligne de
commande sont à l'heure **du core** ; le portail, lui, envoie l'heure du
navigateur avec son fuseau.

Une option inconnue est **refusée**, pas ignorée : `--sinec 2h` rendrait sinon
tout le journal en laissant croire qu'il a été filtré.

**Droit** : `read:log` — le même que la page du portail et `settings list`. Il ne
se délègue pas par domaine : une ligne de journal n'appartient à aucun domaine.

### Ce qui est en base, et ce qui n'y est pas

- **Tout sauf DEBUG.** Le DEBUG reste sur la sortie standard du core (mode
  `debug`) : c'est le niveau le plus bavard, et on ne l'allume que pour un
  diagnostic.
- Les toutes premières lignes du démarrage — lecture de la configuration,
  ouverture de la base — sont émises avant que le core ne sache écrire en base.
  Elles ne sont que sur sa sortie standard.
- Une ligne met **au plus une seconde** à apparaître : les cores écrivent par
  lots.

### Quand la base ne répond pas

La commande le **dit** en tête de réponse, et montre à la place la mémoire du
core qui répond : ses 10 000 dernières lignes, **lui seul**. Le filtre et la
pagination s'y appliquent de la même façon.

Un core qui n'arrive pas à écrire en base — base arrêtée, emballement — perd ces
lignes pour la base et les garde sur sa sortie standard. Il le signale une fois
par minute par un `WARNING` de code `VLT-LOG001`, qui dit combien de lignes
manquent : un trou dans le journal commun se lit comme un trou, pas comme une
période calme.

### Conservation

```bash
settings set log_retention_days 90    # garder trois mois
settings set log_purge_hours 6        # purger toutes les six heures
```

Chaque core purge au **démarrage**, puis à la cadence de `log_purge_hours`. La
conservation va de 1 à 365 jours, 30 par défaut. Pas de « garder tout » : une
table de journaux sans borne remplit le disque de la base, et emporte
l'annuaire avec elle.

La sortie standard des cores (`docker logs`, `journalctl`) et les fichiers de
`/var/log/vaultaire/` ne sont **pas** concernés : ils gardent leur propre
rétention.

---

## 25. agent — Version attendue des agents

*(TO-DO 111.)* Ce que chaque agent **déclare** (`02_12`), face à ce qu'on
**attend** de lui.

```bash
agent                                    # tout le parc (read:log)
agent -g <groupe>                        # les agents d'un groupe (read:log)
agent target <version|none>              # défaut du parc (write:server)
agent target -g <groupe> <version|none>  # cible d'un groupe — un anneau (write:server)
agent pin <computeur_id> <version|none> [--downgrade]  # dérogation d'une machine ; --downgrade : rétrogradation durable (write:server)
agent update <computeur_id> [--downgrade] # relance une machine (write:server)
agent depot <nom|none>                   # dépôt Nexus nommé dans les ordres (write:server)
```

`agent` tapé seul affiche la vue — c'est la seule commande dont la forme nue
n'est pas l'aide ; `agent -h` donne l'aide.

```
Défaut du parc   : 2.3.0
Cibles de groupe : pilote 2.4.0

MACHINE    COMPUTEUR ID  DÉCLARÉE  ATTENDUE                ÉTAT
pilote-1   a1b2…         2.3.0     2.4.0 (groupe pilote)   ⚠ en retard
web01      c3d4…         2.3.0     2.3.0 (parc)            à jour
fragile    e5f6…         2.3.0     2.2.0 (dérogation)      en avance

3 agent(s) : 1 en retard, 1 en avance, 1 à jour
```

### D'où vient la version attendue

| Niveau | Où | Rôle |
|---|---|---|
| machine | `agent pin` → `id_logiciels.agent_target_version` | dérogation : le poste qu'on fige |
| groupe | `agent target -g` → `groups.agent_target_version` | **le niveau ordinaire** — les anneaux |
| parc | `agent target` → `server_settings` | le défaut |

Pour chaque agent : sa **dérogation**, sinon **la plus haute** des cibles de
ses groupes, sinon le **défaut du parc**, sinon **aucune**. La plus haute
l'emporte entre groupes : une machine du groupe pilote et du groupe général
doit recevoir la version du pilote. Le cas inverse — le poste qu'on laisse
derrière — est celui de `pin`. Pour figer une machine là où elle est :
`agent pin <id> <sa version actuelle>`.

**Sans cible, aucune mise à jour.** C'est le défaut : une installation en
service ne voit rien changer tant que personne n'a posé de cible.

### Les états

| État | Sens |
|---|---|
| **en retard** | la version déclarée précède l'attendue |
| **inconnue** | une cible s'applique, mais la version déclarée est vide ou illisible — comptée avec ce qui est à traiter |
| **en avance** | la machine déclare plus récent : elle ne sera jamais rétrogradée sans ordre explicite |
| **à jour** | |
| **sans cible** | rien ne s'applique, rien ne sera fait |

### Les versions acceptées

Trois nombres : `2.3.1`, ou `v2.3.1` (rangée `2.3.1`). Refusées : `2.3`
(2.3.0, ou une saisie tronquée ?), `2.3.1-rc1` (une pré-version se lirait
comme la version finale), `2.3.1+g…`. `none` (ou `--none`) retire la cible.

### Droits

`read:log` pour lire, `write:server` pour écrire, **portée globale** — les clés
de `gpo signature` et de `mfa ducky`. Une machine appartient à des groupes de
plusieurs domaines, et la plus haute de leurs cibles l'emporte : un délégué qui
poserait une cible sur son groupe déciderait aussi pour les machines qu'un
autre domaine partage avec lui.

### L'ordre, et le compte rendu *(TO-DO 115, 116)*

Chaque agent qui a un ordre le reçoit : il le **demande** à chaque connexion, et
le core qui le tient le lui **pousse** dans la minute qui suit une écriture de
cible. Il en **rend compte** — colonne `DERNIER COMPTE RENDU` :

| Compte rendu | Sens |
|---|---|
| `installe` | la version est en place — porte de santé franchie |
| `echec` | tentée, revenue en arrière (le motif dit pourquoi) |
| `refuse` | rien touché — rétrogradation non demandée, signature, empreinte, module qui ne se charge pas, nouveau binaire qui refuse de démarrer |
| `non_pris_en_charge` | l'agent ne sait pas se mettre à jour : agent Windows (TO-DO 118), ou agent Linux hors systemd |

**Ce que fait un agent Linux** qui reçoit l'ordre : il attend un tirage de 0 à
2 min (pour que le parc ne télécharge pas d'un coup), télécharge le paquet de sa
famille dans le dépôt, vérifie la signature du cluster et chaque empreinte,
éprouve les modules (`ldd`) et le nouveau binaire (`--check`), puis bascule par
un programme détaché, redémarre, et passe une **porte de santé** de 3 min au
plus — service stable, tunnel rétabli, socket PAM qui répond. Sinon il remet
l'ancienne version. Le compte rendu arrive **à la fin**, quelques minutes après
l'ordre ; un dépôt injoignable n'en donne aucun, et l'ordre sera redonné. Détail
et journaux :
[Agent_configuration_et_debug.md § 4](../exploitation/Agent_configuration_et_debug.md).

Une machine dont le dernier compte rendu **pour cette version** est un échec ne
reçoit plus l'ordre : elle retenterait à chaque reconnexion. **`agent update
<machine>`** efface le compte rendu et pousse l'ordre — le geste « j'ai corrigé,
réessaie ».

**Rétrograder** — une machine en avance n'est jamais ramenée d'office, et
l'agent refuse toute version inférieure à la sienne sans ordre explicite. Deux
chemins :

- **`agent pin <machine> <version> --downgrade`**, durable *(TO-DO 204)* : la
  dérogation porte le drapeau, et la machine reçoit l'ordre de rétrograder à
  sa **prochaine demande**, quel que soit le core qui la tient — même
  déconnectée au moment où on le tape. Le drapeau tombe quand elle rend
  `installe` pour cette version ; une rétrogradation en échec n'est pas
  retentée à chaque connexion (`agent update` la relance). `vlt agent` marque
  la ligne « ↓ rétrogradation ». **Jamais** par une cible de groupe ni de parc :
  ramener un anneau entier par erreur ne doit pas tenir en une commande.
- `agent update <machine> --downgrade` : poussé **maintenant**, à une machine
  connectée au core où on le tape (`status -c`).

Chaque ordre de rétrogradation est journalisé en `SECURITY`, côté core et côté
agent.

**Le dépôt** nommé dans les ordres : `releases` par défaut, `agent depot <nom>`
pour un autre. Il doit exister, de type `vaultaire` et public, sur chaque Nexus.
Le paquet signé s'y verse depuis le binaire du core, sur chaque Nexus enrôlé
d'un geste : `vaultaire_serveur --publish-package <archive>`, avec un jeton
`nxs_` passé par `VAULTAIRE_NEXUS_TOKEN` *(TO-DO 206)* — voir
`docs/exploitation/Releases.md`, « Le dépôt du parc ».

**Clés des paquets** *(TO-DO 207)* : la ligne d'en-tête « Clés des paquets : jeu
n°3 (2 clé(s)), rotation ajoutée — 37 agent(s) Linux sur 40 le tiennent » suit
une rotation de la clé de signature. La rotation se fait avec le binaire du
core (`--pkg-key rotate-add`, `rotate-switch`, `rotate-retire`) — voir
`docs/exploitation/Releases.md`, « Faire tourner la clé ».

### La configuration système *(TO-DO 117)*

À chaque démarrage — et après la porte de santé d'une mise à jour, jamais
pendant —, un agent Linux remet à la version de son code les fichiers que
l'installation a écrits : les piles PAM `login`, `sshd` et `gdm-password`,
`sshd_config`, `nsswitch.conf` et la liste masquée de l'écran de connexion.
Chaque fichier porte un marqueur `# vaultaire-conf v<N>` ; à jour ou **en
avance** (après une rétrogradation), il n'est pas touché. Sinon : sauvegarde
`<fichier>.vaultaire-bak-<horodatage>` à côté de lui, contrôle — `sshd -t` pour
`sshd_config`, la porte de secours des comptes locaux pour une pile PAM —, puis
écriture atomique. Les trois piles sont écrites toutes ou aucune ; les autres
fichiers, chacun pour soi.

Colonne **CONFIGURATION** de `agent` :

| Valeur | Sens |
|---|---|
| `conforme` | tous les fichiers à la version de l'agent |
| `réconciliée` | des fichiers ont été réécrits au dernier démarrage (le motif les nomme) |
| `⚠ écart` | un contrôle a refusé : **rien n'a été écrit** pour le fichier en cause — détail sous la table |
| `désactivée` | `"reconcile_system_config": false` dans `client_conf.json` de la machine |
| `—` | aucun compte rendu : agent d'avant le 117 |

Un écart peut aussi venir de ce que **sshd applique** *(TO-DO 209)* : après
chaque passage, l'agent compare `sshd -T` au bloc de Vaultaire. Une ligne lue
avant le bloc (un `UsePAM no` ou un `Include` remis en tête de `sshd_config`)
l'emporte sur lui ; le motif la nomme — « usepam no (attendu yes) — imposé par
sshd_config:1 » — et rien n'est écrit.

Sur la machine : `vaultaire_client --config-status` dit, sans rien écrire, où en
est chaque fichier, et ce que sshd applique.

### Ce qui n'est pas encore là

L'agent **Windows** répond `non_pris_en_charge` (TO-DO 118). En SELinux
**enforcing**, la préparation d'une mise à jour et la réconciliation seraient
refusées (TO-DO 203) : laisser le domaine de l'agent permissif, le défaut.

Ni les proxies, ni Nexus, ni l'interface web n'y figurent : ils déclarent une
version (`cluster list`, `get -c`), mais ne demanderont jamais d'ordre de mise à
jour. `agent pin` refuse de les viser.

### Sur le portail

**Clients** : la colonne **Version** donne la version déclarée et, pour un
agent, un badge « état · version attendue », rouge sur un écart. En dessous,
le dernier compte rendu de mise à jour et un badge **configuration :
conforme / réconciliée / écart** (rouge sur un écart), le motif au survol
*(TO-DO 205)*. Sans `read:log` sur `*`, la colonne montre la version déclarée
seule.

Un agent **en retard** (ou de version illisible) porte un bouton **Relancer** :
c'est `agent update <machine>` — le dernier compte rendu est effacé, l'ordre
poussé si la machine est connectée à ce core, sinon donné à sa prochaine
connexion. Le bouton n'apparaît qu'à qui porte `write:server` sur tout le parc
(l'action est de portée globale). Pas de rétrogradation depuis le portail :
`agent pin <machine> <version> --downgrade` en ligne de commande.
