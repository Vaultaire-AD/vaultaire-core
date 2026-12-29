# GPO Vaultaire — fonctionnement et extension

> **Public : développeurs.** Modèle déclaratif, catalogue de modules, ajout d'un module.
> Pour l'usage au quotidien, voir [`docs/Utilisation/`](../../Utilisation/).

Document de développement. Pour l'usage des commandes, voir
[MAN.md](../../Utilisation/MAN.md) §5.6. Pour le protocole réseau, voir
[le chapitre 5 du protocole](./ducky-network/05-gpo/README.md).

---

## Table des matières

1. [Le principe en une page](#1-le-principe-en-une-page)
2. [Vocabulaire](#2-vocabulaire)
3. [Où vit quoi](#3-où-vit-quoi)
4. [Cycle de vie complet](#4-cycle-de-vie-complet)
5. [Le catalogue de modules](#5-le-catalogue-de-modules)
6. [Les restrictions](#6-les-restrictions)
7. [Les empreintes](#7-les-empreintes)
8. [Garanties de sécurité](#8-garanties-de-sécurité)
9. [Ajouter un module](#9-ajouter-un-module)
10. [Ajouter un champ à un module existant](#10-ajouter-un-champ-à-un-module-existant)
11. [Rendre un champ éditable en base](#11-rendre-un-champ-éditable-en-base)
12. [Ajouter un type de contenu](#12-ajouter-un-type-de-contenu)
13. [Diagnostic](#13-diagnostic)

---

## 1. Le principe en une page

Une GPO Vaultaire **ne contient jamais de code**. Elle est une liste de
**modules** choisis dans un catalogue figé côté serveur, chacun paramétré par
les seuls champs décrits dans son schéma.

C'est la différence de fond avec l'ancien modèle, qui stockait une commande
shell par distribution et la faisait exécuter en root par l'agent. Un
administrateur — même compromis — ne peut désormais pousser que des
combinaisons de briques auditées.

```
        SERVEUR                                    AGENT (client)
┌──────────────────────────┐              ┌───────────────────────────┐
│ catalogue de modules     │              │ registre d'appliqueurs    │
│   (code, core/gpo)       │              │   (code, client/gpo)      │
│                          │              │                           │
│ restrictions             │  05_XX       │ état local                │
│   (base, éditables)      │ ───────────► │   applied_policies.json   │
│                          │              │                           │
│ GPO + modules            │              │ modules appliqués         │
│   (base, par groupe)     │ ◄─────────── │   rapport 05_12           │
└──────────────────────────┘              └───────────────────────────┘
```

Le client **initie toujours** (modèle pull, comme Puppet). Le serveur ne pousse
jamais.

---

## 2. Vocabulaire

| Terme | Sens |
|-------|------|
| **GPO** (`Policy`) | Un nom, un scope, une version, une liste de modules, et des groupes auxquels elle est liée |
| **Module** | Une instance d'un type du catalogue, avec ses paramètres |
| **Scope** | `machine` ou `user` — détermine quand la GPO s'applique et quels modules sont disponibles |
| **Schéma** (`ModuleSchema`) | La description d'un type de module : ses champs, leurs types, son ordre d'application |
| **Restriction** | Ce qu'un champ accepte comme valeur — en base, éditable |
| **Définition** | Une valeur nommée qui porte un contenu (ex. un jeu de commandes sudo) |
| **Empreinte** | SHA-256 identifiant une configuration, au niveau politique ou module |
| **Appliqueur** (`Applier`) | La fonction côté agent qui réalise concrètement un module |

**Une GPO ne se lie qu'à des groupes**, jamais directement à un utilisateur ou à
une machine. Le groupe porte déjà le domaine, les membres et les permissions :
un seul point de vérité pour la portée.

---

## 3. Où vit quoi

### Serveur — `src/vaultaire_serveur/`

| Fichier | Rôle |
|---------|------|
| `core/gpo/types.go` | `Policy`, `Module`, `Scope`, `ModuleSchema`, `FieldSchema` |
| `core/gpo/registry.go` | **Le catalogue** : les types de modules, leurs champs et leur ordre d'application |
| `core/gpo/dynamicfields.go` | Quels champs ont leur domaine en base (structure, pas valeurs) |
| `core/gpo/restrictions.go` | Modèle des restrictions, fournisseur injectable, cache |
| `core/gpo/payload.go` | Types de contenu et leurs validateurs — **point d'extension** |
| `core/gpo/guards.go` | Vérification des chemins, des scopes, des variables d'env |
| `core/gpo/validate.go` | Validation d'un module et d'une politique, forme canonique |
| `core/gpo/resolve.go` | Fusion de plusieurs GPO, détection de conflits |
| `core/gpo/transport.go` | Découpage en fragments, empreintes, document de livraison |
| `core/database/db_gpo/` | Persistance : GPO, modules, groupes, restrictions, définitions |
| `core/database/db_gpo/seed/gpo_seed.sql` | Peuplement initial des restrictions (embarqué) |
| `ducky-network/gpo_manager/` | Trames 05_XX, magasin de transferts, résolution |
| `core/web_serveur/web_admin_gpo*.go` | Pages `/admin/gpo` et `/admin/gpo/restrictions` |
| `core/command/command_*/[a-z]*-gpo.go` | Commandes CLI |

### Agent — `src/vaultaire_client/gpo/`

| Fichier | Rôle |
|---------|------|
| `policy.go` | Types de la charge reçue (miroir du contrat, module Go séparé) |
| `state.go` | `applied_policies.json` — ce qui est réellement appliqué |
| `fetch.go` | Côté client des trames 05_XX, réassemblage des fragments |
| `apply.go` | Moteur : diff par module, ordre, construction du rapport |
| `registry.go` | **Le registre d'appliqueurs** — point d'extension |
| `appliers_machine.go` | ssh, sysctl, sudoers, package, systemd |
| `appliers_sources.go` | répertoires, fichiers à substitution, CA, DNS, dépôts |
| `appliers_firewall.go` | règles de pare-feu (firewalld ou nftables) |
| `appliers_hardening.go` | pam, comptes locaux, modules noyau, known_hosts, audit, SELinux |
| `appliers_system.go` | GRUB, NTP, journaux, mises à jour, environnement, limites, purge |
| `appliers_user_extra.go` | ACL, groupes locaux, shell, mot de passe, ssh client, git, quotas |
| `appliers_user.go` | env, cron, file_deploy — et les **formes sûres** du scope utilisateur (`writeUserFile`, `writeUserBlock`…) |
| `chemin_sur_linux.go` | écrire, lire, retirer et désigner sous un `HOME` sans suivre un seul lien (TO-DO 97, 135, 162) |
| `inventaire.go` | l'inventaire de travail d'**un** cycle : ce qu'une application écrit, et à quel module l'attribuer |
| `verifiers_bloc.go` | le bloc que Vaultaire tient dans un fichier de l'utilisateur (`file_block`) |
| `drift_user.go`, `cadence.go` | vérification d'un compte à sa connexion, et les deux cadences annoncées par le core |
| `cycle.go` | Cycles complets, rafraîchissement périodique |
| `bootstrap.go` | Amorçage : émetteur de trames et clé de session |

### Base de données

| Table | Contenu |
|-------|---------|
| `gpo` | Métadonnées : nom, scope, version, activation, **mode de dérive** |
| `gpo_module` | Un module par ligne, paramètres en JSON |
| `gpo_group` | Liaison GPO ↔ groupes |
| `gpo_restriction` | Valeurs autorisées, préfixes de chemins, variables interdites |
| `gpo_field_rule` | Mode de validation d'un champ : liste, motif, libre |
| `gpo_value_definition` | Valeurs nommées porteuses d'un contenu |

Schéma détaillé : [Base_de_donnees.md](./Base_de_donnees.md).

---

## 4. Cycle de vie complet

### 4.1 Création

Depuis le CLI ou l'interface web :

```bash
create -gpo durcissement_ssh --scope machine --desc "Baseline SSH"
add -gpo durcissement_ssh -g production
```

Les modules s'ajoutent depuis **Admin → GPO → détail**, avec des formulaires
générés à partir des schémas. L'interface ne peut donc pas proposer un champ ou
une valeur que le serveur refuserait.

### 4.2 Validation à l'écriture

`db_gpo.AddModule` est le point de passage obligé. Il :

1. vérifie que le type existe au catalogue ;
2. vérifie que le module est autorisé dans le scope de la GPO ;
3. **refuse tout paramètre hors schéma** (un champ inconnu est une erreur, pas
   un champ ignoré) ;
4. valide chaque valeur contre son type et contre les restrictions ;
5. revalide la GPO entière, pour détecter un doublon de clé naturelle ;
6. incrémente la version.

### 4.3 Résolution

Quand un client demande sa politique :

| Scope | Groupes retenus |
|-------|-----------------|
| `machine` | **tous** les groupes de la machine |
| `user` | **intersection** des groupes de l'utilisateur et de la machine |

L'intersection en scope user n'est pas un détail : sans elle, un utilisateur
emporterait la configuration d'un groupe sur une machine qui n'en fait pas
partie — il choisirait donc une partie de la configuration d'une machine à
laquelle il ne fait que se connecter.

`gpo.Resolve` fusionne les GPO retenues. **Deux GPO du même scope réglant la
même clé naturelle **autrement** sont un conflit signalé, pas résolu** :
deviner laquelle gagne produirait un parc dont la configuration réelle est
imprévisible. Depuis le TO-DO 222, le conflit n'écarte que les modules qui
s'opposent — **tous** les deux : garder le premier désignerait un gagnant par
l'ordre des noms — et le reste est livré. Il est rangé par machine, scope et
compte (table `gpo_conflict`, remplacée à chaque résolution, effacée quand il
n'y en a plus), journalisé quand il apparaît, change ou disparaît, et montré
par `vlt gpo status` (fiche et vue du parc) et la page Conformité. Deux GPO qui
règlent la même clé **à l'identique** (même type, mêmes paramètres) ne
s'opposent pas : le module est livré une fois, en enforce si l'une des deux
l'est, et les versions des deux comptent dans l'empreinte.

### 4.4 Transport

Trames `05_01` à `05_14`. Manifeste puis fragments de 32 Kio — la couche de
transport annonce la taille sur 2 octets, ce qui plafonne une trame à ~48 Kio
utiles alors qu'un seul `file_deploy` accepte 256 Kio.

Détail complet dans [le chapitre 5 du protocole](./ducky-network/05-gpo/README.md).

### 4.5 Application

Deux moments :

| Moment | Scope | Où |
|--------|-------|-----|
| Démarrage du service, puis à la cadence du core | machine | `cycle.go`, `StartMachineRefresh` |
| Reconnexion du tunnel, ou demande du core (`05_18`) | machine | `cycle.go`, `cadence.go` |
| Après authentification PAM, avant octroi de la connexion | user | `PAM_Handler.go`, `applyUserGPO` |

Le cycle user est lancé depuis la goroutine PAM et **non** depuis le
gestionnaire de trames : ce dernier tourne dans la goroutine qui lit la
connexion, et y attendre une réponse du serveur bloquerait la lecture de cette
même réponse.

L'agent ne réapplique que les modules dont **l'empreinte a changé**. Un module
retiré d'une GPO n'est pas « désappliqué » : le modèle décrit un état voulu, pas
un historique. Retirer une configuration se fait avec un module explicite
`state=absent`.

En scope user, un échec ou un dépassement de délai **n'empêche pas la
connexion**. Aucun module de scope user ne touche aux privilèges ; un annuaire
qui bloque les connexions sur incident GPO serait un incident d'exploitation
majeur.

### 4.6 Rapport

L'agent remonte le résultat module par module (trame `05_12`). Sans ce rapport,
l'interface présenterait la configuration *voulue* comme si c'était la
configuration *réelle*.

**« Rien à faire » est aussi un rapport** *(2.3, TO-DO 166)*. Une machine dont la
politique n'a pas bougé n'applique rien et n'envoie donc aucun `05_12` : elle
demande, le core répond `05_03` ou `05_07`. Or `reported_at` — la date sur
laquelle se juge « à jour » ou « en retard » — n'était écrite que par le rapport
d'application. Trois cadences après sa dernière application, une machine saine
passait « en retard » et y restait : un parc stable s'affichait en retard tout
entier.

La demande porte l'empreinte que la machine **applique**, et le core ne répond
« rien à faire » que si elle égale celle de la politique effective : à cet
instant il sait où en est la machine, exactement comme après un rapport.
`dbgpo.ConfirmerEtat` avance donc `reported_at` — **seulement** si la ligne en
base porte cette même empreinte. Si elle en porte une autre (un rapport perdu),
rien n'est touché : dater d'aujourd'hui des colonnes qui décrivent une
application antérieure serait mentir, et la machine reste signalée. Ni le
statut, ni les compteurs, ni l'historique des changements ne bougent.

---

## 5. Le catalogue de modules

Défini dans `core/gpo/registry.go`, variable `baseCatalog`.

| Ordre | Type | Scope | Ce qu'il fait |
|-------|------|-------|---------------|
| 10 | `directory_manage` | both | Répertoire avec ses permissions (propriétaire : scope machine seulement) |
| 11 | `file_deploy` | both | Fichier avec contenu et permissions (propriétaire : scope machine seulement) |
| 12 | `templated_file_deploy` | both | Idem, avec `{{hostname}}` `{{fqdn}}` `{{username}}` `{{domain}}` |
| 13 | `file_acl` | both | ACL POSIX (`setfacl`), avec héritage si récursif |
| 14 | `trusted_ca` | machine | CA interne dans le magasin de confiance — la famille de distribution est reconnue à sa **commande** de régénération |
| 20 | `dns_resolver` | machine | Serveurs DNS, chez ce qui tient la résolution : `resolved.conf.d/` (systemd-resolved actif), `[global-dns]` de NetworkManager (RHEL/Rocky 9), sinon `/etc/resolv.conf` |
| 21 | `package_repository` | machine | Dépôt de paquets autorisé |
| 30 | `package` | machine | Présence, absence, version épinglée |
| 40 | `sysctl` | machine | Un fichier par clé dans `/etc/sysctl.d/` |
| 41 | `boot_params` | machine | Ligne de commande noyau (GRUB), effectif au redémarrage |
| 42 | `kernel_module_policy` | machine | Interdit le chargement d'un module noyau |
| 44 | `ssh_server_config` | machine | Fragment `sshd_config.d/00-vaultaire-gpo.conf` (« 00- » : sshd retient la première valeur lue) ; effet constaté par `sshd -T` (TO-DO 182) |
| 45 | `ssh_known_hosts` | machine | `/etc/ssh/ssh_known_hosts` + StrictHostKeyChecking |
| 46 | `pam_policy` | machine | Complexité mot de passe, verrouillage après échecs |
| 47 | `local_account_policy` | machine | Comptes locaux non-Vaultaire (root et uid<1000 exclus) |
| 48 | `auditd_rule` | machine | Surveillance d'un chemin (`audit/rules.d/`) |
| 49 | `selinux_mode` | machine | Mode SELinux + booléens |
| 50 | `firewall_rule` | machine | Port ouvert ou fermé, zone dédiée |
| 51 | `ntp_config` | machine | Serveurs de temps |
| 52 | `log_policy` | machine | Taille et rétention des journaux |
| 53 | `update_policy` | machine | Mises à jour automatiques |
| 54 | `system_env` | machine | `/etc/environment` |
| 55 | `resource_limits` | machine | `limits.d/` (ulimits) |
| 56 | `sudoers_rule` | machine | `/etc/sudoers.d/` depuis un jeu de commandes |
| 60 | `systemd_service` | machine | Activation, état courant, masquage |
| 70 | `file_retention` | machine | Purge par âge et motif |
| 80 | `user_group_membership` | user | Groupe POSIX local |
| 81 | `user_shell` | user | Shell de connexion |
| 82 | `user_password_policy` | user | Expiration, changement forcé |
| 83 | `user_env` | user | Variable d'environnement |
| 84 | `user_ssh_client_config` | user | Entrée Host dans `~/.ssh/config` |
| 85 | `user_git_config` | user | Clé `.gitconfig` (liste fermée) |
| 86 | `user_resource_limits` | user | Quota CPU/mémoire (slice systemd) |
| 87 | `user_cron` | user | Timer `systemd --user` |

`{{fqdn}}` : le nom de la machine s'il porte un domaine, sinon le nom que lui donne `/etc/hosts`, sinon le résolveur, sinon le nom court. Seul un nom `<machine>.<domaine>` est retenu.

`file_deploy` recopie l'ACL d'accès du fichier qu'il remplace : le mode déclaré s'applique au propriétaire, au groupe et aux autres ; les entrées nommées et le masque sont gardés.

### Modules capables de rendre une machine inaccessible

Quatre modules touchent l'authentification, le démarrage ou le contrôle d'accès
obligatoire. Une politique fautive appliquée à tout un parc rendrait les
machines injoignables **à distance**, donc sans moyen d'y pousser la politique
corrective. Chacun valide son travail et restaure l'état précédent en cas
d'échec :

| Module | Garde-fou |
|--------|-----------|
| `pam_policy` | N'écrit **jamais** dans `/etc/pam.d/`, seulement dans `pwquality.conf.d/` et `faillock.conf` — des fichiers de paramètres, pas des piles d'instructions. Refuse un verrouillage sans déverrouillage automatique. `even_deny_root = no` : sinon N échecs volontaires sur root suppriment le dernier accès de secours. |
| `boot_params` | Régénère et **valide** la configuration GRUB avant de l'installer ; restaure et régénère si la validation échoue. |
| `selinux_mode` | Refuse le passage en `enforcing` sur un système jamais réétiqueté — des étiquettes manquantes empêcheraient sshd de démarrer. |
| `local_account_policy` | root et uid < 1000 exclus par construction. Mode `report_only` par défaut, qui liste sans modifier. |

`file_retention` est le seul module qui **détruit** des données : motif sans
séparateur de chemin, âge minimal d'un jour, liens symboliques jamais suivis,
un seul niveau de récursion, et les règles de chemin des Restrictions
s'appliquent.

## L'ordre d'application

**Imposé par le catalogue, jamais par l'ordre de saisie.** Réordonner les
modules dans l'interface ne change pas le résultat.

L'ordre suit les **dépendances réelles** entre modules, pas un classement
thématique :

| Phase | Plage | Contenu |
|-------|-------|---------|
| 1 | 10-19 | Fichiers et contenus |
| 2 | 20-29 | Sources et résolution (DNS, dépôts) |
| 3 | 30-39 | Paquets |
| 4 | 40-59 | Configuration système |
| 5 | 60-69 | Services |
| 6 | 70-79 | Ménage |
| 7 | 80+ | Environnement utilisateur |

**Pourquoi les fichiers en premier**, alors que la version initiale du catalogue
les plaçait en 30, après les paquets et les services. Trois raisons, chacune
suffisante :

- un dépôt de paquets a besoin de sa clé de signature, qui est un fichier ;
- un service doit démarrer avec sa configuration définitive. L'ancien ordre le
  faisait démarrer sur la configuration par défaut du paquet, puis déposait la
  vraie sans rien relancer : la machine tournait avec une configuration que
  personne n'avait choisie, jusqu'au prochain redémarrage ;
- `file_deploy` crée ses répertoires parents, il n'a donc pas besoin que le
  paquet ait créé `/etc/<produit>/` au préalable.

Exemple, un client VPN — l'enchaînement se lit dans les numéros :

```
10-19  dépose /etc/openvpn/client.conf et la clé GPG du dépôt éditeur
20-29  déclare le dépôt de l'éditeur
30-39  installe le paquet openvpn
40-59  règle le pare-feu et les paramètres noyau
60-69  démarre le service, qui lit une configuration déjà correcte
```

**Conséquence sur l'installation des paquets.** Déployer une configuration avant
d'installer le paquet qui la possède crée un conflit de « conffile ». L'agent
force donc la conservation du fichier déjà présent (`--force-confold` côté dpkg) :
sans cela le comportement dépendrait de la distribution et de son mode
interactif. Sur les distributions RPM c'est déjà le comportement par défaut, le
paquet écrit son fichier en `.rpmnew` à côté.

### Types de champs

Déclarés dans `core/gpo/types.go`, chacun avec son validateur dans
`validate.go` :

| Type | Validation | Widget web |
|------|-----------|------------|
| `string` | longueur, pas de caractère de contrôle | champ texte |
| `text` | longueur, pas de caractère nul | zone de texte |
| `int` | entier, bornes `Min`/`Max` | champ numérique |
| `bool` | `true` / `false` | case à cocher |
| `enum` | valeur dans `Options` | menu déroulant |
| `path` | absolu, canonique, filtré par les règles de chemin | champ texte |
| `mode` | octal à 3 chiffres (setuid non exprimable) | champ texte |
| `ident` | identifiant POSIX | champ texte |
| `cron` | expression à 5 champs | champ texte |
| `env_name` | nom de variable, hors liste interdite | champ texte |

### Un champ peut être restreint à un scope

`ModuleSchema.Scope` dit dans quelle GPO un module a le droit de figurer.
`FieldSchema.Scope` fait la même chose pour un **champ**, à l'intérieur d'un
module qui vit dans les deux — vide, le champ vaut partout, ce qui est le cas de
presque tous.

Un seul cas aujourd'hui : **propriétaire et groupe**, sur `file_deploy`,
`directory_manage` et `templated_file_deploy`. En scope user, le propriétaire
est l'utilisateur cible et l'agent le pose lui-même (`writeUserFile`) — le champ
ne changeait rien, et affichait le contraire. Quelqu'un y a saisi `root` en
recette ; le dossier a bien été créé au nom de l'utilisateur.

> **Un champ qui ne change rien à ce qui se passe est pire qu'un champ absent :**
> il se remplit, il se relit, et on lui prête un effet qu'il n'a pas. C'est le
> même raisonnement que pour un réglage qui s'affiche sans agir.

Le filtre s'applique en quatre endroits, et les quatre comptent :

| Où | Pourquoi |
|---|---|
| `FieldsForScope` à la construction du formulaire | le champ n'est plus proposé |
| `ParametresDeModule` à la collecte du POST | sinon il serait réécrit vide en base à chaque modification, et survivrait à son propre retrait |
| `ValidateModule` à la normalisation | le champ n'est plus recopié dans les paramètres retenus |
| `moduleSummary` au résumé | une GPO ancienne n'affiche plus « Propriétaire = root » |

**Un paramètre hors scope trouvé en base est ignoré, jamais refusé.** Les GPO
écrites avant le retrait portent encore la clé ; or `ValidateModule` est
rappelée sur les modules **voisins** à chaque modification d'une GPO. La
refuser rendrait ces politiques immodifiables tant que personne n'aurait
nettoyé la base à la main. Un paramètre qui n'existe nulle part au schéma, lui,
reste refusé : c'est ce qui empêche une faute de frappe de passer pour un
réglage.

L'empreinte de la politique change une fois, puisque les clés disparaissent des
paramètres retenus : le parc user réapplique une fois, puis se tait.

### Ce que le catalogue produit dans l'interface

Les pages `/admin/gpo` sont entièrement dérivées du catalogue : ajouter un module
à `baseCatalog` le rend visible, cherchable et éditable sans écrire une ligne de
HTML. Trois éléments de l'entrée de catalogue se retrouvent directement à
l'écran, ce qui vaut la peine d'être soigné :

| Élément du schéma | Où il apparaît |
|-------------------|----------------|
| `Label` | Titre du module, et clé de tri du catalogue (liste alphabétique) |
| `Category` | Regroupement dans le repli sans JavaScript, et texte de recherche |
| `Description` | Sous le titre du formulaire d'ajout, et texte de recherche |
| `ModuleStateKey` (transport.go) | Colonne **Cible** du tableau des modules |

Le dernier point mérite une note. La colonne « Cible » n'est pas recalculée : elle
est extraite de `ModuleStateKey`, la clé qui sert au suivi d'état côté agent. Un
module dont la clé d'état est mal choisie — deux modules distincts partageant la
même clé, par exemple — se voit donc immédiatement dans le tableau, deux lignes
affichant la même cible. C'est délibéré : recalculer la cible pour l'affichage
aurait produit une colonne jolie et fausse, qui aurait masqué le défaut au lieu
de le montrer.

La page de détail est découpée en quatre onglets (Modules, Ajouter un module,
Groupes, Réglages) et le catalogue est présenté comme une liste filtrable dont un
seul formulaire est monté à la fois. La raison est le passage à une quarantaine
de types de modules : rendre quarante formulaires dans une même page, même
repliés, rendait la page inutilisable. Ce découpage est **du JavaScript
d'agrément** — `web_packet/sso_WEB_page/static/gpo_admin.js`. Sans lui, la classe
`.gpo-js` n'est jamais posée, les onglets restent masqués et toutes les sections
s'affichent à la suite, formulaires d'édition dépliés : la page redevient longue,
jamais inutilisable. Aucune vérification de sécurité ne dépend de ce script — les
contrôles RBAC et de schéma sont côté serveur, comme pour le CLI.

---

## 6. Les restrictions

### 6.1 Ce que c'est

Ce qu'un champ accepte comme valeur. **Aucune liste n'existe en dur dans le
code Go** : tout vit en base, éditable depuis **Admin → GPO → Restrictions**,
réservé aux membres du groupe superadmin `vaultaire`.

Trois modes par champ :

| Mode | Comportement |
|------|--------------|
| `list` | Seules les valeurs énumérées passent |
| `pattern` | Toute valeur conforme à une expression régulière passe |
| `free` | Aucune contrainte de domaine |

Le **motif d'exclusion** (`deny_pattern`) est prioritaire dans les trois modes :
il permet d'ouvrir largement un champ tout en gardant des refus fermes.

### 6.2 Peuplement initial

`core/database/db_gpo/seed/gpo_seed.sql`, embarqué dans le binaire via
`go:embed`, exécuté **une seule fois** : au premier démarrage, quand les tables
n'existent pas encore. La détection porte sur l'existence des tables **avant**
leur création, table par table.

Conséquences :

- une valeur supprimée depuis l'interface ne réapparaît **jamais** au
  redémarrage — il n'y a rien pour la réécrire ;
- une base créée par une version antérieure ne reçoit que les tables qui lui
  manquaient ;
- pour revenir au socle, il faut le demander explicitement (bouton
  **Réinitialiser**).

**Exception** : les *règles de champ* (`gpo_field_rule`) sont vérifiées à chaque
démarrage et créées si absentes (`ensureFieldRules`). Une règle n'est pas une
valeur, c'est la définition de la façon dont le champ se valide ; un champ
ajouté au catalogue sans règle refuserait tout sur les bases existantes.

### 6.3 Lecture fail-closed

Si la base ne répond pas, le jeu de restrictions est **vide** : aucune valeur
n'est autorisée, aucune GPO ne valide, un bandeau l'explique dans l'interface.

Il n'y a volontairement **aucun repli** sur un socle interne. Un repli
rétablirait, le temps de la panne, des valeurs que l'administrateur aurait
retirées — un écart silencieux entre configuration voulue et configuration
appliquée.

Le mécanisme est une inversion de dépendance : `core/gpo` définit l'interface
`RestrictionProvider` et `db_gpo` enregistre son implémentation au démarrage.
`core/gpo` reste ainsi un paquet feuille, sans aucun import local, donc testable
sans base.

### 6.4 Définitions à contenu

Certains champs ne se contentent pas d'un nom. Un *jeu de commandes sudo* porte
un nom — utilisé comme valeur dans la GPO — et la liste réelle des commandes
qu'il autorise.

**Le contenu voyage avec le module** (champ `definitions` du document livré).
L'agent n'a aucune table locale de jeux : sinon, créer un jeu custom depuis
l'interface serait sans effet sur le parc.

Le contenu entre dans le calcul des empreintes. Modifier la liste de commandes
d'un jeu ne change aucun paramètre de module, mais change bel et bien ce qui
sera appliqué — sans cela, le serveur répondrait « rien à faire ».

---

## 7. Les empreintes

Trois empreintes distinctes, avec trois rôles. Les confondre est une source de
bugs difficiles.

| Empreinte | Calculée sur | Sert à |
|-----------|--------------|--------|
| **Politique** (`PolicyHash`) | Forme canonique de la politique effective | Décider s'il y a quelque chose à appliquer |
| **Module** (`ModuleFingerprint`) | Type, scope, paramètres, définitions | Décider quels modules réappliquer |
| **Charge** (`PayloadChecksum`) | Octets réellement transmis | Valider le réassemblage des fragments |

L'empreinte de module **n'inclut pas l'ordre d'application** : réordonner le
catalogue ne change rien à ce qui est appliqué sur la machine, et l'inclure
provoquerait une réapplication inutile de tout le parc après une simple
modification de code.

L'agent **ne recalcule ni l'une ni l'autre** : le serveur les transmet
(`state_key`, `fingerprint` par module). Le client étant un module Go séparé,
deux implémentations du même hachage finiraient par diverger et une machine se
croirait à jour sans l'être.

### État local

`/var/lib/vaultaire/applied_policies.json`, en `0600 root:root`. Ce chemin est
refusé à toutes les GPO par les règles de restriction, précisément pour qu'une
politique ne puisse pas réécrire l'état qui décide de son application.

```json
{
  "machine": {
    "fingerprint": "e9f2ceedba71…",
    "version": 11,
    "applied_at": "2026-07-31T07:44:41Z",
    "status": "applied",
    "modules": { "sysctl:net.ipv4.ip_forward": "f3dad3533bb3…" }
  },
  "users": {
    "admin@vaultaire.fr": { "fingerprint": "3c719ab75513…", "modules": { } }
  }
}
```

L'empreinte de politique n'est enregistrée **que si tout est appliqué**. Sinon
le prochain cycle croirait la machine à jour et n'y reviendrait pas. Les modules
en échec sont retirés de l'état, donc retentés au cycle suivant.

---

## 8. Garanties de sécurité

### Garanti par construction

**Pas de code arbitraire dans une politique.** Les commandes exécutées par les
appliqueurs sont écrites en dur ; la politique ne fournit que des valeurs,
passées en arguments distincts, jamais interprétées par un shell.

**Séparation des scopes.** Un module machine-only ne peut pas figurer dans une
GPO user, vérifié à l'écriture, à la résolution et à la livraison. Tous les
modules touchant aux privilèges (SSH, sudo, sysctl, paquets, services) sont
machine-only : aucune politique utilisateur ne peut les surcharger.

**Validation stricte à l'écriture.** Un paramètre hors schéma est refusé, pas
ignoré. Une valeur hors domaine est refusée.

**Refus prioritaire.** Un `deny_pattern` ou un refus de chemin l'emporte
toujours sur une autorisation.

**Retour arrière sur les fichiers critiques.** `sshd -t` valide avant
rechargement et restaure le fragment précédent en cas d'échec ; `visudo -cf`
fait de même pour sudoers. Sans cela, une directive invalide poussée sur le parc
couperait l'accès SSH partout, sans retour possible.

**Blocs délimités.** Vaultaire écrit dans ses propres fichiers (fragments `.d/`)
et, quand il doit modifier un fichier de l'utilisateur, n'y pose qu'un bloc
encadré par ses marqueurs — jamais un remplacement complet.

**Aucun lien suivi sous un `HOME`.** L'agent applique le scope utilisateur en
root, dans un dossier que la personne contrôle. Écrire, lire, retirer et passer
une cible à une commande s'y font par descripteur, composant par composant
(TO-DO 97, 135, 162). Un test-sentinelle interdit à tout appliqueur du scope
utilisateur d'y revenir par un chemin — voir
[L'inventaire du scope utilisateur](#linventaire-du-scope-utilisateur-22-to-do-135).

### NON garanti — à connaître

**Le groupe `vaultaire` a un pouvoir root de fait sur le parc.** Choix assumé :
toutes les restrictions sont éditables, y compris les chemins protégés et les
variables d'environnement d'injection. Un membre de ce groupe peut autoriser
`/etc/sudoers` comme chemin de déploiement. Les contreparties sont l'audit
`SECURITY` systématique avec l'auteur, la double vérification d'appartenance
(base + interface), et le bouton de réinitialisation.

Le point d'entrée pour poser un plancher non contournable serait `CheckPath`
dans `guards.go`.

**Les politiques ne sont pas signées.** Le tunnel Ducky est authentifié et
chiffré, ce qui couvre l'écoute et l'altération en transit, mais **pas un
serveur central compromis**. Le champ `signature` existe dans le format de
livraison pour ne pas avoir à changer les trames plus tard. Entrée de TO-DO
séparée.

**La validation du contenu d'un jeu sudo porte sur la forme, pas l'intention.**
`/usr/bin/tee /etc/sudoers` est syntaxiquement valide et passe. Ce qui est
bloqué : métacaractères shell, jokers, chemins relatifs — c'est-à-dire ce qui
transformerait une règle bornée en accès complet sans que ce soit visible.

---

## 9. Ajouter un module

Exemple fil rouge : un module `hosts_entry` qui force une entrée dans
`/etc/hosts`.

### Étape 1 — Déclarer le type et son schéma

`src/vaultaire_serveur/core/gpo/registry.go` :

```go
// Ajouter la constante avec les autres
const ModuleHostsEntry = "hosts_entry"

// Ajouter l'entrée dans baseCatalog
{
    Type:        ModuleHostsEntry,
    Label:       "Entrée /etc/hosts",
    Category:    CategorySecurity,
    Description: "Force une correspondance nom/adresse dans un bloc délimité de /etc/hosts.",
    Scope:       ScopeMachine,
    ApplyOrder:  13,          // après sudoers (12), avant les paquets (20)
    Fields: []FieldSchema{
        {Name: "hostname", Label: "Nom d'hôte", Type: FieldString, Required: true, MaxLen: 253},
        {Name: "address", Label: "Adresse IP", Type: FieldString, Required: true, MaxLen: 45},
        {Name: "state", Label: "État attendu", Type: FieldEnum, Required: true,
            Options: []string{"present", "absent"}, Default: "present"},
    },
},
```

**Choisir l'ordre avec soin.** Il détermine les dépendances entre modules, pas
seulement l'affichage.

**Choisir le scope avec soin.** `ScopeMachine` le rend automatiquement interdit
en scope user — c'est le garde-fou anti-élévation de privilège, et il se déduit
de cette seule ligne.

### Étape 2 — Clé d'état

`core/gpo/transport.go`, fonction `ModuleStateKey` :

```go
case ModuleHostsEntry:
    suffix = m.Params["hostname"]
```

La clé identifie le module d'un cycle à l'autre. Sans elle, il serait réappliqué
à chaque fois ou considéré comme un module différent après chaque modification.

### Étape 3 — Identité naturelle

`core/gpo/validate.go`, fonction `moduleIdentity` :

```go
case ModuleHostsEntry:
    return "l'entrée hosts " + m.Params["hostname"]
```

Sert à deux choses : refuser deux modules réglant la même entrée dans une même
GPO, et signaler un conflit entre deux GPO. Retourner `""` si le module peut
légitimement apparaître plusieurs fois.

### Étape 4 — Règles de cohérence (facultatif)

`core/gpo/validate.go`, fonction `validateModuleSemantics` :

```go
case ModuleHostsEntry:
    if p["state"] == "present" && net.ParseIP(p["address"]) == nil {
        return fmt.Errorf("module %s : adresse IP invalide (%q)", moduleType, p["address"])
    }
```

Pour ce que le validateur champ par champ ne peut pas voir : cohérence entre
plusieurs champs.

### Étape 5 — L'appliqueur côté agent

`src/vaultaire_client/gpo/policy.go`, ajouter la constante :

```go
ModuleHostsEntry = "hosts_entry"
```

`src/vaultaire_client/gpo/appliers_machine.go` :

```go
// applyHostsEntry force une entrée dans /etc/hosts.
//
// Bloc délimité par les marqueurs Vaultaire, jamais le fichier entier :
// /etc/hosts contient des entrées posées par la distribution et par
// l'administrateur, les écraser casserait la résolution locale.
func applyHostsEntry(ctx Context, m Module) (string, error) {
    hostname := m.Param("hostname")
    address := m.Param("address")
    if hostname == "" {
        return "", fmt.Errorf("nom d'hote manquant")
    }

    existing, _ := readFileIfExists("/etc/hosts")
    entry := address + " " + hostname

    if m.Param("state") == "absent" {
        // retirer la ligne du bloc géré
        ...
    }

    if err := writeSystemFile("/etc/hosts", replaceManagedBlock(existing, entry), 0o644); err != nil {
        return "", err
    }
    return fmt.Sprintf("%s -> %s", hostname, address), nil
}
```

`src/vaultaire_client/gpo/registry.go`, enregistrer :

```go
var appliers = map[string]Applier{
    ...
    ModuleHostsEntry: applyHostsEntry,
}
```

**C'est tout côté agent.** Le moteur (`apply.go`) n'a pas à changer : il itère
sur le registre. Un module envoyé par un serveur plus récent que l'agent est
rapporté `skipped` avec sa raison — jamais ignoré en silence.

> ⚠️ **Si le module vaut en scope utilisateur**, cet exemple ne suffit pas.
> `readFileIfExists` et `writeSystemFile` sont les formes du scope **machine** :
> elles suivent les liens, et la seconde inscrit dans l'inventaire de la machine.
> Sous un `HOME`, employer `readUserFile`, `writeUserFile` ou `writeUserBlock`,
> `removeUserFile`, `ctx.recordCheck` — le tableau est dans
> [L'inventaire du scope utilisateur](#linventaire-du-scope-utilisateur-22-to-do-135),
> et `sentinelle_inventaire_test.go` fait échouer la suite si l'on s'en écarte.

### Étape 6 — Vérifier

L'interface web et le CLI se mettent à jour **automatiquement** : les formulaires
sont générés depuis le schéma, la commande `get -gpo` affiche le module avec le
libellé du catalogue.

Ajouter un test dans `core/testrunner/run_gpo.go` :

```go
_, err := gpo.ValidateModule(gpo.ScopeUser, gpo.Module{
    Type:   gpo.ModuleHostsEntry,
    Params: map[string]string{"hostname": "x", "address": "1.2.3.4", "state": "present"},
})
out = append(out, Result{"GPO/scope: hosts_entry refuse en scope user", err != nil, "devrait refuser"})
```

**Tester ce qui doit être REFUSÉ**, pas seulement le chemin heureux : les
garanties du modèle reposent entièrement sur des refus.

### Récapitulatif

| Fichier | Modification |
|---------|-------------|
| `core/gpo/registry.go` | Constante + entrée dans `baseCatalog` |
| `core/gpo/transport.go` | `ModuleStateKey` |
| `core/gpo/validate.go` | `moduleIdentity`, éventuellement `validateModuleSemantics` |
| `client/gpo/policy.go` | Constante |
| `client/gpo/appliers_*.go` | La fonction d'application |
| `client/gpo/registry.go` | Enregistrement dans `appliers` |
| `core/testrunner/run_gpo.go` | Tests de refus |

**Rien à modifier** dans : la couche base, l'interface web, le CLI, le
transport, le moteur d'application.

---

## 10. Ajouter un champ à un module existant

Une seule modification suffit, dans `baseCatalog` :

```go
{Name: "comment", Label: "Commentaire", Type: FieldString, MaxLen: 128,
    Help: "Ajouté en commentaire dans le fichier généré."},
```

Puis l'utiliser dans l'appliqueur : `m.Param("comment")`.

**Attention aux champs requis.** Ajouter un champ `Required` sans `Default` fait
échouer la validation des modules déjà en base, qui ne l'ont pas. Deux options :

- donner un `Default`, appliqué automatiquement aux modules existants ;
- laisser le champ facultatif.

L'empreinte des modules concernés change, donc ils seront réappliqués sur tout
le parc au prochain cycle. Sans danger — les appliqueurs sont idempotents — mais
attendez-vous à voir des `applique` là où vous verriez normalement `inchange`.

---

## 11. Rendre un champ éditable en base

Pour qu'un champ ait un domaine de valeurs éditable depuis l'interface plutôt
qu'une liste figée dans le code.

### Étape 1 — Marquer le champ comme dynamique

`core/gpo/registry.go`, dans le schéma :

```go
{Name: "hostname", Label: "Nom d'hôte", Type: FieldEnum, Required: true,
    Dynamic: true, MaxLen: 253},
```

`Options` reste vide : les valeurs viendront de la base.

### Étape 2 — Déclarer la structure

`core/gpo/dynamicfields.go`, dans `dynamicFields` :

```go
{
    ModuleType: ModuleHostsEntry, FieldName: "hostname",
    Label: "Noms d'hôtes forçables",
    Help:  "Nom d'hôte pleinement qualifié. Passez ce champ en mode motif pour accepter tout un domaine.",
},
```

Ce fichier ne contient **aucune valeur** : uniquement quels champs sont
dynamiques, leur libellé et leur aide. C'est du catalogue, pas de la donnée.

### Étape 3 — Peuplement initial

`core/database/db_gpo/seed/gpo_seed.sql` :

```sql
INSERT IGNORE INTO gpo_field_rule (module_type, field_name, mode, allow_pattern, deny_pattern, updated_by) VALUES
  ('hosts_entry', 'hostname', 'pattern', '^[a-z0-9.-]+$', NULL, 'system');
```

**La règle est obligatoire.** Un champ dynamique sans règle retombe en mode
liste avec une liste vide, donc refuse tout. `ensureFieldRules` la crée sur les
bases existantes au démarrage suivant, et `checkDeclaredFieldsHaveRules` avertit
dans les journaux si elle manque.

Éventuellement, des valeurs initiales :

```sql
INSERT IGNORE INTO gpo_restriction (kind, module_type, field_name, scope, value, updated_by) VALUES
  ('allow_value', 'hosts_entry', 'hostname', 'any', 'depot.interne', 'system');
```

### Résultat

Le champ apparaît dans **Admin → GPO → Restrictions**, avec son sélecteur de
mode, ses motifs et sa liste de valeurs. Le formulaire du module affiche un menu
déroulant en mode liste, un champ texte libre en mode motif ou libre.

---

## 12. Ajouter un type de contenu

Pour un champ dont la valeur est un **nom** renvoyant à un **contenu**, comme
les jeux de commandes sudo.

### Étape 1 — Déclarer le kind

`core/gpo/restrictions.go` :

```go
const PayloadFirewallRules PayloadKind = "firewall_rules"
```

### Étape 2 — Descripteur et validateur

`core/gpo/payload.go` :

```go
// dans payloadDescriptors
PayloadFirewallRules: {
    Kind:        PayloadFirewallRules,
    Label:       "Règles de pare-feu",
    Placeholder: "tcp 22 accept\ntcp 443 accept",
    Help:        "Une règle par ligne : protocole, port, action.",
    Multiline:   true,
},

// dans payloadValidators
PayloadFirewallRules: validateFirewallRulesPayload,

func validateFirewallRulesPayload(payload string) error {
    // Valider la FORME de chaque ligne. Ce validateur est la seule barrière
    // avant que le contenu ne soit rendu dans un fichier système.
    ...
}
```

### Étape 3 — Rattacher au champ

`core/gpo/dynamicfields.go` :

```go
{
    ModuleType: ModuleFirewall, FieldName: "rule_set",
    Label:       "Jeux de règles de pare-feu",
    PayloadKind: PayloadFirewallRules,
    Help:        "Un jeu porte un nom et la liste des règles qu'il applique.",
},
```

### Étape 4 — Consommer côté agent

`client/gpo/appliers_machine.go` :

```go
definition, ok := m.Definition("rule_set")
if !ok {
    return "", fmt.Errorf("jeu %q non transmis : agent trop ancien pour cette politique", name)
}
rules := definition.Lines()
```

**Revalider la forme côté agent.** Le contenu vient d'un serveur authentifié,
mais il finit dans un fichier système : le coût de la revérification est nul
comparé à celui de l'erreur.

### Ce qui se met à jour tout seul

La couche base stocke le contenu, l'interface Restrictions affiche un éditeur de
contenu, les empreintes intègrent le contenu, la page de détail d'une GPO
affiche le contenu de la valeur sélectionnée.

---

## 13. Diagnostic

### Journaux serveur

Codes d'erreur dans `core/logs/error_codes.go` :

| Code | Domaine |
|------|---------|
| `VLT-GPO001` | Résolution des GPO applicables |
| `VLT-GPO002` | Trames 05_XX, découpage |
| `VLT-GPO003` | Transfert de fragments |
| `VLT-GPO004` | Rapport d'application |
| `VLT-GPO005` | Restrictions indisponibles |

Les traces `DEBUG` n'apparaissent que si `storage.Debug` est vrai
(`update -debug true`).

### Journaux agent

`/var/log/vaultaire/vaultaire_client.log`. Un cycle nominal :

```
GPO: debut du cycle machine
GPO: 05_01 envoyee (empreinte appliquee deda849106cb…)
GPO: politique machine v11 annoncee — 5 module(s), 1 fragment(s), 4331 octets
GPO: 05_09 fragment 0 demande (machine)
GPO: fragment 1/1 recu (4331 octets)
GPO: module sysctl (sysctl:net.ipv4.ip_forward) inchange, non reapplique
GPO: module package (package:telnet) applique — present telnet via dnf
GPO: cycle machine termine en 8.231s — statut=applied applique=4 inchange=1 echec=0
```

### Symptômes courants

| Symptôme | Cause probable |
|----------|----------------|
| `politique machine deja a jour` alors qu'une GPO a changé | Le changement n'affecte pas l'empreinte — vérifier qu'il porte bien sur un paramètre ou une définition |
| `aucun groupe commun` en scope user | Le groupe de la GPO ne contient pas **à la fois** l'utilisateur et la machine |
| `gpo status` : « Conflits entre GPO » | Deux GPO du même scope règlent la même clé autrement : ces modules ne sont pas livrés, le reste l'est. Corriger ou délier l'une des deux |
| `resolve_conflict` (agent) | Core antérieur au 222 : il refusait toute la politique sur un conflit |
| `restrictions_unavailable` | Base injoignable, mode fail-closed |
| Module `skipped` | Type inconnu de l'agent : serveur plus récent que le client |
| `jeu de commandes non transmis` | Agent antérieur à la transmission des définitions |
| Variable d'environnement absente après connexion | Rouvrir une session : les fichiers de démarrage ne sont lus qu'au lancement du shell |

### Fichiers écrits sur l'agent

| Module | Emplacement |
|--------|-------------|
| `ssh_server_config` | `/etc/ssh/sshd_config.d/00-vaultaire-gpo.conf`, `/etc/ssh/vaultaire-banner` (l'ancien `99-vaultaire-gpo.conf` est retiré à la première application réussie) |
| `sysctl` | `/etc/sysctl.d/90-vaultaire-<clé>.conf` |
| `sudoers_rule` | `/etc/sudoers.d/90-vaultaire-<groupe>` |
| `file_deploy` | Le chemin du module |
| `user_env` | `~/.vaultaire_env` + bloc dans `.bashrc`, `.bash_profile`, `.profile`, `.zshrc` |
| `user_cron` | `~/.config/systemd/user/vaultaire-<id>.{service,timer}` |
| État | `/var/lib/vaultaire/applied_policies.json` |

### Forcer un cycle

```bash
vlt gpo refresh <computeur_id>
vlt gpo refresh --gpo <nom>
vlt gpo refresh --all
```

Le core pousse une trame `05_18` à la machine, qui repart sur son cycle
**ordinaire** — mêmes calculs, même empreinte, mêmes rapports. Une trame de
réveil n'est pas un second chemin d'application.

**Trois façons de le demander, une seule boucle** *(2.3, TO-DO 169)*. Une
machine, les machines d'une GPO, tout le parc connecté : la ligne de commande
faisait la boucle elle-même, et le portail ne proposait rien — alors que c'est
là qu'on modifie un module, et là qu'on attend de le voir appliqué.
`action.RafraichirMachines` est cette boucle ; la ligne de commande et les deux
boutons « Demander un cycle » du portail (fiche d'une machine, fiche d'une GPO
de portée machine) l'empruntent.

- **Chaque machine passe par `gpo.refresh`**, donc par son contrôle de droits
  (`write:update:client` sur ses domaines). Il n'y a toujours pas d'action
  « tout le parc » : elle ne pourrait porter qu'un droit global. Les machines
  refusées sont **comptées, jamais nommées**.
- **Les machines d'une GPO** sont celles des groupes auxquels elle est liée
  (`dbgpo.MachinesLieesA`). Le droit de **lire** la GPO est exigé avant de les
  énumérer.
- **Une GPO de compte n'a pas de cycle à demander** (`ErrGPODeCompte`) : la page
  le dit à la place du bouton, la commande le refuse, aucune machine n'est
  sollicitée.
- **La cible d'une fiche vient de l'adresse**, pas du formulaire : un champ
  forgé ne fait pas rafraîchir une autre machine que celle qu'on regarde.

Sur un cluster, la trame part du core qui reçoit la demande : seules les
machines connectées à **ce** core sont jointes, les autres sont rangées « hors
ligne ». Non vérifié à deux cores — TO-DO 172.

**À quelle session la pousser** (TO-DO 89). Une machine a souvent plusieurs
sessions sous son identifiant : son tunnel (compte `vaultaire`), les connexions
de quelques secondes du `--fetch-key` de sshd, les sessions de ses
utilisateurs, et des sessions encore en poignée de main — l'identité est posée
dès la `01_01`. La première venue, prise au hasard, faisait répondre « hors
ligne » à une machine connectée, ou envoyait la trame dans la session d'un
utilisateur. `sessionmgr.SessionsMachine` ne rend que les sessions
authentifiées du compte machine, les récemment vues d'abord (un tunnel mort
après une coupure reste inscrit jusqu'au balayage), puis la plus ancienne (le
tunnel dure) ; l'envoi est essayé dans cet ordre. L'ordre de révocation
(`pushToOnline`) passe par la même fonction.

La commande distingue **hors ligne** (aucun tunnel) de **non remise** (un tunnel,
mais aucun envoi n'a abouti) : les confondre faisait attendre une reconnexion
qui n'aurait pas lieu.

Trois autres déclenchements existent, sans intervention :

| Quand | Ce qui se passe |
|---|---|
| Le tunnel est rétabli | un cycle part dans les secondes qui suivent (`surveillerReconnexion`) |
| Un cycle a échoué | nouvel essai dégressif, plafonné à la cadence (paquet `backoff`) |
| La cadence change | la boucle se réarme sans faire de cycle — un changement de réglage ne doit pas rafraîchir tout le parc d'un coup |

**La cadence est le réglage `gpo_refresh_minutes` du core** (une heure par
défaut), envoyé aux agents en queue de `05_02` et `05_03`. `MachineRefreshInterval`
n'est plus qu'un défaut de démarrage : voir
[`Reglages_de_duree.md` § 6 bis](./Reglages_de_duree.md).

---

## Points ouverts

Chaque point ouvert a son entrée dans `docs/Developement/TO-DO.md`.

| Sujet | État | TO-DO |
|-------|------|-------|
| `user_cron/command_id` en définition à contenu | Reste une liste simple ; une tâche custom exige une implémentation dans l'agent | — |


---

## Ce que le scan de conformité surveille

Trois inventaires, tenus pendant l'application et relus à chaque scan.

Le scan tourne avant chaque cycle — avant le cycle machine
(`scanMachineDrift`) et, depuis la 2.2 (TO-DO 33), avant le cycle utilisateur
(`scanUserDrift`). Voir [Le scope utilisateur](#le-scan-du-scope-utilisateur)
pour ce qui lui est propre.

| Inventaire | Ce qu'il contient | Écart détecté |
|---|---|---|
| Fichiers **déposés** | chemin, SHA-256, mode | `modified`, `missing`, `unreadable`, `permissions` |
| Fichiers **retirés** | chemin, drapeau `absent` | `reappeared` |
| **États système** | type, cible, attendu | `system_state`, `unverifiable` |

Le **bloc** que Vaultaire tient dans un fichier de l'utilisateur — la ligne de
chargement dans `.bashrc`, une entrée `Host` dans `~/.ssh/config` — est un état
système (`file_block`), pas un fichier déposé : voir
[L'inventaire du scope utilisateur](#linventaire-du-scope-utilisateur-22-to-do-135).

Les deux derniers sont arrivés en 2.1 (TO-DO 4, 37, 41, 44) : avant, le scan ne comparait que des fichiers déposés.

### Ce qui doit être ABSENT

Un module dont l'effet est « ce fichier ne doit pas exister » — `state=absent` —
ne laissait **aucune trace**. Le recréer ne produisait donc aucun écart : le scan
ne compare que ce qu'il connaît, et il ne connaissait que des écritures.

Concrètement : une GPO pose `/etc/modprobe.d/vaultaire-usb-storage.conf` pour
interdire un module noyau, une autre le retire pour lever l'interdiction.
Quelqu'un défait le geste, et la machine reste conforme indéfiniment.

`removeSystemFile` est l'entonnoir, jumeau de `writeSystemFile`. La dérive s'y
lit **à l'envers** : ce n'est pas la disparition qui compte, c'est la
réapparition.

**Toutes les suppressions n'y passent pas**, et c'est délibéré :

| Famille | Exemple | Notée ? |
|---|---|---|
| politique | `state=absent` | oui |
| nettoyage d'un temporaire | `writeSystemFile` | non — il n'a jamais eu d'existence visible |
| retour arrière après échec | `restoreOrRemove` | non — le module n'a pas abouti, il ne déclare rien |
| balayage périodique | `file_retention` | non — ces fichiers ont vocation à réapparaître |

La distinction : « ce fichier ne doit pas exister » se note ; « ce fichier n'a
pas à exister maintenant » ne se note pas.

### Les effets NON-fichier

55 appels de commandes dans les appliqueurs — `systemctl`, `nft`, `chage`,
`usermod`, `gpasswd`, `setsebool`, `sysctl`. Un service réactivé, une table
nftables vidée, un compte remis dans `sudo` : invisibles.

Le déséquilibre était complet. Le fichier qui *décrit* l'état voulu était
surveillé, l'état lui-même ne l'était pas — un `sshd_config.d/99-vaultaire.conf`
intact au hachage près ne dit rien si sshd a été arrêté.

**On ne devine pas l'état d'un service depuis un fichier.** Chaque module sait ce
qu'il a fait, et lui seul : c'est donc lui qui déclare ce qu'il faudra
revérifier, par `recordCheck`, au moment où il l'applique. Un module écrit demain
sans `recordCheck` n'est simplement pas vérifié — silence, pas fausse conformité.

Premier lot — les modules dont la dérive **donne un droit** :

| Type | Cible | Ce qui est constaté |
|---|---|---|
| `systemd_unit` | nom d'unité | `is-enabled`, `is-active` — seules les facettes que la politique a fixées |
| `nft_rule` | commentaire de règle | présence dans la table `vaultaire_gpo` |
| `group_member` | `utilisateur:groupe` | appartenance via NSS, pas `/etc/group` |
| `selinux` | `mode` ou `bool:<nom>` | mode courant, valeur du booléen |
| `account_lock` | compte local | verrou dans shadow, `chage -l` |

Second lot — les modules dont la dérive coûte de la **cohérence** :

| Type | Cible | Ce qui est constaté |
|---|---|---|
| `sysctl` | clé du noyau | valeur courante par `sysctl -n`, espaces normalisés |
| `package` | nom du paquet | présence par `dpkg-query` ou `rpm -q` — **pas la version** |
| `user_shell` | compte | septième champ de `getent passwd`, pas `/etc/passwd` |
| `file_acl` | `<chemin>\|<u\|g>:<bénéficiaire>` | entrée `getfacl` **et droits effectifs** |

Troisième lot — les modules dont la dérive coûte la **capacité à savoir** :

| Type | Cible | Ce qui est constaté |
|---|---|---|
| `ntp_servers` | `system` ou `chrony` | serveurs réellement chargés par timesyncd ou chrony, ordre indifférent |
| `audit_rule` | étiquette | règle réellement chargée dans le noyau, par son `-k` |

Quatrième lot — la configuration **en vigueur** d'un service *(2.3, TO-DO 182)* :

| Type | Cible | Ce qui est constaté |
|---|---|---|
| `sshd_effectif` | `sshd` | les directives que la politique fixe, telles que `sshd -T` les rend — toutes inclusions résolues |

sshd retient la **première** valeur qu'il lit. Le fragment de Vaultaire, intact
au hachage près, ne dit rien si une ligne lue avant lui l'emporte : dans
`sshd_config` au-dessus de sa ligne `Include`, ou dans un fragment trié avant
`00-vaultaire-gpo.conf`. La recette du 12/10 (§ 7d) en a montré le prix :
`MaxAuthTries 10` en tête de `sshd_config`, la politique en demandait 3, et la
machine était déclarée conforme.

- **à l'application**, `sshd -T` est relu après le rechargement : un fragment
  sans effet fait **échouer** le module — « fragment écrit mais sans effet :
  sshd maxauthtries : 3 attendu, 10 constaté — une directive lue avant … »
  — plutôt que de le dire appliqué ;
- **au scan**, l'écart est signalé en audit, et en enforce le module est rejoué
  — ce qui échoue de la même façon tant que la ligne qui le masque est là.
  C'est sur le poste qu'il faut la retirer ;
- `prohibit-password` et `without-password` sont tenus pour égaux (`sshd -T`
  rend encore l'ancien nom) ; `sshd -T` en échec est une **incertitude**, pas
  un écart ;
- **un agent d'avant le 182** n'a pas inscrit cette attente. Le premier cycle
  qui suit la mise à jour redemande la politique et l'inscrit **sans rejouer**
  le module — en audit, rejouer corrigerait la dérive. Le fragment garde alors
  son ancien nom jusqu'à la prochaine application réelle.

Le client SSH suit la même règle *(2.3, TO-DO 246)* : le fragment
`/etc/ssh/ssh_config.d/00-vaultaire-gpo.conf` (anciennement `99-`) est
vérifié par l'attente `ssh_client_effectif`, lue par
`ssh -F /etc/ssh/ssh_config -G vaultaire-verification.invalid` — la
configuration résolue pour un hôte qui ne correspond à aucun bloc `Host`
particulier. Un fragment masqué fait échouer `ssh_known_hosts`.

Cinquième lot *(2.3, recette du 29/10, DO 248)* :

| Type | Cible | Ce qui est constaté |
|---|---|---|
| `firewalld_regle` | `port:<port>/<proto>` ou `rich:<règle>` | `firewall-cmd --query-…`, en vigueur **puis** permanent ; firewalld arrêté = écart |

La branche nftables déclarait déjà `nft_rule` ; la branche firewalld ne
déclarait rien, et un `firewall-cmd --remove-port` passait inaperçu sur Rocky.

### Échouer plutôt que se dire appliqué *(2.3, DO 248)*

Règle tirée de la recette du 29/10 : un module dont l'effet n'existe pas sur
le poste ne rend **jamais** un succès.

| Module | Situation | Résultat |
|---|---|---|
| `selinux_mode` | pas de SELinux (Debian, Ubuntu) | **ignoré** (`ErrNonApplicable` → `skipped`) |
| `auditd_rule` | ni `augenrules` ni `auditctl` | échec « auditd absent » ; « Rule exists » au rechargement n'est pas un échec |
| `ntp_config` | chrony actif | bloc délimité dans `chrony.conf`, lignes `server`, `pool`, `peer` et `sourcedir` d'origine commentées (rétablies au retrait) |
| `ntp_config` | ni timesyncd ni chrony (ntpd) | échec qui nomme le démon actif |
| `update_policy` | outil absent | `unattended-upgrades` / `dnf-automatic` installé ; sur dnf 4, configuration complète `/etc/dnf/automatic-vaultaire.conf` et override du service (dnf 4 ne lit pas `automatic.conf.d`) |
| `package` | nom Debian sur une distribution RPM | traduit (`nomsRPM`) ; compléments installés au mieux (`audit-rules` avec `auditd` sur Rocky 10) |
| `user_cron` | bus de session absent (le cycle de compte précède `user@<uid>`) | le lien d'activation est posé par l'agent (`lierSousHome`) ; le timer démarre avec le gestionnaire du compte |

`applyModule` traduit `ErrNonApplicable` en `skipped` : un module qui n'a pas
d'objet sur ce poste n'est pas un échec, et une GPO commune au parc ne met pas
chaque Debian en échec.

Les fichiers d'un module de compte écrits **hors** du `HOME` (la slice
`/etc/systemd/system/user-<uid>.slice.d` de `user_resource_limits`) suivent la
boucle de scan de la portée machine (`repartirParHome`) : la descente depuis le
`HOME` n'y a pas de sens.

Ces deux-là ne rendent rien de plus permissif. Mais une horloge qui suit d'autres
serveurs que ceux de la politique rend tous les horodatages du parc
incomparables ; une règle d'audit qui n'est plus chargée ne produit plus la trace
qu'on ira chercher après coup. `auditctl -D` vide toutes les règles du noyau
**sans toucher à un seul fichier** — une commande d'une ligne, aucune trace, et
le scan des fichiers déclare la machine conforme.

Quatrième lot — les modules dont l'effet est un état **compilé** :

| Type | Cible | Ce qui est constaté |
|---|---|---|
| `ca_trust` | nom de la CA | empreinte SHA-256 dans le bundle compilé, pas dans le fichier déposé |
| `dns_servers` | `global` | serveurs globaux de `resolvectl`, ordre indifférent |

L'appliqueur dépose une **source**, puis un outil en tire un état compilé — et
c'est celui-ci qui sert. Le scan des fichiers surveille la source ; ce lot
surveille le résultat.

Trois écarts échappaient au fichier pour `trusted_ca` : une CA mise en **liste
noire**, une CA retirée de `/etc/ca-certificates.conf` sur Debian, ou un magasin
régénéré avant que le fichier n'arrive puis plus jamais. Dans les trois cas la
source est intacte et **aucune connexion TLS ne fait confiance à cette autorité**.

L'empreinte porte sur le **DER**, pas sur le texte : `update-ca-trust` réécrit ce
qu'il agrège — longueur de ligne, ordre, en-têtes — et chercher le texte déposé
échouerait sur une machine parfaitement conforme.

#### Quelle famille de distribution, et à quoi on la reconnaît

| Famille | Répertoire d'ancrage | Commande | Suffixe |
|---|---|---|---|
| Debian/Ubuntu | `/usr/local/share/ca-certificates` | `update-ca-certificates` | `.crt` |
| RHEL/Rocky | `/etc/pki/ca-trust/source/anchors` | `update-ca-trust extract` | `.pem` |

**C'est la COMMANDE qui identifie la famille, pas le répertoire.** La détection
retenait le premier répertoire existant, Debian en tête de liste — or
`/usr/local/share/ca-certificates` est un répertoire ordinaire sous
`/usr/local`, que n'importe quel paquet peut créer. Une Rocky 9 était alors
prise pour une Debian et l'agent lançait `update-ca-certificates`, qui n'y
existe pas (recette du 24/09).

Le raisonnement tient au-delà du symptôme : un magasin n'est utilisable que si
le programme qui le **compile** est là, puisque déposer le fichier ne suffit pas
à rendre la CA effective. Un répertoire, lui, ne prouve rien.

Le répertoire garde un rôle — départager deux familles dont les deux commandes
sont installées — et, s'il manque alors que la commande est là, il est créé :
c'est un emplacement documenté de la distribution, pas un chemin inventé.
Lorsque aucune commande n'est trouvée, l'échec **nomme ce qui a été cherché**,
ce qui manquait au message d'origine.

Deux précautions, dans les deux cas :

- **L'ordre des serveurs NTP ne compte pas.** timesyncd bascule d'un serveur à
  l'autre selon leur disponibilité et peut réordonner ce qu'il rend. Le *nombre*
  compte : un serveur en trop est un serveur de temps que personne n'a demandé.
- **Une règle d'audit se retrouve par son étiquette, jamais par sa ligne.**
  `auditctl -l` normalise ce qu'il rend. Et la comparaison porte sur le champ qui
  suit `-k`, pas sur une sous-chaîne : une étiquette « vaultaire » se retrouve
  dans le chemin surveillé `/opt/vaultaire/config`, et une recherche naïve
  conclurait qu'une règle est chargée en lisant celle d'un autre.

#### Trois choses que ce lot refuse d'affirmer

**La version d'un paquet.** Chaque gestionnaire écrit ses versions à sa façon —
rpm préfixe d'une époque et suffixe d'une révision, dpkg fait autrement, et la
politique porte le plus souvent la version amont seule. Un comparateur qui se
tromperait déclarerait conforme une version qui ne l'est pas. Le vérificateur
affirme donc uniquement ce qu'il constate : le paquet est là, ou il n'y est pas.

**Une ACL récursive.** `getfacl` ne constate que le chemin de tête. Une entrée
retirée sur un sous-répertoire y échapperait. `applyFileACL` ne déclare donc
**aucune attente** quand la politique est récursive. Le silence est un défaut de
couverture, connu ; la fausse conformité est un défaut de confiance, et elle
contamine tout le rapport.

**Ce qui dépend d'un redémarrage.** `boot_params` et `kernel_module_policy`
écrivent une configuration qui ne prend effet qu'au prochain démarrage —
l'appliqueur le dit lui-même, « effectif au redemarrage ». Constater
`/proc/cmdline` ou `lsmod` signalerait une dérive sur toute machine en attente de
redémarrage : une alerte permanente que personne ne peut lever. Ils deviendront
vérifiables le jour où l'état saura porter « en attente de redémarrage ».

**Ce qui dépend d'une session.** `system_env` et `resource_limits` étaient
candidats, et paraissaient faciles.

Ce que `system_env` fixe, c'est ce qu'un *shell de connexion* recevra. L'agent
est un service : son environnement est celui de systemd au démarrage de la
machine. Lire `os.Getenv` constaterait quelque chose de vrai et de sans rapport.
Lancer un shell de connexion ne marche pas davantage — il faudrait le lancer
**pour chaque utilisateur**, puisque `~/.profile` et `/etc/profile.d/` peuvent
redéfinir la variable selon le compte.

`resource_limits` : l'appliqueur le dit dans son propre message, « nouvelles
sessions ». PAM lit `/etc/security/limits.d/` à l'*ouverture* d'une session.
Constater les limites du processus de l'agent, c'est constater celles de la
session sous laquelle il a été lancé — au démarrage de la machine, avant que la
politique n'ait été appliquée. Ce n'est pas une approximation, c'est une autre
mesure.

**Ce que le scan des fichiers couvre déjà.** `package_repo` paraissait un bon
candidat — « un dépôt désactivé à la main n'est vu par rien ». C'est faux :
`dnf config-manager --set-disabled` écrit `enabled=0` **dans le fichier `.repo`
de la GPO**, que le hachage voit ; côté apt, désactiver revient à retirer le
fichier, que le scan voit disparaître. Un vérificateur n'ajouterait qu'un cas
marginal, au prix d'une analyse de `dnf repolist` dont le format diffère entre
dnf4 et dnf5.

`ssh_known_hosts` est plus court encore : pas d'état compilé, pas de service à
recharger, pas de second fichier qui prendrait le dessus. L'idée d'un « fichier
qui le masque » venait d'une analogie avec les fragments de configuration, et
elle ne s'applique pas.

**Un vérificateur n'est pas déclaré quand rien n'a été chargé.** Quand le
redémarrage de timesyncd échoue alors que chrony n'est pas actif, la machine utilise
probablement ntpd :
`applyNTPConfig` ne déclare alors aucune attente, sans quoi le vérificateur
lirait les serveurs d'un autre démon. Un test garde l'ordre des deux gestes, et
un autre garde celui de `trusted_ca` — déclarer l'attente avant la régénération
du magasin ferait signaler une dérive sur une machine que l'appliqueur vient de
mettre en conformité.

**Ce que `dns_servers` ne constate pas.** Qu'un DNS posé sur une **interface** —
par DHCP — prime sur le global pour les requêtes de cette interface. Ce n'est pas
une dérive de ce module : il fixe le global, et le global est bien celui qu'il a
fixé. Le couvrir demanderait un module qui décide par interface, ce qui n'existe
pas.

Restent 23 modules sans vérificateur. Ils suivront, un par un : **une
vérification approximative est pire qu'aucune**, parce qu'elle déclare conforme
ce qui ne l'est pas et que personne ne va plus regarder.

#### Les garde-fous du registre

Trois tests, qui lisent les **sources** plutôt qu'une liste tenue à la main :

| Test | Ce qu'il empêche |
|---|---|
| `TestChaqueConstanteDAttenteAUnVerificateur` | une constante `Check…` sans vérificateur enregistré — l'attente serait ignorée en silence |
| `TestChaqueAttenteDeclareeSaitEtreVerifiee` | un `recordCheck` sans vérificateur — silence permanent, donc fausse conformité |
| `TestAucunVerificateurEnTrop` | un vérificateur que plus aucun appliqueur ne déclare — la déclaration a été retirée par mégarde |

La liste des constantes est **extraite de `verifiers*.go`**. Elle était écrite à
la main : juste pour cinq vérificateurs, fausse à trente-six, et fausse en
silence — un vérificateur oublié dans la liste n'est pas signalé, il n'est
simplement pas contrôlé. C'est le défaut même que ces tests existent pour
empêcher, reproduit dans les tests.

### `system_state` et `unverifiable` ne se confondent pas

Une commande absente, un délai dépassé : on ne sait pas, on ne constate pas.
C'est `unverifiable`, et rien n'est réappliqué. La distinction est celle
d'`unreadable` pour les fichiers — confondre les deux ferait relancer un service
sur une simple incertitude.

> **Ce paragraphe était faux jusqu'au TO-DO 135.** Le type existait, le rapport
> le portait, mais `ModulesConcerned` rendait le module quand même et
> `EnforceDrift` lui faisait perdre son empreinte : un `getfacl` désinstallé
> faisait rejouer `setfacl` à chaque cycle, indéfiniment. Un écart
> `unverifiable` reste désormais dans le rapport, où il se lit, et n'entre plus
> dans la liste des modules à rejouer.

Une attente dont le vérificateur est **inconnu** — état écrit par un agent plus
récent — est ignorée en silence, pour la même raison.

### En enforce

Comme pour les fichiers : l'empreinte du module est oubliée, le cycle suivant le
réapplique. La correction n'est jamais immédiate — réappliquer peut relancer un
service, et le faire à l'instant de la détection reviendrait à redémarrer sshd
pendant qu'un administrateur débogue.

### Enforce et audit ne se lisaient pas différemment *(2.3, TO-DO 86)*

Recette du 24/09 : « la dérive est signalée en audit comme en enforce, sans
différence visible ». C'était exact. Le rapport d'écart part **avant** la
correction ; côté machine, rien ne disait ensuite que c'était réparé, et la ligne
restait à « 1 écart(s) » jusqu'au scan du cycle d'après — une cadence entière.
Exactement ce qu'affiche l'audit, qui ne corrige rien.

Deux changements, tous deux dans l'agent :

- **le constat après application vaut pour la machine** (`runMachineCycleWith`) :
  quand le cycle vient de corriger un écart ou d'appliquer un module, l'agent
  rescanne et envoie l'état obtenu, comme il le faisait déjà pour un compte
  (plus bas). En enforce la ligne revient à `ok (N)` dans le cycle ; l'écart
  trouvé reste au journal du core, qui l'a reçu ;
- **l'audit se nomme** (`marquerLesNonCorriges`) : un écart dont **tous** les
  modules propriétaires sont en audit porte `NonCorrige`, et son détail part
  préfixé de `[audit : signale, non corrige]` (`MentionAudit`). C'est l'agent
  qui marque, parce que lui seul sait ce qu'il va rejouer : un fichier que se
  partagent un module en audit et un module en enforce **sera** reposé, et n'est
  pas marqué. Une incertitude (`unverifiable`, `unreadable`) ne l'est jamais.

Le préfixe voyage dans le champ de détail existant : ni trame ni colonne
nouvelle, et un core antérieur l'affiche tel quel.

### Une GPO modifiée : quand, et pas comment *(2.3, TO-DO 86)*

Le second symptôme de la même recette — « une GPO mise à jour ne semble rien
changer chez un client qui l'avait déjà appliquée » — **n'a pas été reproduit** :
un module modifié change d'empreinte et est réappliqué, en enforce comme en
audit, dans les deux portées. Ce qui y ressemble à s'y méprendre : rien ne part
quand on modifie une GPO. Une machine l'apprend à son prochain cycle, un compte
à sa prochaine ouverture de session, et le message rendu disait « mis à jour »,
point.

*(Depuis le TO-DO 169, la phrase nomme le bouton « Demander un cycle » de la
fiche de la GPO et `vlt gpo refresh --gpo <nom>` — plus `--all`, qui faisait
travailler tout le parc pour une seule GPO.)*

`action/gpo_prise_en_compte.go` ne change pas **quand** la politique
s'applique — pousser un cycle à tout un parc à chaque case cochée appartient à
qui exploite, et `vlt gpo refresh` existe pour cela. Il fait dire aux cinq
écritures (`modifierGPO`, `reglerModeDeriveGPO`, `ajouterModuleGPO`,
`modifierModuleGPO`, `supprimerModuleGPO`) ce qu'il va se passer, avec la
cadence réellement en vigueur. La phrase vient de l'**action** : les deux façades
l'affichent sans rien avoir à savoir.

Deux à-côtés, vus sur le banc :

- **retirer un module ne défait rien** — ce qu'il avait posé reste, et cesse
  d'être vérifié. Le message le dit, et dit comment le retirer (état `absent`
  d'abord) ;
- **une portée vidée gardait ses écarts pour toujours** : un rapport à zéro
  module remet désormais la dérive à zéro (`SaveApplyReport`), et l'état se lit
  « rien à vérifier ».

---

## Le scan du scope utilisateur

*(2.2, TO-DO 33.)* Jusque-là, le scan n'existait que pour la machine : les GPO
utilisateur étaient appliquées à l'ouverture de session et **plus jamais
vérifiées**. Un fichier posé dans le `HOME` puis modifié, supprimé ou rendu
illisible y restait aussi longtemps que l'empreinte de politique ne bougeait
pas — c'est-à-dire indéfiniment sur un parc stable.

C'est pourtant le scope où la dérive est la **plus probable**. Le `HOME` est le
seul endroit où l'utilisateur écrit librement sans être root : il n'a besoin
d'aucun privilège pour défaire ce que la politique a posé, et il n'a même pas
besoin de le vouloir — un `.bashrc` réécrit par un outil tiers suffit.

### Ce qui n'a rien demandé de neuf

Côté core, **rien**. `05_15` porte déjà le scope et le nom d'utilisateur, la
table `gpo_drift` a sa colonne `target_user`, et l'unicité de `gpo_compliance`
porte les trois colonnes. Le rapport utilisateur remonte par le chemin existant
et s'affiche là où s'affiche celui de la machine.

Sur le **mode** non plus : il est un attribut de la GPO, hérité par ses modules
(section suivante). `EnforceDrift` le lit module par module sans savoir de quel
scope il s'agit. Une GPO utilisateur qu'on préfère ne pas voir corriger dans les
`HOME` se met en audit comme n'importe quelle autre.

### Avant le cycle, pour la même raison que la machine

Le scan oublie l'empreinte des modules dérivés ; le cycle qui suit les réapplique
dans la foulée. L'utilisateur trouve donc son environnement remis en état **à
l'ouverture de session**, avant que son shell ne démarre.

Scanner après aurait reporté la correction au cycle suivant — et le cycle suivant
d'un scope utilisateur n'est pas dans une heure, c'est à la **prochaine
connexion**. Quelqu'un qui se connecte une fois par semaine aurait gardé son
`HOME` dérivé une semaine, signalé non conforme tout du long.

### Une vérification par délai, pas une par authentification *(TO-DO 142)*

Le scope machine a une boucle qui décide quand elle tourne. Le scope utilisateur
n'en a pas : il est déclenché par PAM, à chaque **authentification** du compte
sur le poste — un `ssh`, une ouverture de session sur la console, et, cas le
plus fréquent sur un poste de travail, chaque **déverrouillage d'écran** sous
GDM, qui repasse par la même pile. Scanner à chaque passage ferait hacher
l'inventaire et émettre une trame `05_15` à chaque retour de pause.

> Ce titre disait « pas une par `sudo` ». C'est inexact pour les piles
> qu'installe `rocky.sh` : le module y est posé dans `login`, `sshd` et
> `gdm-password`, **pas dans `sudo`**. Sur un poste installé normalement, il n'y
> a donc pas de commande privilégiée à distinguer d'une ouverture de session —
> c'est la réponse à la seconde moitié du TO-DO 142.

Le scan est borné à un par compte et par **`gpo_user_check_minutes`** — cinq
minutes par défaut, d'une minute à vingt-quatre heures. Passé ce délai depuis la
dernière vérification, la connexion suivante scanne, et le cycle qui suit repose
ce qui manque ; en deçà, elle ne scanne pas.

**Ce n'est plus la cadence machine.** La borne était `gpo_refresh_minutes`, une
heure par défaut : qui défaisait sa politique, se déconnectait et revenait dix
minutes plus tard retrouvait son dossier tel qu'il l'avait laissé. Les deux
durées ne répondent pas à la même question — celle du parc règle un trafic, on la
veut longue ; celle-ci règle un délai de réparation, on la veut courte. Les lier
obligeait à choisir entre un parc bavard et des dossiers réparés une fois par
heure.

Le réglage part dans les **quatre** réponses de politique, sur une ligne
`usercheck:<minutes>` — voir le [chapitre 05 du protocole](./ducky-network/05-gpo/02-trames.md).
Un agent face à un core qui n'annonce rien garde cinq minutes.

La borne vit en mémoire : un agent qui redémarre refait un scan de trop, ce qui
est le sens sûr de l'erreur.

### Le constat après application *(TO-DO 135)*

Le rapport d'écart part **avant** la correction — c'est voulu, côté machine comme
ici : si le poste s'arrête entre les deux, l'écart reste visible. Côté machine, le
tour suivant de la boucle rescanne et remet le compteur à zéro. Un compte n'a
pas de tour suivant : son prochain scan est à sa prochaine connexion, demain ou
jamais.

Quand un cycle utilisateur vient de **poser** au moins un module — sur un écart,
à la première connexion, ou parce que la politique a changé —, l'agent scanne
donc de nouveau et envoie ce second constat (`constaterApresApplication`). Sans
lui, un `HOME` réparé à 9 h restait affiché « 1 écart » jusqu'au retour de la
personne, et un compte qui venait de recevoir sa politique restait « non
vérifié ».

Ce constat ne corrige rien, ne compte pas comme une vérification due, et
n'efface aucune empreinte. Un écart qui subsiste — module en échec, politique en
audit — reste affiché, à juste titre.

*(2.3, TO-DO 86.)* La phrase « côté machine, le tour suivant rescanne » était
vraie et coûtait une cadence d'affichage faux : la machine envoie désormais le
même constat, par la même fonction — `constaterApresApplication(sessionKey,
scope, username)`.

### Deux connexions du même compte

Le cycle utilisateur est désormais **sérialisé par compte**. Deux connexions
simultanées — deux terminaux, ou un écran déverrouillé pendant une session `ssh` — lançaient
deux cycles en parallèle sur le même `HOME` et le même état local ; tant que le
cycle ne faisait qu'appliquer, les modules étant idempotents, cela passait. Le
scan ajoute une lecture suivie d'une écriture, et deux exécutions entrelacées y
perdraient l'une des deux corrections.

La seconde connexion **attend**, là où un second cycle machine abandonne : elle a
besoin que son environnement soit en place avant que la main ne soit rendue à
PAM.

> ⚠️ **Ce qui reste assumé.** Une seconde connexion pendant qu'une première
> travaille peut faire réécrire un fichier que l'utilisateur vient d'éditer. La
> politique est la source de vérité, et l'agent n'a aucun moyen fiable de savoir
> qu'une autre session est ouverte : compter les ouvertures et les fermetures PAM
> laisserait un compteur faussé par la première session tuée, et désarmerait la
> correction en silence — un défaut permissif invisible, exactement ce que
> `DefaultDriftMode` refuse par ailleurs. Un parc où ces interventions sont
> légitimes met les GPO concernées en audit.

---

## L'inventaire du scope utilisateur *(2.2, TO-DO 135)*

Le scan du scope utilisateur existait depuis le TO-DO 33, et il était juste. Il
ne **voyait rien**.

### Le défaut

L'inventaire est nourri au moment où un fichier est écrit. `writeSystemFile`
inscrivait ce qu'il écrivait ; le scope utilisateur, lui, écrit par
`writeUserFile` — un chemin à part, voulu par le TO-DO 97 —, et cette fonction
n'inscrivait **rien**. En chaîne : aucun fichier dans l'état du compte → le scan
sortait sur « rien à comparer » → aucun rapport → la conformité restait « non
vérifiée », et le cycle suivant recevait « politique inchangée ». Un fichier
supprimé dans un `HOME` n'était ni vu, ni reposé.

Les tests ne l'ont pas vu parce qu'ils fabriquaient leur état **à la main**, en
y inscrivant les fichiers que le vrai chemin n'inscrivait jamais. Ils vérifiaient
la règle, pas ce qui la nourrit.

### Un inventaire de travail par cycle

`inventaire.go`. L'inventaire de travail — ce qu'une application est en train
d'écrire — était une carte **globale au paquet**, partagée par tous les cycles.
Tant que seule la machine y écrivait, cela ne gênait personne. Y faire écrire les
comptes sans la séparer aurait attribué au module de l'un le fichier de l'autre :
deux personnes qui ouvrent une session à la même seconde relevaient la même
carte.

| Cycle | Inventaire | Durée de vie |
|---|---|---|
| machine | `inventaireMachine`, unique | **vidé** au début de chaque application |
| un compte | créé pour l'application | jeté avec elle |

Deux défauts dormants sont tombés au passage. La carte n'était **jamais vidée** —
son commentaire affirmait le contraire, `ResetManifest` n'avait aucun appelant
hors des tests. Et l'attribution comparait des **contenus** : deux modules qui
écrivent le même fichier avec le même contenu ne laissaient que le premier comme
propriétaire. Chaque inscription reçoit désormais un **rang** ; « ce que ce module
a écrit » se lit « ce qui porte un rang postérieur à sa marque de départ ».

### Les formes à employer

Un appliqueur qui connaît le scope utilisateur n'écrit, ne lit et ne retire que
par celles-ci. Chacune inscrit d'elle-même, dans l'inventaire du cycle qui
l'appelle.

| Geste | Fonction | Ce qui est inscrit |
|---|---|---|
| déposer un fichier **entier** | `writeUserFile(ctx, …)` | le fichier : chemin résolu, SHA-256, mode |
| retirer un fichier ou un répertoire vide | `removeUserFile(ctx, …)` | son absence |
| tenir un **bloc** dans un fichier de la personne | `writeUserBlock(ctx, …, bloc)` | une attente `file_block` sur le bloc |
| retirer le fichier où le bloc était seul | `removeUserBlock(ctx, …, bloc)` | le bloc doit rester absent — **pas** le fichier |
| relire un fichier | `readUserFile(ctx, …)` | rien |
| écrire un fichier **système** pour un compte | `ctx.writeSystemFile(…)`, `ctx.removeSystemFile(…)` | dans l'inventaire du compte |
| déclarer un état | `ctx.recordCheck(…)` | dans l'inventaire du compte |

Les formes **nues** — `writeSystemFile`, `removeSystemFile`, `recordCheck` —
inscrivent dans l'inventaire de la **machine**. Elles restent celles du scope
machine, et sont **interdites** à une fonction qui connaît le scope utilisateur.

`sentinelle_inventaire_test.go` le garde, par analyse de l'arbre syntaxique : il
interdit à ces fonctions les formes nues, tout accès au système de fichiers par
un **chemin** (`os.Remove`, `os.ReadFile`, `readFileIfExists`…), et les
primitives qui écrivent sans inscrire (`ecrireFichierUtilisateur`,
`retirerSousHome`). Une dérogation se déclare dans `appelsDeroges`, **avec son
motif**. C'est la classe d'erreur qui est fermée, pas l'occurrence.

### Le bloc, et non le fichier

`.bashrc`, `.profile`, `~/.ssh/config` appartiennent à la personne. La politique
n'y demande qu'une chose : que **son** bloc y soit, tel qu'elle l'a écrit. En
hacher la totalité aurait fait de chaque alias ajouté par l'utilisateur une
dérive, « corrigée » à la connexion suivante.

L'attente `file_block` (`verifiers_bloc.go`) porte le chemin, l'identifiant du
bloc et le hachage de son corps :

| Bloc | Délimité par | Posé par |
|---|---|---|
| `env` | les marqueurs généraux de Vaultaire | `user_env`, dans chaque fichier de démarrage du shell |
| `ssh:<alias>` | `# >>> vaultaire-gpo:<alias> >>>` … `<<<` | `user_ssh_client_config` |

Éditer le reste du fichier n'est pas un écart. Retirer le bloc, le modifier, ou
remplacer le fichier par un lien en est un. La cible s'écrit
`/home/alice/.bashrc#bloc:env` : c'est elle qu'on lit dans `vlt gpo status`.

### Un fichier, plusieurs modules

Toutes les variables d'environnement d'un compte vivent dans **un** fichier,
`.vaultaire_env`, et chacune est un module.

- **Il est écrit depuis la politique, sans être relu.** L'appliqueur relisait le
  fichier, remplaçait sa ligne et recopiait les autres. Une ligne ajoutée à la
  main survivait donc à toutes les réapplications, **et entrait dans le hachage
  de référence** : la correction d'une dérive consacrait ce qu'elle devait
  effacer. N'importe lequel des modules `user_env` produit désormais le fichier
  entier, depuis `ctx.Politique`, et tous produisent le même. Une variable
  retirée de la politique disparaît à la réécriture suivante — ce que le
  commentaire du code promettait déjà.
- **Ses modules en répondent ensemble.** `FileState.Owners` liste tous les
  modules qui écrivent un fichier, quand il y en a plusieurs. Un écart les fait
  rejouer **tous**, et le fichier ne quitte l'inventaire que lorsque le dernier
  d'entre eux a quitté la politique. Le champ n'est écrit que s'il y a plusieurs
  propriétaires ; `StateKey` reste renseigné, et un agent antérieur relit l'état
  sans erreur.

La règle vaut aussi pour la machine : `/etc/environment`, `ssh_known_hosts` et
le fragment GRUB sont écrits par plusieurs modules, et n'en rejouaient qu'un.

### Ce qu'un module rejoué déclare remplace ce qu'il déclarait

`BuildScopeState` se contentait d'**ajouter** : une entrée que le module ne
reproduisait plus restait dans l'état pour toujours. Exemple réel — la personne
supprime son `.zshrc` : l'attente posée dessus signale un écart, le module est
rejoué, ne retrouve plus le fichier, n'y pose rien… et l'attente est toujours
là. Écart signalé à chaque vérification, sans jamais converger.

Les entrées d'un module rejoué sont désormais retirées avant que les nouvelles
ne soient posées. C'est sans risque depuis que l'inventaire de travail repart de
zéro : un module rejoué réinscrit **tout** ce qu'il écrit.

### Les états écrits avant

Un compte dont la politique n'a pas bougé reçoit « politique inchangée » et
n'applique rien : son état, écrit par un agent antérieur, porte des empreintes
de modules et **aucun fichier**. Sans rien d'autre, la correction n'aurait pris
effet que pour les politiques modifiées après la mise à jour de l'agent.

`ScopeState.Inventaire` dit sous quelle règle d'inventaire un état a été écrit.
Un état en dessous de `versionInventaire` est rejoué **une fois**, à la première
connexion du compte (`rattraperInventaireUtilisateur`) — le journal de l'agent le
dit. La version vaut **2** depuis la 2.3 : les trois vérificateurs du TO-DO 163
(plus bas) n'entrent dans l'inventaire que si leurs modules sont rejoués. Les modules en **audit** ne sont pas rejoués : rejouer, c'est réécrire, et
l'audit est le mode où l'on a décidé de ne pas réécrire. Ils entreront dans
l'inventaire à leur prochaine modification, et restent « non vérifiés » d'ici là.

### Lire et retirer sous un `HOME`

Le TO-DO 97 a fermé l'**écriture** sous un `HOME`. Deux gestes voisins étaient
restés sur des chemins, et l'agent tourne en root sur un dossier que la personne
contrôle :

| Geste | Ce qui se passait | Avec |
|---|---|---|
| **lire** `~/.bashrc`, `~/.ssh/config` | `os.ReadFile` suit les liens ; ce qui était lu était réécrit dans un fichier **appartenant à l'utilisateur** | `ln -sf /etc/shadow ~/.bashrc` → `/etc/shadow` recopié chez la personne |
| **retirer** `/%h/.config/app.conf` | `os.Remove` résout les répertoires intermédiaires | `ln -s /etc ~/.config` → `/etc/app.conf` supprimé par root |

Tant qu'un module utilisateur n'était rejoué qu'au changement de sa GPO,
l'attaquant devait attendre que l'administrateur y touche. L'inventaire fait
rejouer un module dès que son fichier **dérive** — c'est-à-dire quand
l'utilisateur le décide. Le livrer sans fermer ces deux portes aurait transformé
deux défauts dormants en lecture de fichier à la demande.

`lireFichierUtilisateur` et `retirerSousHome` (`chemin_sur_linux.go`) passent par
la descente du TO-DO 97 : chaque composant ouvert relativement au précédent,
sans suivre un seul lien. La lecture refuse en outre ce qui n'est pas un fichier
ordinaire **appartenant au compte** — un lien physique vers un fichier de root se
présente comme un fichier ordinaire —, s'ouvre en `O_NONBLOCK` pour qu'un tube
posé là ne pende pas la session, et s'arrête à un mégaoctet.

Conséquence visible : un fichier de démarrage du shell qui est un **lien
symbolique** est désormais laissé tel quel — ni lu, ni remplacé. Le bloc va dans
ceux qui sont des fichiers ordinaires ; s'il n'y en a aucun et que `.bashrc` est
un lien, le module `user_env` échoue en le disant.

### `setfacl` et `git config` *(TO-DO 162)*

Deux appliqueurs passaient encore un **chemin** à une commande lancée en root.

- **`file_acl`.** `setfacl` suit les liens de son argument. Avec
  `ln -s /etc/shadow ~/partage`, une politique « donner au groupe X l'accès à
  `/%h/partage` » donnait à X l'accès à `/etc/shadow`. Vérifier le chemin avant
  d'appeler la commande ne ferme rien — il est remplacé entre les deux. La cible
  est donc **ouverte** par la descente sûre (`designerSousHome`), et la commande
  reçoit son descripteur sous la forme `/proc/<pid>/fd/<n>`, que le noyau résout
  vers l'objet lui-même. En récursif, `-P` interdit de suivre un lien rencontré
  en descendant.
- **`user_git_config`.** `git config --file ~/.gitconfig` puis
  `chown <compte> ~/.gitconfig`, tous deux en root, tous deux suivant les liens :
  avec `ln -s /etc/ld.so.preload ~/.gitconfig`, root créait le fichier puis le
  **donnait** à l'utilisateur. `git` travaille désormais sur une copie, dans un
  répertoire que seul root peut ouvrir, et le résultat revient par
  `ecrireFichierUtilisateur`. `chownToUser` a disparu.

Le scope machine garde ses chemins, pour la raison écrite dans
`writeSystemFile` : planter un lien sous `/etc` demande déjà d'être root.

### Ce qui n'est pas vérifié

| Module | Pourquoi | Suivi |
|---|---|---|
| `directory_manage` | un répertoire n'entre pas à l'inventaire, côté machine non plus | — |
| `user_password_policy`, changement forcé | il s'éteint de lui-même quand la personne obéit : ce ne serait pas un écart | voulu |
| `user_cron`, cible du lien d'activation | seule sa présence est sûre ; voir ci-dessous | voulu |

Silence, donc, et non fausse conformité : un compte qui ne reçoit que de tels
modules reste « non vérifié », et le résumé du parc le dit.

### Marqueurs de compte : une valeur par personne *(2.3, TO-DO 211)*

Les champs marqués `Marqueurs` dans le registre (`user_git_config.value`,
`user_env.value`) acceptent, développés **sur le poste**, pour chaque compte :

| Marqueur | Valeur | Exemple |
|---|---|---|
| `%u` | nom court du compte | `alice` |
| `%U` | nom complet du compte | `alice@acme.lan` |
| `%d` | domaine | `acme.lan` |
| `%n` | prénom et nom, depuis l'annuaire | `Alice Martin` |
| `%m` | adresse de messagerie, depuis l'annuaire | `alice@acme.lan` |
| `%%` | un `%` | |

- **Core** (`core/gpo/marqueurs.go`) : `ValidateModule` refuse un marqueur
  inconnu ou un `%` final. La politique de compte porte l'**identité**
  (`DeliveryPolicy.Identite`, lue par `GetUserByUsername`), repliée dans son
  empreinte : changer le nom ou l'adresse du compte redistribue la politique.
- **Agent** (`gpo/marqueurs.go`) : `developperMarqueurs` remplace les valeurs
  avant d'appliquer, en scope utilisateur seulement, et ajoute à l'empreinte du
  module celle des valeurs développées — la dérive compare donc à la valeur
  remplacée. `%n` ou `%m` sans identité : le module **échoue**, il n'écrit pas
  un marqueur brut. Un marqueur inconnu (politique d'un core plus récent) est
  laissé tel quel.
- L'identité voyage à côté des modules, hors de leur signature : TO-DO 253.

### Trois vérificateurs du scope utilisateur *(2.3, TO-DO 163)*

`user_git_config`, `user_password_policy` et l'activation de `user_cron` ne
déclaraient aucune attente : ce qu'ils posaient pouvait être défait sans que la
conformité le voie. `verifiers_utilisateur.go` :

| Attente | Cible | Ce qui est relu | Écart |
|---|---|---|---|
| `git_config` | `<chemin>#cle:<clé>` | la valeur de **cette clé**, par `git config --file <copie> --list -z` | clé retirée, valeur changée |
| `password_aging` | le compte | `max=` et `warn=`, par `chage -l` | valeurs changées |
| `user_timer` | le lien dans `timers.target.wants` | sa présence, et qu'il ne pointe pas vers `/dev/null` | lien disparu, timer masqué |

**La clé, pas le fichier** — même raisonnement que le bloc d'un `.bashrc` :
`~/.gitconfig` est à la personne, et en hacher la totalité aurait fait de chaque
alias une dérive. La valeur attendue est stockée hachée (`sha256=…`), ou
`etat=absent`. `git` lit une **copie** prise par descripteur, dans un répertoire
que seul root ouvre : il ne travaille jamais sous le dossier de la personne
(TO-DO 162), et `--file` n'inclut aucun autre fichier.

**Le timer : seulement ce dont on est sûr.** Lien disparu, ou remplacé par un
lien vers `/dev/null` (c'est ce que fait `systemctl --user mask`) : écart. Autre
chose qu'un lien à cet endroit : `unverifiable`, pas un écart. La cible du lien
n'est pas comparée à un nom — systemd en écrit plusieurs formes selon la
version, et un vérificateur qui se trompe fait rejouer un module à chaque
connexion.

**Tout passe par un descripteur.** `SystemCheck.Compte` — posé par le scan au
moment de vérifier, jamais lu dans l'état enregistré (`json:"-"`) — fait passer
ces lectures par `etatSousHome`, `constaterSousHome` et `lireLienSousHome`
(`O_PATH|O_NOFOLLOW`, `readlinkat`). `verifierACL` suit la même voie quand il
vérifie pour un compte.

**Un compte introuvable est `unverifiable`**, pas `unreadable` : le second fait
rejouer le module, ce qui n'a aucun sens pour un compte qui n'existe plus sur
le poste.

Au passage : `user_cron` à l'état absent retirait les deux unités et laissait
le lien d'activation, pendant.

---

## La signature des politiques *(2.2, TO-DO 52)*

Le champ `signature` du document existait depuis longtemps, vide. Il l'est
resté : la signature voyage en **queue du manifeste**, sur la ligne `sig:`.

### Pourquoi pas dans le document

On signe un document, on y insère la signature, et le document n'est plus celui
qui a été signé. Il aurait fallu une **forme canonique** — donc une seconde
implémentation du hachage côté agent, exactement ce que ce paquet refuse par
ailleurs pour l'empreinte de politique : *« deux implémentations du même hachage
dans deux modules Go finiraient par diverger »*. La ligne de manifeste l'évite,
et suit la recette déjà éprouvée par `refresh:` et `sync:`.

### Ce qui est signé

```
vaultaire-gpo-v1
<computeur_id>
<scope>
<username>
<empreinte>
<somme de contrôle>
```

Trois décisions tiennent dans ces six lignes :

- **`vaultaire-gpo-v1`** est une séparation de domaine. La même clé ne pourra
  jamais signer autre chose qui soit pris pour une politique, et la version
  permet de changer la composition un jour sans qu'une signature ancienne reste
  valable pour la nouvelle règle.
- **`computeur_id`, `scope`, `username`** lient la politique à son
  **destinataire**. Signer les seuls octets du document aurait laissé une
  politique valide rejouable d'une machine à l'autre : une politique de scope
  machine ne nomme pas la machine.
- **la somme de contrôle** couvre le document. L'agent la vérifie contre les
  octets qu'il a réassemblés *avant* de vérifier la signature : signer la somme
  revient donc à signer le document, sans lui faire recalculer une empreinte
  canonique.

RSA-PSS SHA-256, bibliothèque standard des deux côtés. Pas de format SSH : le
lire aurait coûté à l'agent une dépendance entière — `golang.org/x/crypto` — pour
une seule fonction d'analyse, et l'agent n'a aujourd'hui que deux dépendances.

### La clé : `gpo_signing`, et pourquoi pas `server_main`

C'est la question qui décide de la valeur de la fonctionnalité.

`server_main` est la clé de **transport**. L'agent l'obtient du core au moment de
se connecter et la confronte à une **liste** d'empreintes de confiance — une
liste qui peut s'allonger, puisqu'un core déjà de confiance peut en annoncer
d'autres dans la `04_04` (*« tout core de confiance peut ajouter de la
confiance »*). Signer avec elle n'aurait donc rien prouvé de plus que le
tunnel : un nœud entré par transitivité aurait signé ses propres politiques.

`gpo_signing` est **posée à l'installation** (`create -c … --join` dépose
`gpo_signing_key.pem` à côté de `core_key_fingerprint`) et **ne s'apprend
jamais** en route. La confiance de transport peut s'étendre ; celle des
politiques, non.

Elle vit dans la table `certificates`, dont le nom est unique : les cores d'un
cluster partagent une base, donc la clé, sans aucun travail de réplication.

> ⚠️ **Ce que la signature ne couvre pas.** Un core dont la base est compromise
> détient cette clé comme toutes les autres. Seul un secret hors de la base
> protégerait de cela, avec un autre coût d'exploitation. Ce qu'elle apporte :
> la politique porte sa preuve **avec elle**, indépendamment du canal — un
> document réassemblé, mis en cache, rejoué, ou servi par un nœud entré dans la
> confiance de transport ne s'applique plus sans la clé du cluster.

### La migration

Quatre cas, et le premier décide de tout :

| Machine | Signature | Exigence | Résultat |
|---|---|---|---|
| **sans clé** | — | quelconque | appliquée. Elle ne peut rien vérifier ; refuser couperait les GPO d'un parc installé avant cette version |
| avec clé | présente | quelconque | **doit être valide**. Une signature fausse n'est pas une signature absente |
| avec clé | absente | posée | **refus** (`signature_invalide`) |
| avec clé | absente | non posée | appliquée, avec un WARNING — c'est l'état de migration, et il doit se voir |

L'exigence est un réglage du **core**, poussé sur la ligne `sigreq:` de chaque
manifeste : `vlt gpo signature on`. Décidée par l'agent (« qui a la clé exige »),
elle aurait été **irréversible** — revenir en arrière aurait demandé de repasser
sur chaque machine. Poussée, elle s'active et se retire en une commande.

`vlt gpo signature` sans argument dit l'état et l'empreinte de la clé du
cluster ; `on` est **refusé** si le core n'a pas de clé de signature, parce que
le message d'erreur arriverait sinon sur les machines et non devant celui qui
tape la commande.

---

## L'historique des applications *(2.2, TO-DO 53)*

`gpo_compliance` et `gpo_module_report` sont **écrasées** à chaque rapport :
elles répondent à « où en est-on maintenant ». Devant une machine en `partial`,
la question suivante est pourtant toujours la même — **« depuis quand ? »** —, et
la réponse était dans le journal, mêlée à tout le reste.

`gpo_apply_history` y répond. Une ligne par **changement**, pas par cycle :

- écrire une ligne par rapport aurait fait, sur mille machines qui rapportent
  toutes les heures, vingt-quatre mille lignes par jour pour dire vingt-quatre
  mille fois « toujours pareil » ;
- la table aurait grossi au rythme du **parc**, pas à celui des **événements**,
  et « depuis quand » aurait demandé de parcourir des milliers de lignes
  identiques.

Une ligne est donc écrite quand le **statut** ou l'**empreinte** diffère du
dernier enregistrement. Une machine saine et stable en produit une, à son
premier rapport, et plus rien. Une machine qui casse en produit une le jour où
elle casse : c'est exactement celle qu'on cherche.

L'écriture se fait dans la **même transaction** que l'état courant : à part, une
panne entre les deux laisserait un historique qui affirme un changement que
l'état courant ne montre pas.

Le champ `modules_en_echec` retient les clés fautives, **bornées à 20** — une
machine hors service fait échouer tous ses modules à la fois. Le détail complet
du dernier rapport reste dans `gpo_module_report`.

Rétention : `gpo_history_retention_days`, 90 jours par défaut, purgée à la
cadence des journaux (`log_purge_hours`). Plus longue que celle des journaux, et
c'est voulu : la table ne grossit qu'aux changements, et « depuis quand cette
machine échoue » se demande souvent des mois après.

Affichage : `vlt gpo status <machine>`, section « Changements d'état », et la
fiche de conformité du portail. La fiche machine (**Admin → Machines**) y
renvoie.

---

## Le mode de dérive — enforce ou audit

> **La détection ne change jamais. Seul change ce qu'on fait de ce qu'on a
> détecté.**

Un écart est constaté, journalisé et remonté au core dans les deux modes. Ce que
le mode décide, c'est la suite :

| Mode | Ce que l'agent fait de l'écart |
|---|---|
| `enforce` | oublie l'empreinte du module — le cycle suivant le réapplique |
| `audit` | rien. L'écart reste, et reste visible |

### Où il est réglé

Sur la **GPO**, colonne `gpo.drift_mode`. Les modules en héritent à la
résolution.

```bash
vlt gpo mode <nom_gpo> audit      # ou enforce
```

Également dans **Admin → GPO → une GPO → Réglages**. Les deux passent par
l'action `gpo.set_drift_mode`, qui exige `write:update:gpo` sur **chaque**
domaine couvert par la GPO — comme toute écriture de ce fichier.

### Pourquoi sur la GPO, et pas ailleurs

**Pas dans le binaire de l'agent.** C'est d'où le mode vient : une variable
`CurrentDriftMode` que personne ne renseignait. Le mode audit était donc
inatteignable en production, et un parc qui l'aurait voulu aurait eu besoin d'un
second binaire.

**Pas dans `client_software.yaml`.** Moins cher, et faux : cela remet la décision
sur la machine, c'est-à-dire sur la partie qui dérive. Un poste dont quelqu'un
édite le fichier se déclarerait en audit et ne serait plus jamais corrigé, sans
que rien ne le signale côté serveur.

**Pas un réglage global du parc.** Un parc n'est pas homogène : un groupe
« laboratoire » où les interventions manuelles sont légitimes veut du
signalement, le reste veut de la correction.

**Pas un mode effectif par scope non plus.** Une machine reçoit les GPO de tous
ses groupes. Si la fusion devait trancher, la machine du laboratoire qui reçoit
aussi une GPO du parc repasserait entièrement en enforce — ou, dans l'autre sens,
une seule GPO en audit désarmerait la correction de toutes les autres. Le mode
suit donc le **module**, hérité de sa GPO d'origine, et chaque règle s'applique à
ses propres modules.

### Comment il atteint le parc

C'est le point qui a décidé de l'implémentation. Le serveur ne livre une
politique que si son empreinte diffère de celle que l'agent annonce ; sinon il
répond `05_03` / `05_07`, qui ne transportent rien. Un mode livré uniquement dans
le document JSON n'aurait donc atteint que les machines dont la politique change
**par ailleurs** — c'est-à-dire peut-être jamais.

Deux empreintes, deux traitements opposés, et c'est délibéré :

| Empreinte | Le mode y entre ? | Conséquence |
|---|---|---|
| **politique** (`CanonicalJSON`) | oui | changer le mode fait retélécharger le document |
| **module** (`ModuleFingerprint`) | non | aucun module n'est réappliqué pour autant |

Le changement de mode coûte donc un transfert de politique et zéro
réapplication : tous les modules ressortent `unchanged`. Aucun service relancé,
aucun paquet réinstallé.

### Le défaut est silencieux

`enforce` n'est écrit **nulle part** — ni dans le champ `drift_mode` du module
livré, ni dans `applied_policies.json`. C'est ce qui rend la migration gratuite :

- une GPO dont la colonne vaut `enforce` produit exactement l'empreinte qu'elle
  produisait avant l'existence de la colonne. Aucun parc ne retélécharge quoi que
  ce soit à la mise à jour ;
- un état local écrit par un agent antérieur n'a pas de clé `modes`, se relit
  sans erreur, et vaut « tout en enforce » — l'ancien comportement à l'identique ;
- un agent récent parlant à un core ancien ne reçoit aucun mode, et applique
  enforce.

Le défaut ne peut pas être `audit`. Chaque trou d'information — core plus ancien,
état tronqué, valeur inconnue, faute de frappe en base — deviendrait sinon une
machine qui cesse d'être corrigée sans que personne ne le sache.

### Ce que l'agent mémorise, et pourquoi

`applied_policies.json` porte une carte `modes` : clé d'état → mode, pour les
seuls modules qui s'écartent du défaut.

Le scan tourne **avant** le cycle et sans avoir parlé au serveur : il n'a aucune
politique fraîche sous la main, donc la seule façon pour lui de connaître le mode
d'un module est de le trouver écrit là où l'application l'a laissé. C'est aussi
ce qui fait tenir le mode quand le core est injoignable — sinon une machine
coupée du serveur se rabattrait sur enforce et corrigerait des écarts
délibérément placés sur un poste déclaré en audit.

Le mode enregistré vient toujours de la politique **courante**, jamais de l'état
précédent : hériter de l'ancien laisserait la machine en audit après un retour en
enforce, c'est-à-dire exactement au moment où l'administrateur vient de décider
le contraire.

`ForgetModule` efface l'empreinte du module, **pas** son mode : le mode décrit ce
qu'il faut faire du module, pas le fait qu'il soit appliqué.

### Ce qu'audit ne fait pas

Une GPO en audit reste **appliquée** normalement à chaque cycle. Le mode ne
touche qu'à la correction d'un écart constaté entre deux cycles.

Une machine durablement dérivée en audit n'écrit rien dans son état local, et
n'efface donc pas son empreinte de politique. Sans cela elle retéléchargerait et
recomparerait toute sa politique à chaque tour, une fois par heure, pour aboutir
à « rien à faire » à tous les coups.

### Où le voir

| Question | Où |
|---|---|
| Quel mode porte cette GPO ? | Admin → GPO → Réglages |
| Qui l'a changé, et quand ? | journal `SECURITY` — la trace est écrite au même titre que l'activation |
| Cette machine est-elle dérivée ? | `vlt gpo drift` — indépendant du mode, un écart est un écart |

---

## Où la conformité s'affiche

Deux façades, **un seul code de décision**.

| | |
|---|---|
| `vlt gpo status` / `drift` / `status <id>` | `core/command/command_gpo` |
| **Admin → Conformité** (`/admin/gpo/compliance`) | `core/web_serveur/web_admin_conformite.go` |

Ni l'une ni l'autre ne trie, ne décide d'un état ni ne compose un libellé. Tout
cela vit dans `db_gpo` :

| Fonction | Ce qu'elle décide |
|---|---|
| `RegrouperParMachine` | **une ligne par machine** : quelle portée la date, quels comptes remontent, et l'ordre |
| `LigneMachine.Fraicheur`, `Silencieuse`, `VuLe` | l'état de suivi de la machine, jugé sur sa portée **machine** |
| `LigneMachine.ARemonter`, `EtatDesComptes` | les comptes à montrer sous la machine ; « 3 ok », « 1 en écart sur 3 » |
| `LigneMachine.ARetenirDansLaVueDesEcarts` | ce que `drift` montre |
| `TrierMachines` | l'ordre — silence, puis échecs, puis écarts, ceux d'un compte compris |
| `ComplianceRow.Fraicheur` | « à jour », « en retard », « jamais » |
| `ComplianceRow.EtatConformite` | « non vérifié », « rien à vérifier », « ok (N) », « N écart(s) » |
| `ComplianceRow.ModulesAppliques` | « N/M », ou « - » si rien n'a été dit |
| `ComplianceRow.ARetenirDansLaVueDesEcarts` | ce que `drift` montre |
| `ResumerParc` / `ResumeParc.Lisible` | le résumé, compté en **machines** |
| `AgeRelatif` | « il y a 2h » |

Ces fonctions ont d'abord vécu en privé dans `commandgpo`. Tant qu'il n'y avait
qu'une façade, cela n'avait aucune conséquence ; le jour où le portail a eu sa
page, il n'avait que deux choix — les recopier ou les remonter.

**Recopier aurait produit deux vues qui disent *presque* la même chose.** Presque
est le pire cas : personne ne remarque l'écart tant qu'il est petit, et quand il
grandit, on ne sait plus laquelle des deux avait raison. C'est justement la vue
qu'on consulte quand quelque chose ne va pas.

`conformite_sans_divergence_test.go` inspecte la page web et refuse qu'elle
recalcule un seuil, trie, ou recompose un compteur — et vérifie l'inverse, qu'elle
appelle bien les fonctions partagées. Une inspection du texte, parce que rendre
la page pour la comparer demanderait une base peuplée, un serveur HTTP et un
agent qui rapporte : ce test-là n'existerait pas.

Aucune de ces fonctions n'appelle `time.Now()` : l'instant est un paramètre. Un
rendu qui prend l'heure lui-même ne se teste qu'en attendant trois heures.

### Une ligne par machine *(2.3, TO-DO 143)*

Les deux façades rendaient une ligne par **portée** : une machine et trois
comptes, quatre lignes — et « en retard » se jugeait compte par compte. Or un
compte ne dit rien entre deux sessions, et c'est normal : une personne partie
en congé faisait une ligne « en retard » sur un poste qui allait très bien.

`RegrouperParMachine` rend une `LigneMachine` par poste :

- **la fraîcheur est celle de la portée machine** — c'est elle qui parle à chaque
  cycle. Un poste sans portée machine (aucune GPO de machine) est daté par son
  compte le plus récent ;
- **un compte ne remonte que s'il a quelque chose à montrer** : un écart, un
  module en échec, ou jamais vérifié. Les autres sont comptés dans
  `EtatDesComptes` et lisibles dans la fiche ;
- **la machine hérite de ce qui va mal chez ses comptes** pour le tri et pour
  `drift`.

L'action `gpo.list_compliance` rend toujours des **portées** : c'est l'unité que
le filtre de périmètre compte quand il en masque, et son message dit « N
portée(s) suivie(s) sur M machine(s) ». Le regroupement est fait après, par les
façades, toutes deux par la même fonction.
