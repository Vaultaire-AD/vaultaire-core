package gpo

import (
	"fmt"
	"os"
	"strings"

	"duckynetworkclient/V1/duckynetwork/logs"
)

// Appliqueurs des modules de scope machine.
//
// Règle commune : Vaultaire écrit dans des fichiers qui lui appartiennent
// (fragments dédiés en .d/), jamais dans les fichiers principaux de la
// distribution. Un administrateur doit pouvoir retirer Vaultaire en supprimant
// ses fragments, sans avoir à réparer sshd_config ou sysctl.conf à la main.

const (
	// « 00- » : sshd retient la PREMIÈRE valeur lue (TO-DO 182). Nommé « 99- »,
	// le fragment passait après tous les autres, et n'importe lequel le
	// masquait. Ce qui précède la ligne Include de sshd_config l'emporte
	// toujours : c'est ce que la vérification par `sshd -T` signale.
	sshFragmentPath = "/etc/ssh/sshd_config.d/00-vaultaire-gpo.conf"
	// L'ancien nom, retiré à la première application qui suit.
	sshFragmentAncien = "/etc/ssh/sshd_config.d/99-vaultaire-gpo.conf"
	sshBannerPath     = "/etc/ssh/vaultaire-banner"
	sysctlDir         = "/etc/sysctl.d"
	sudoersDir        = "/etc/sudoers.d"
)

// applySSHServerConfig écrit le fragment sshd et recharge le service.
//
// La configuration est validée par `sshd -t` AVANT rechargement, et le fragment
// précédent est restauré en cas d'échec. Sans ce retour arrière, une directive
// invalide poussée sur le parc empêcherait sshd de redémarrer et couperait
// l'accès à toutes les machines — sans moyen d'y revenir.
func applySSHServerConfig(ctx Context, m Module) (string, error) {
	banner := m.RawParam("banner_text")
	if strings.TrimSpace(banner) != "" {
		if err := writeSystemFile(sshBannerPath, banner, 0o644); err != nil {
			return "", fmt.Errorf("banniere SSH : %v", err)
		}
	}
	directives := directivesSSH(m)
	if len(directives) == 0 {
		return "", fmt.Errorf("aucune directive a ecrire")
	}

	previous, hadPrevious := readFileIfExists(sshFragmentPath)
	content := "# Fichier genere par Vaultaire GPO. Ne pas editer a la main.\n" +
		strings.Join(directives, "\n") + "\n"

	if err := writeSystemFile(sshFragmentPath, content, 0o644); err != nil {
		return "", err
	}

	if commandExists("sshd") {
		if _, err := runCommand("sshd", "-t"); err != nil {
			restoreOrRemove(sshFragmentPath, previous, hadPrevious)
			return "", fmt.Errorf("configuration sshd refusee, fragment precedent restaure : %v", err)
		}
	}

	if commandExists("systemctl") {
		if _, err := runCommand("systemctl", "reload", "sshd"); err != nil {
			// Certaines distributions nomment l'unité « ssh ».
			if _, errAlt := runCommand("systemctl", "reload", "ssh"); errAlt != nil {
				restoreOrRemove(sshFragmentPath, previous, hadPrevious)
				return "", fmt.Errorf("rechargement sshd impossible, fragment precedent restaure : %v", err)
			}
		}
	}

	// L'ATTENTE, puis le CONSTAT — TO-DO 182.
	//
	// L'attente est inscrite d'abord : le scan de conformité la revérifiera à
	// chaque cycle, que l'application réussisse ou non. Le constat vient
	// ensuite : un fragment écrit et rechargé, mais masqué par une directive
	// lue avant lui, n'a AUCUN effet — le dire « appliqué » serait mentir.
	recordCheck(CheckSSHEffectif, "sshd", attenteSSHD(directives))
	if commandExists("sshd") {
		enVigueur, err := configurationSSHDEnVigueur()
		if err != nil {
			return "", err
		}
		if ecarts := ecartsSSHD(champsAttendus(attenteSSHD(directives)), enVigueur); len(ecarts) > 0 {
			return "", fmt.Errorf("fragment ecrit mais sans effet : %s — %s",
				strings.Join(ecarts, " ; "), motifMasque)
		}
	}

	// L'ancien « 99- » ne part qu'une fois le nouveau fragment validé,
	// rechargé et CONSTATÉ efficace. Sur un échec, il reste : l'état le connaît
	// encore, et le retirer ferait signaler sa disparition comme une dérive.
	retirerAncienFragmentSSH()

	return fmt.Sprintf("%d directive(s) ecrite(s) dans %s", len(directives), sshFragmentPath), nil
}

// retirerAncienFragmentSSH supprime le fragment de son ancien nom, s'il est
// bien de Vaultaire. Un fichier du même nom écrit par quelqu'un d'autre reste.
func retirerAncienFragmentSSH() { retirerAncienFragment(sshFragmentAncien) }

// retirerAncienFragment supprime un fragment de son ancien nom s'il porte
// l'en-tête de Vaultaire — les deux formes qu'il a eues.
func retirerAncienFragment(chemin string) {
	contenu, ok := readFileIfExists(chemin)
	if !ok || !(strings.HasPrefix(contenu, "# Fichier genere par Vaultaire GPO") ||
		strings.HasPrefix(contenu, "# Genere par Vaultaire (GPO)")) {
		return
	}
	_, _ = removeSystemFile(chemin)
}

// directivesSSH rend les directives que le module fixe, sans rien écrire.
//
// Séparée de l'appliqueur pour le TO-DO 182 : l'attente `sshd -T` se déclare
// aussi SANS appliquer, pour un module posé par un agent d'avant le correctif.
func directivesSSH(m Module) []string {
	var directives []string

	simple := []struct{ param, keyword string }{
		{"permit_root_login", "PermitRootLogin"},
		{"password_authentication", "PasswordAuthentication"},
		{"pubkey_authentication", "PubkeyAuthentication"},
		{"allow_tcp_forwarding", "AllowTcpForwarding"},
		{"x11_forwarding", "X11Forwarding"},
	}
	for _, s := range simple {
		value := m.Param(s.param)
		if value == "" || value == "unchanged" {
			continue
		}
		directives = append(directives, s.keyword+" "+value)
	}
	for _, s := range []struct{ param, keyword string }{
		{"max_auth_tries", "MaxAuthTries"},
		{"client_alive_interval", "ClientAliveInterval"},
	} {
		if value := m.Param(s.param); value != "" {
			directives = append(directives, s.keyword+" "+value)
		}
	}

	if strings.TrimSpace(m.RawParam("banner_text")) != "" {
		directives = append(directives, "Banner "+sshBannerPath)
	}
	return directives
}

// applySysctl écrit une clé sysctl dans un fichier dédié et l'applique à chaud.
func applySysctl(ctx Context, m Module) (string, error) {
	key := m.Param("key")
	value := m.Param("value")
	if key == "" || value == "" {
		return "", fmt.Errorf("cle ou valeur sysctl manquante")
	}

	// Un fichier par clé : retirer une clé de la politique revient à supprimer
	// son fichier, sans avoir à réécrire un fichier partagé.
	path := fmt.Sprintf("%s/90-vaultaire-%s.conf", sysctlDir, strings.ReplaceAll(key, "/", "_"))
	content := "# Genere par Vaultaire GPO\n" + key + " = " + value + "\n"

	if err := writeSystemFile(path, content, 0o644); err != nil {
		return "", err
	}

	if commandExists("sysctl") {
		if _, err := runCommand("sysctl", "-w", key+"="+value); err != nil {
			// L'écriture persistante a réussi : la valeur sera prise au prochain
			// démarrage même si l'application à chaud échoue (clé absente du
			// noyau courant, espace de noms restreint en conteneur).
			return "", fmt.Errorf("valeur ecrite dans %s mais application a chaud refusee : %v", path, err)
		}
		// Le FICHIER est déjà surveillé ; la valeur EN VIGUEUR ne l'était pas.
		// Un « sysctl -w » passé à la main change le noyau sans toucher au
		// fichier, et le scan déclarait la machine conforme.
		//
		// Déclarée seulement si sysctl existe : sans lui, rien n'a été appliqué
		// à chaud, et il n'y a donc pas de valeur courante à constater.
		recordCheck(CheckSysctl, key, value)
	}
	return fmt.Sprintf("%s = %s (%s)", key, value, path), nil
}

// applySudoersRule génère un fichier sudoers depuis le jeu de commandes reçu.
//
// Le contenu du jeu voyage AVEC le module : l'agent n'a aucune table locale de
// jeux, sinon créer un jeu custom depuis l'interface serait sans effet sur le
// parc. La règle reste bornée par la validation faite côté serveur à
// l'enregistrement du jeu — chemins absolus, pas de métacaractère shell, pas de
// joker — et revérifiée ici avant écriture.
func applySudoersRule(ctx Context, m Module) (string, error) {
	group := m.Param("group")
	commandSet := m.Param("command_set")
	if group == "" || commandSet == "" {
		return "", fmt.Errorf("groupe ou jeu de commandes manquant")
	}

	definition, ok := m.Definition("command_set")
	if !ok {
		return "", fmt.Errorf(
			"jeu de commandes %q non transmis par le serveur : agent trop ancien pour cette politique", commandSet)
	}
	commands := definition.Lines()
	if len(commands) == 0 {
		return "", fmt.Errorf(
			"jeu de commandes %q vide cote serveur : definissez son contenu dans Admin -> GPO -> Restrictions", commandSet)
	}
	if err := checkSudoCommands(commands); err != nil {
		return "", err
	}

	tag := ""
	if m.BoolParam("nopasswd") {
		tag = "NOPASSWD: "
	}

	path := fmt.Sprintf("%s/90-vaultaire-%s", sudoersDir, group)
	content := fmt.Sprintf(
		"# Genere par Vaultaire GPO — jeu de commandes %q\n%%%s ALL=(ALL) %s%s\n",
		commandSet, group, tag, strings.Join(commands, ", "))

	previous, hadPrevious := readFileIfExists(path)
	if err := writeSystemFile(path, content, 0o440); err != nil {
		return "", err
	}

	// visudo valide la syntaxe avant que le fichier ne soit pris en compte. Un
	// sudoers invalide casse sudo pour toute la machine, y compris pour réparer.
	if commandExists("visudo") {
		if _, err := runCommand("visudo", "-cf", path); err != nil {
			restoreOrRemove(path, previous, hadPrevious)
			return "", fmt.Errorf("regle sudoers refusee, etat precedent restaure : %v", err)
		}
	}

	return fmt.Sprintf("groupe %s : %s (%d commande(s))", group, commandSet, len(commands)), nil
}

// sudoForbiddenChars reprend les caractères refusés par le serveur à
// l'enregistrement d'un jeu : chaînage, redirection, substitution, jokers.
//
// La vérification est refaite ici en défense en profondeur. Le contenu vient
// d'un serveur authentifié, mais il finit dans un fichier sudoers : un seul
// caractère non filtré y transformerait une règle bornée en accès root complet,
// et le coût de la revérification est nul comparé à celui de l'erreur.
const sudoForbiddenChars = ";&|<>$`(){}[]*?!\\\"'\t\n\r"

// checkSudoCommands valide la forme des commandes avant écriture.
func checkSudoCommands(commands []string) error {
	for i, command := range commands {
		if command == "ALL" {
			if len(commands) > 1 {
				return fmt.Errorf("ligne %d : ALL ne peut pas etre combine avec d'autres commandes", i+1)
			}
			return nil
		}
		if strings.ContainsAny(command, sudoForbiddenChars) {
			return fmt.Errorf("ligne %d : caractere interdit dans %q", i+1, command)
		}
		fields := strings.Fields(command)
		if len(fields) == 0 || !strings.HasPrefix(fields[0], "/") {
			return fmt.Errorf("ligne %d : chemin absolu attendu, recu %q", i+1, command)
		}
	}
	return nil
}

// applyPackage installe ou retire un paquet.
func applyPackage(ctx Context, m Module) (string, error) {
	pkg := m.Param("package")
	state := m.Param("state")
	version := m.Param("version")
	if pkg == "" {
		return "", fmt.Errorf("nom de paquet manquant")
	}

	manager, err := detectPackageManager()
	if err != nil {
		return "", err
	}
	// Le nom du catalogue est celui de Debian ; une distribution RPM l'appelle
	// parfois autrement (recette du 29/10 : « auditd » introuvable sur Rocky).
	catalogue := pkg
	pkg = nomDePaquetPour(manager, pkg)

	target := pkg
	if version != "" && state == "present" {
		if manager == "apt-get" {
			target = pkg + "=" + version
		} else {
			target = pkg + "-" + version
		}
	}

	var args []string
	switch {
	case state == "absent":
		args = []string{"-y", "remove", pkg}
	case manager == "apt-get":
		// --force-confold : conserver le fichier de configuration DÉJÀ PRÉSENT.
		//
		// Conséquence directe de l'ordre d'application : les modules de fichiers
		// (phase 10-19) passent avant les paquets (phase 30). L'installeur
		// trouve donc une configuration déjà déposée par la GPO et la considère
		// comme un « conffile » modifié localement.
		//
		// Sans cette option, le comportement dépend du frontend : en mode
		// interactif dpkg pose la question et bloque, en non interactif il
		// applique une valeur par défaut qui a varié selon les versions. Une
		// configuration déployée par GPO ne doit jamais être écrasée par le
		// paquet — c'est elle qui fait foi, c'est tout l'intérêt de la déposer
		// avant.
		args = []string{"-y",
			"-o", "Dpkg::Options::=--force-confold",
			"-o", "Dpkg::Options::=--force-confdef",
			"install", target}
	default:
		// dnf/yum/zypper ne remplacent jamais un fichier de configuration
		// modifié : ils écrivent le leur à côté en .rpmnew. Le comportement
		// voulu est donc déjà celui par défaut, rien à forcer.
		args = []string{"-y", "install", target}
	}

	env := ""
	if manager == "apt-get" {
		// apt refuse d'agir sans terminal si une question se présente ; le mode
		// non interactif évite un blocage indéfini au démarrage de la machine.
		env = "DEBIAN_FRONTEND=noninteractive"
		os.Setenv("DEBIAN_FRONTEND", "noninteractive")
	}

	// Déjà là, sans version imposée : rien à demander au gestionnaire. Sans
	// cela, rejouer le module après une mise à jour de l'agent (TO-DO 250)
	// relançait « dnf install », qui échoue après cinq minutes sur un poste
	// sans accès à ses dépôts, pour un paquet pourtant installé.
	dejaLa := false
	if state != "absent" && version == "" {
		if installe, err := paquetInstalle(pkg); err == nil {
			dejaLa = installe
		}
	}
	if !dejaLa {
		if _, err := runCommand(manager, args...); err != nil {
			return "", err
		}
	}
	complement := ""
	if state != "absent" {
		complement = installerComplementsRPM(manager, catalogue)
	}

	// La PRÉSENCE, pas la version. Un paquet désinstallé à la main n'était vu
	// par rien : aucun fichier de la GPO ne disparaît avec lui, et le scan des
	// fichiers restait donc muet.
	//
	// « state » vaut « present », « » ou toute autre valeur pour une
	// installation — l'appliqueur ci-dessus ne distingue que « absent ». Le
	// vérificateur applique la même règle, sinon les deux dérivent.
	etatAttendu := "present"
	if state == "absent" {
		etatAttendu = "absent"
	}
	recordCheck(CheckPackage, pkg, etatAttendu)

	detail := fmt.Sprintf("%s %s via %s", state, target, manager)
	if complement != "" {
		detail += complement
	}
	if env != "" {
		detail += " (non interactif)"
	}
	return detail, nil
}

// detectPackageManager identifie le gestionnaire de paquets disponible.
// nomsRPM : les paquets de la liste autorisée qui portent un autre nom sur les
// distributions RPM (Rocky, RHEL, Fedora). La liste autorisée parle le nom
// Debian ; c'est l'agent, qui connaît son gestionnaire, qui traduit.
var nomsRPM = map[string]string{
	"auditd":     "audit",
	"vim":        "vim-enhanced",
	"rsh-client": "rsh",
}

// complementsRPM : paquets qu'une distribution RPM a SÉPARÉS du paquet
// principal. Rocky/RHEL 10 a sorti auditctl et augenrules de « audit » vers
// « audit-rules » : installer « audit » seul démarre auditd, sans aucun outil
// pour lui charger une règle (recette du 29/10). Sur une version qui ne connaît
// pas ce paquet (Rocky 9), l'échec de l'installation est sans conséquence.
var complementsRPM = map[string][]string{
	"auditd": {"audit-rules"},
}

// installerComplementsRPM installe, au mieux, les compléments d'un paquet et
// rend ce qui l'a été, pour le détail du module.
func installerComplementsRPM(manager, catalogue string) string {
	if manager != "dnf" && manager != "yum" {
		return ""
	}
	installes := ""
	for _, c := range complementsRPM[catalogue] {
		if installe, err := paquetInstalle(c); err == nil && installe {
			installes += " + " + c
			continue
		}
		if _, err := runCommand(manager, "-y", "install", c); err == nil {
			installes += " + " + c
		}
	}
	return installes
}

// nomDePaquetPour rend le nom du paquet pour ce gestionnaire.
func nomDePaquetPour(manager, pkg string) string {
	if manager == "dnf" || manager == "yum" {
		if n, ok := nomsRPM[pkg]; ok {
			return n
		}
	}
	return pkg
}

func detectPackageManager() (string, error) {
	for _, candidate := range []string{"apt-get", "dnf", "yum", "zypper"} {
		if commandExists(candidate) {
			return candidate, nil
		}
	}
	return "", fmt.Errorf("aucun gestionnaire de paquets reconnu sur cette machine")
}

// applySystemdService force l'état d'une unité systemd.
//
// L'ordre des opérations compte : démasquer d'abord (une unité masquée refuse
// toute autre commande), puis activer, puis agir sur l'état courant, et masquer
// en dernier.
func applySystemdService(ctx Context, m Module) (string, error) {
	service := m.Param("service")
	if service == "" {
		return "", fmt.Errorf("nom d'unite manquant")
	}
	if !commandExists("systemctl") {
		return "", fmt.Errorf("systemctl absent de cette machine")
	}

	masked := m.BoolParam("masked")
	enabled := m.Param("enabled")
	state := m.Param("state")
	var actions []string

	if !masked {
		// Sans effet si l'unité n'est pas masquée : on ignore l'échec éventuel.
		if _, err := runCommand("systemctl", "unmask", service); err == nil {
			actions = append(actions, "unmask")
		}
	}

	switch enabled {
	case "enabled":
		if _, err := runCommand("systemctl", "enable", service); err != nil {
			return "", err
		}
		actions = append(actions, "enable")
	case "disabled":
		if _, err := runCommand("systemctl", "disable", service); err != nil {
			return "", err
		}
		actions = append(actions, "disable")
	}

	switch state {
	case "started":
		if _, err := runCommand("systemctl", "start", service); err != nil {
			return "", err
		}
		actions = append(actions, "start")
	case "stopped":
		if _, err := runCommand("systemctl", "stop", service); err != nil {
			return "", err
		}
		actions = append(actions, "stop")
	case "restarted":
		if _, err := runCommand("systemctl", "restart", service); err != nil {
			return "", err
		}
		actions = append(actions, "restart")
	}

	if masked {
		if _, err := runCommand("systemctl", "mask", service); err != nil {
			return "", err
		}
		actions = append(actions, "mask")
	}

	// L'attente à revérifier, déclarée APRÈS les actions réussies.
	//
	// Seules les facettes que la politique a réellement fixées y figurent : une
	// GPO qui active un service au démarrage sans le démarrer ne doit pas faire
	// signaler une dérive parce que l'administrateur l'a arrêté pour la journée.
	//
	// « restarted » n'entre PAS dans l'attente d'exécution : c'est une action,
	// pas un état. Un service redémarré puis arrêté ensuite ne contredit aucune
	// politique — celle-ci ne disait pas qu'il devait tourner.
	var attentes []string
	if enabled == "enabled" || enabled == "disabled" {
		attentes = append(attentes, "enabled="+enabled)
	}
	switch state {
	case "started":
		attentes = append(attentes, "active=started")
	case "stopped":
		attentes = append(attentes, "active=stopped")
	}
	if len(attentes) > 0 {
		recordCheck(CheckSystemdUnit, service, strings.Join(attentes, ","))
	}

	if len(actions) == 0 {
		return service + " : aucun changement demande", nil
	}
	return fmt.Sprintf("%s : %s", service, strings.Join(actions, ", ")), nil
}

// ---------------------------------------------------------------------------
// Utilitaires fichiers système
// ---------------------------------------------------------------------------

// writeSystemFile écrit un fichier système de façon atomique.
// writeSystemFile écrit un fichier du SCOPE MACHINE.
//
// # Pourquoi ce chemin ne passe pas par la descente sûre du point 97
//
// Le scope utilisateur a dû abandonner la traversée par chemin : ses fichiers
// vivent sous un dossier que l'utilisateur contrôle, et il pouvait y planter un
// lien vers `/etc` au moment précis où root allait l'emprunter.
//
// Ici, les chemins sont `/etc`, `/usr/lib/systemd` et leurs voisins. Planter un
// lien à l'un de ces emplacements demande déjà d'être root — donc de détenir ce
// que l'attaque du point 97 cherchait à obtenir. Il n'y a rien à gagner à s'en
// protéger, et la descente composant par composant sous une racine n'aurait de
// toute façon pas de racine à laquelle s'accrocher.
//
// Ce qui EST fait, et qui suffit ici : l'écriture passe par un fichier
// temporaire créé avec `O_CREAT|O_EXCL` — donc jamais à travers un lien
// existant — puis renommé, et `rename` remplace un lien au lieu de le suivre.
// Un `/etc/resolv.conf` qui est un lien vers systemd-resolved est donc
// REMPLACÉ, ce qui est exactement ce que le module `dns_resolver` veut.
//
// Le seul appel qui suive encore les liens est le `MkdirAll` du répertoire
// parent. C'est assumé, et c'est écrit ici pour que ce ne soit pas redécouvert
// comme un oubli.
func writeSystemFile(path, content string, mode os.FileMode) error {
	return ecrireFichierSysteme(inventaireMachine, path, content, mode)
}

// ecrireFichierSysteme écrit, puis inscrit dans l'inventaire qu'on lui donne.
//
// L'inventaire est un paramètre depuis le point 135 : un cycle UTILISATEUR écrit
// lui aussi un fichier système — les quotas d'un compte vivent sous
// `/etc/systemd/system/user-<uid>.slice.d` —, et c'est dans SON inventaire que
// le fichier doit entrer, pas dans celui de la machine. `writeSystemFile` reste
// la forme du scope machine ; `ctx.writeSystemFile` est celle de qui connaît le
// scope utilisateur.
func ecrireFichierSysteme(inv *inventaire, path, content string, mode os.FileMode) error {
	dir := path[:strings.LastIndex(path, "/")]
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("creation de %s impossible : %v", dir, err)
	}

	tmp, err := os.CreateTemp(dir, ".vaultaire-*.tmp")
	if err != nil {
		return fmt.Errorf("fichier temporaire dans %s impossible : %v", dir, err)
	}
	tmpName := tmp.Name()

	fail := func(format string, args ...interface{}) error {
		tmp.Close()
		os.Remove(tmpName)
		return fmt.Errorf(format, args...)
	}

	if _, err := tmp.WriteString(content); err != nil {
		return fail("ecriture de %s impossible : %v", path, err)
	}
	if err := tmp.Sync(); err != nil {
		return fail("synchronisation de %s impossible : %v", path, err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("fermeture de %s impossible : %v", path, err)
	}
	if err := os.Chmod(tmpName, mode); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("permissions de %s impossibles : %v", path, err)
	}
	// Le fichier neuf remplace l'ancien : sans cela son ACL disparaîtrait
	// jusqu'au scan suivant (TO-DO 251). Un échec n'annule pas l'écriture —
	// file_acl reposera l'entrée.
	if err := reporterACL(path, tmpName, mode); err != nil {
		logs.Write_log("WARNING", fmt.Sprintf("GPO: ACL de %s non reportee : %v", path, err))
	}
	if err := os.Rename(tmpName, path); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("remplacement de %s impossible : %v", path, err)
	}

	// L'inventaire est mis à jour APRÈS le renommage, donc seulement si
	// l'écriture a réellement abouti. Le faire avant enregistrerait comme
	// déposé un fichier que le disque n'a pas reçu, et le scan de conformité
	// signalerait une dérive permanente sur un fichier qui n'existe pas.
	//
	// C'est le SEUL endroit du paquet qui écrit un fichier système : tout
	// appliqueur passe par ici, y compris ceux qui seront écrits plus tard.
	inv.noterEcriture(path, content, mode)
	return nil
}

// removeSystemFile retire un fichier système et note qu'il doit rester absent.
//
// # Pourquoi une fonction plutôt qu'un os.Remove
//
// Pour la même raison que writeSystemFile : c'est l'entonnoir qui permet à
// l'inventaire de suivre les suppressions réelles. Les appliqueurs appelaient
// os.Remove directement, et le scan de conformité ne voyait donc jamais un
// fichier qui doit être ABSENT — le recréer ne produisait aucun écart.
//
// # Ce qui ne passe PAS par ici, et pourquoi
//
// Toutes les suppressions ne sont pas des politiques. Trois familles restent en
// os.Remove nu, délibérément :
//
//   - le NETTOYAGE d'un fichier temporaire (writeSystemFile) : il n'a jamais eu
//     d'existence visible ;
//   - le RETOUR EN ARRIÈRE après un échec (restoreOrRemove, le magasin de CA
//     non régénéré) : le module n'a pas abouti, il ne déclare rien ;
//   - le BALAYAGE périodique (file_retention) : ces fichiers ont vocation à
//     réapparaître, c'est même leur raison d'être. Les inscrire ferait signaler
//     une dérive à chaque rotation de journal.
//
// La distinction est celle-ci : « ce fichier ne doit pas exister » se note ;
// « ce fichier n'a pas à exister maintenant » ne se note pas.
//
// # Un absent qui l'était déjà
//
// os.IsNotExist n'est pas une erreur, et l'absence est notée quand même : le
// module a bien déclaré que ce fichier ne doit pas exister, que quelqu'un l'ait
// devancé ne change rien à la politique.
//
// Le booléen dit s'il y avait quelque chose à retirer. Deux appliqueurs s'en
// servent pour distinguer « supprimé » de « déjà absent » dans leur compte
// rendu — une distinction qui compte pour qui lit le rapport d'application, et
// que le seul retour d'erreur ne permettait plus de faire.
func removeSystemFile(path string) (existait bool, err error) {
	return retirerFichierSysteme(inventaireMachine, path)
}

// retirerFichierSysteme retire, puis inscrit l'absence dans l'inventaire donné.
// Même raison que ecrireFichierSysteme.
func retirerFichierSysteme(inv *inventaire, path string) (existait bool, err error) {
	err = os.Remove(path)
	switch {
	case err == nil:
		existait = true
	case os.IsNotExist(err):
		err = nil
	default:
		// Échec réel — droits, répertoire non vide. Rien n'est noté : la
		// politique n'a pas abouti, et l'inscrire ferait surveiller une absence
		// qui n'a jamais été obtenue.
		return false, err
	}
	inv.noterAbsence(path)
	return existait, nil
}

// readFileIfExists lit un fichier s'il existe.
func readFileIfExists(path string) (string, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", false
	}
	return string(data), true
}

// restoreOrRemove remet un fichier dans son état antérieur.
func restoreOrRemove(path, previous string, hadPrevious bool) {
	if hadPrevious {
		// Garder le mode que le module vient de poser — celui que l'inventaire
		// connaît. Un 0644 fixe transformait chaque restauration d'un fichier
		// 0640 (règles auditd) en dérive de permissions (recette du 29/10).
		mode := os.FileMode(0o644)
		if fi, err := os.Stat(path); err == nil {
			mode = modeSansACL(path, fi.Mode().Perm())
		}
		_ = writeSystemFile(path, previous, mode)
		return
	}
	_ = os.Remove(path)
}
