package gpo

import (
	"fmt"
	"os"
	"regexp"
	"strings"
)

// ntp_config sur chrony — TO-DO 249.
//
// Rocky et Ubuntu 26.04 synchronisent avec chronyd, pas systemd-timesyncd.
//
// Décisions (Lorens, 29/12) : les serveurs de la politique REMPLACENT ceux de la
// distribution, et ils sont écrits dans chrony.conf lui-même, dans un bloc
// délimité — Rocky n'a aucun dossier de fragments.
//
// Les lignes d'origine qui apportent des sources (server, pool, peer,
// sourcedir) sont mises en commentaire avec une marque, et rétablies au
// retrait. « sourcedir » en fait partie : c'est par là qu'arrivent les serveurs
// donnés par le DHCP, et les pools d'Ubuntu.

const (
	chronyDebut  = "# BEGIN vaultaire gpo ntp_config"
	chronyFin    = "# END vaultaire gpo ntp_config"
	chronyMarque = "#vaultaire# "
)

// Remplaçables par les tests.
var chronyConfs = []string{"/etc/chrony.conf", "/etc/chrony/chrony.conf"}

var nomServeurNTP = regexp.MustCompile(`^[A-Za-z0-9\[][A-Za-z0-9._:%\[\]-]*$`)

// serveursValides découpe et valide : chaque nom part tel quel dans un fichier
// de configuration.
func serveursValides(brut string) ([]string, error) {
	liste := serveursNTP(brut)
	for _, s := range liste {
		if !nomServeurNTP.MatchString(s) {
			return nil, fmt.Errorf("serveur NTP %q invalide : un nom ou une adresse", s)
		}
	}
	return liste, nil
}

// demonChrony rend le service chrony actif sur ce poste, et son fichier.
func demonChrony() (service, conf string, ok bool) {
	for _, s := range []string{"chronyd", "chrony"} {
		if out, _ := runCommand("systemctl", "is-active", s); strings.TrimSpace(out) != "active" {
			continue
		}
		for _, c := range chronyConfs {
			if _, existe := readFileIfExists(c); existe {
				return s, c, true
			}
		}
	}
	return "", "", false
}

// sansBlocChrony rend le fichier tel qu'il était avant la politique.
func sansBlocChrony(contenu string) string {
	var out []string
	dansBloc := false
	for _, ligne := range strings.Split(contenu, "\n") {
		switch {
		case ligne == chronyDebut:
			dansBloc = true
		case ligne == chronyFin:
			dansBloc = false
		case !dansBloc:
			out = append(out, strings.TrimPrefix(ligne, chronyMarque))
		}
	}
	return strings.Join(out, "\n")
}

// avecBlocChrony écarte les sources d'origine et pose le bloc. Idempotent.
func avecBlocChrony(contenu string, serveurs, secours []string) string {
	lignes := strings.Split(strings.TrimRight(sansBlocChrony(contenu), "\n"), "\n")
	for i, ligne := range lignes {
		champs := strings.Fields(ligne)
		if len(champs) == 0 {
			continue
		}
		switch strings.ToLower(champs[0]) {
		case "server", "pool", "peer", "sourcedir":
			lignes[i] = chronyMarque + ligne
		}
	}
	lignes = append(lignes, chronyDebut)
	for _, s := range serveurs {
		lignes = append(lignes, "server "+s+" iburst prefer")
	}
	// chrony n'a pas de serveurs « de secours » : ils sont suivis sans
	// préférence.
	for _, s := range secours {
		lignes = append(lignes, "server "+s+" iburst")
	}
	lignes = append(lignes, chronyFin)
	return strings.Join(lignes, "\n") + "\n"
}

// ecrireChrony réécrit le fichier en gardant son mode, et relance le service.
// Si le service ne repart pas, l'ancien contenu est remis.
func ecrireChrony(service, conf, avant, apres string) error {
	mode := os.FileMode(0o644)
	if fi, err := os.Stat(conf); err == nil {
		mode = modeSansACL(conf, fi.Mode().Perm())
	}
	if err := writeSystemFile(conf, apres, mode); err != nil {
		return err
	}
	if avant == apres {
		return nil
	}
	if _, err := runCommand("systemctl", "restart", service); err != nil {
		_ = writeSystemFile(conf, avant, mode)
		_, _ = runCommand("systemctl", "restart", service)
		return fmt.Errorf("%s ne redemarre pas, configuration precedente retablie : %v", service, err)
	}
	return nil
}

// appliquerChrony pose les serveurs dans chrony.conf.
func appliquerChrony(service, conf string, serveurs, secours []string) (string, error) {
	avant, _ := readFileIfExists(conf)
	// Le fichier est réécrit même inchangé : l'inventaire doit l'inscrire pour
	// que le scan voie une retouche à la main.
	if err := ecrireChrony(service, conf, avant, avecBlocChrony(avant, serveurs, secours)); err != nil {
		return "", err
	}
	// Un fragment timesyncd laissé par un agent antérieur ne sert à rien ici.
	if _, existe := readFileIfExists(timesyncdDropIn); existe {
		if _, err := removeSystemFile(timesyncdDropIn); err != nil {
			return "", err
		}
	}
	tous := strings.Join(append(append([]string{}, serveurs...), secours...), " ")
	recordCheck(CheckNTPServers, "chrony", tous)
	return "serveurs NTP (chrony) : " + tous, nil
}

// retirerChrony enlève le bloc de tout chrony.conf qui le porte, que le
// service tourne ou non.
func retirerChrony() error {
	for _, conf := range chronyConfs {
		avant, existe := readFileIfExists(conf)
		if !existe || !strings.Contains(avant, chronyDebut) {
			continue
		}
		service, _, actif := demonChrony()
		apres := sansBlocChrony(avant)
		if !actif {
			if err := writeSystemFile(conf, apres, 0o644); err != nil {
				return err
			}
			continue
		}
		if err := ecrireChrony(service, conf, avant, apres); err != nil {
			return err
		}
	}
	return nil
}

// sourcesChrony lit la sortie CSV de « chronyc -c -N sources -a » : mode, état,
// nom, strate… Les horloges matérielles (mode « # ») ne sont pas des serveurs.
func sourcesChrony(sortie string) []string {
	var out []string
	for _, ligne := range strings.Split(sortie, "\n") {
		c := strings.Split(strings.TrimSpace(ligne), ",")
		if len(c) < 3 || c[0] == "#" {
			continue
		}
		out = append(out, c[2])
	}
	return out
}
