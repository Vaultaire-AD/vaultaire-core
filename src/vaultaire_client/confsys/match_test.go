package confsys

import (
	"strings"
	"testing"
)

// TO-DO 208 : un sshd_config qui se termine par un bloc Match.
const matchFinal = "Match User sauvegarde\n    X11Forwarding no\n    AllowTcpForwarding no\n"

func posteAvecMatch(t *testing.T, famille string) poste {
	t.Helper()
	p := nouveauPoste(t, famille, false)
	p.origine["etc/ssh/sshd_config"] += matchFinal
	p.ecrire("etc/ssh/sshd_config", p.origine["etc/ssh/sshd_config"])
	return p
}

// Le script et l'agent posent les deux morceaux au même endroit, octet pour
// octet : l'Include en tête, le Match après celui de l'administrateur.
func TestLeBlocEncadreLeFichier(t *testing.T) {
	for _, famille := range []string{"rocky", "debian"} {
		t.Run(famille, func(t *testing.T) {
			p := posteAvecMatch(t, famille)
			p.installer()
			c := p.lire("etc/ssh/sshd_config")
			attendu, _ := Regles(famille, false)
			for _, r := range attendu {
				if r.Rel != "etc/ssh/sshd_config" {
					continue
				}
				agent, _ := r.Produire(p.origine[r.Rel])
				if agent != c {
					t.Fatalf("le script et l'agent divergent :\n--- script ---\n%s--- agent ---\n%s", c, agent)
				}
			}
			if !strings.HasPrefix(c, blocSSHDTete) || !strings.HasSuffix(c, matchFinal+blocSSHDFin) {
				t.Errorf("bloc mal placé :\n%s", c)
			}
			// Et rien ne reste à faire.
			if r := Reconcilier(p.env(&fauxSysteme{})); r.Etat != EtatConforme {
				t.Errorf("%s : %s", r.Etat, r.Motif)
			}
		})
	}
}

// La machine sans marqueur (v0) est réconciliée au démarrage suivant.
func TestLaMachineEnEcartSeRepare(t *testing.T) {
	p := posteAvecMatch(t, "rocky")
	p.installer()
	p.ecrire("etc/ssh/sshd_config", p.origine["etc/ssh/sshd_config"])
	r := Reconcilier(p.env(&fauxSysteme{}))
	if r.Etat != EtatReconciliee || !strings.Contains(r.Motif, "ssh/sshd_config v0→v2") {
		t.Fatalf("%s : %s", r.Etat, r.Motif)
	}
}

// TO-DO 241 et 247 : le bloc v1 (global, Include après) est remplacé, et la
// réécriture est stable.
func TestReecrireSSHDRemplaceLeBlocV1(t *testing.T) {
	v1 := "Port 22\n# vaultaire-conf v1 - debut du bloc Vaultaire : ne pas modifier a la main\n" +
		"UsePAM yes\nAuthenticationMethods publickey,keyboard-interactive\nInclude /etc/ssh/sshd_config.d/*.conf\n" +
		"# vaultaire-conf - fin du bloc Vaultaire\n"
	c := reecrireSSHD(v1)
	if c != blocSSHDTete+"Port 22\n"+blocSSHDFin {
		t.Fatalf("%s", c)
	}
	if reecrireSSHD(c) != c {
		t.Errorf("la réécriture n'est pas stable :\n%s", reecrireSSHD(c))
	}
	if strings.Index(c, "Include") > strings.Index(c, "UsePAM") {
		t.Error("l'Include doit précéder les directives")
	}
}

// Un marqueur de début sans fin ne fait pas couper la suite du fichier.
func TestReecrireSSHDBlocSansFin(t *testing.T) {
	c := reecrireSSHD("# vaultaire-conf v1 - debut du bloc Vaultaire\nPort 2222\n")
	if !strings.Contains(c, "Port 2222\n") {
		t.Fatalf("%s", c)
	}
}
