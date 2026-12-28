package gpo

import (
	"errors"
	"testing"
)

// TO-DO 252 : la règle de {{fqdn}}.
func TestNomComplet(t *testing.T) {
	muet := func(string) (string, error) { return "", errors.New("muet") }
	dns := func(string) (string, error) { return "poste.acme.lan.", nil }
	for _, c := range []struct {
		nom, hote, hosts string
		cname            func(string) (string, error)
		voulu            string
	}{
		{"déjà complet", "poste.a.lan", "", dns, "poste.a.lan"},
		{"hosts", "poste", "127.0.1.1 poste.b.lan poste # commentaire", dns, "poste.b.lan"},
		{"autre hôte ignoré", "poste", "127.0.0.1 localhost.localdomain poste", muet, "poste"},
		{"résolveur", "poste", "127.0.1.1 poste", dns, "poste.acme.lan"},
		{"aucun domaine", "poste", "127.0.1.1 poste", muet, "poste"},
	} {
		if got := nomComplet(c.hote, c.hosts, c.cname); got != c.voulu {
			t.Errorf("%s : %q, voulu %q", c.nom, got, c.voulu)
		}
	}
}
