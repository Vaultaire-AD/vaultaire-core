package cluster

import "testing"

func TestAdresseDeclaree(t *testing.T) {
	liste := "v-0=203.0.113.10:16666, v-1=core1.example.org,v-2=[fd00::2]:6666"
	for _, c := range []struct {
		noeud, adresse string
		port           int
	}{
		{"v-0", "203.0.113.10", 16666},
		{"v-1", "core1.example.org", 0},
		{"v-2", "fd00::2", 6666},
	} {
		a, p, ok, err := adresseDeclaree(liste, c.noeud)
		if err != nil || !ok || a != c.adresse || p != c.port {
			t.Errorf("%s : %q %d %t %v", c.noeud, a, p, ok, err)
		}
	}
	if _, _, ok, err := adresseDeclaree(liste, "v-3"); ok || err != nil {
		t.Errorf("nœud absent : %t %v", ok, err)
	}
	for _, mauvais := range []string{"v-0", "v-0=", "v-0=a b", "v-0=a:99999"} {
		if _, _, ok, err := adresseDeclaree(mauvais, "v-0"); ok || err == nil {
			t.Errorf("%q accepté", mauvais)
		}
	}
}
