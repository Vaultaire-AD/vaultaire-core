package cluster

import (
	"reflect"
	"testing"
	"time"
)

func TestSeulUnRetraitDeRotationPrevient(t *testing.T) {
	avant := map[string]bool{"a": true, "b": true, "c": false}
	apres := map[string]bool{"a": false, "b": true, "c": false, "neuf": false}
	if got := retiresDeRotation(avant, apres); !reflect.DeepEqual(got, []string{"a"}) {
		t.Errorf("retirés = %v, attendu [a]", got)
	}
	// Au démarrage, aucun état précédent : rien à annoncer.
	if got := retiresDeRotation(nil, apres); len(got) != 0 {
		t.Errorf("au démarrage : %v", got)
	}
}

func TestLaRotationPrevientSansNommerEtEtale(t *testing.T) {
	ancien := actualiser
	defer func() { actualiser = ancien }()
	var recues []string
	actualiser = func(machine, motif string, quitter ...string) (bool, error) {
		if len(quitter) != 0 {
			t.Errorf("aucun nœud à quitter attendu, reçu %v", quitter)
		}
		recues = append(recues, machine)
		return true, nil
	}
	h := &horloge{}
	n := prevenirRotation([]string{"pc-1", "pc-2", "pc-3"}, "essai", time.Minute, h.dormir)
	if n != 3 || len(recues) != 3 {
		t.Fatalf("prévenues = %d (%v)", n, recues)
	}
	if h.total != 40*time.Second {
		t.Errorf("étalement = %s, attendu 40s", h.total)
	}
}
