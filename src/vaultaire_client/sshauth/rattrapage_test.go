package sshauth

import (
	"testing"
	"time"
)

// TO-DO 242 : les appartenances sont reposées APRÈS l'arrivée de la liste.
func TestRattraperGroupesReposeApresLaSynchro(t *testing.T) {
	ancien := appliquerGroupes
	defer func() { appliquerGroupes = ancien }()
	var recus []string
	appliquerGroupes = func(_ string, g []string) ([]string, error) { recus = g; return g, nil }

	select { // vider un réveil laissé par un autre test
	case <-declencher:
	default:
	}
	go func() {
		<-declencher
		annoncerSynchro()
	}()

	RattraperGroupes("bob@acme.lan", []string{"Infra"})
	if len(recus) != 1 || recus[0] != "Infra" {
		t.Fatalf("groupes reposés : %v", recus)
	}
}

// Un core muet ne retient pas la session au-delà du plafond.
func TestRattraperGroupesRendLaMainAuPlafond(t *testing.T) {
	ancien, plafond := appliquerGroupes, PlafondRattrapageGroupes
	defer func() { appliquerGroupes, PlafondRattrapageGroupes = ancien, plafond }()
	PlafondRattrapageGroupes = 20 * time.Millisecond
	appliquerGroupes = func(string, []string) ([]string, error) {
		t.Error("appliqué sans liste reçue")
		return nil, nil
	}
	RattraperGroupes("bob@acme.lan", []string{"Infra"})
}
