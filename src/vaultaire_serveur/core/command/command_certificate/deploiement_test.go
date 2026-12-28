package commandcertificate

import (
	"strings"
	"testing"
)

// TO-DO 256 : la clé publique, et elle seule.
func TestAfficherCleDeploiement(t *testing.T) {
	ancien := lireClePubliqueDeploiement
	defer func() { lireClePubliqueDeploiement = ancien }()
	lireClePubliqueDeploiement = func() (string, error) { return "ssh-rsa AAAAtest core\n", nil }

	sortie := afficherCleDeploiement()
	if !strings.Contains(sortie, "ssh-rsa AAAAtest core\n") || strings.Contains(sortie, "PRIVATE") {
		t.Fatalf("sortie inattendue :\n%s", sortie)
	}
}
