package gpo

import (
	"strings"
	"testing"
)

// Un paquet déjà installé n'est pas redemandé au gestionnaire (TO-DO 250).
func TestUnPaquetPresentNEstPasRedemande(t *testing.T) {
	run, existe := runCommand, commandExists
	t.Cleanup(func() { runCommand, commandExists = run, existe; ResetManifest() })
	commandExists = func(nom string) bool { return nom == "dnf" || nom == "rpm" }
	var installations []string
	runCommand = func(nom string, args ...string) (string, error) {
		if nom == "dnf" {
			installations = append(installations, strings.Join(args, " "))
		}
		return "", nil // « rpm -q » réussit : installé
	}
	m := Module{Params: map[string]string{"package": "acl", "state": "present"}}
	if _, err := applyPackage(Context{}, m); err != nil {
		t.Fatal(err)
	}
	if len(installations) != 0 {
		t.Errorf("dnf appelé : %v", installations)
	}
	m.Params["version"] = "2.3"
	if _, err := applyPackage(Context{}, m); err != nil {
		t.Fatal(err)
	}
	if len(installations) != 1 {
		t.Errorf("version imposée : %v", installations)
	}
}
