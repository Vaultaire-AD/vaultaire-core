package gpo

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const chronyRocky = `pool 2.rocky.pool.ntp.org iburst
sourcedir /run/chrony-dhcp
driftfile /var/lib/chrony/drift
# server commente
`

func TestLeBlocChronyRemplaceEtSeRetire(t *testing.T) {
	pose := avecBlocChrony(chronyRocky, []string{"a.fr"}, []string{"b.fr"})
	for _, attendu := range []string{
		"#vaultaire# pool 2.rocky.pool.ntp.org iburst\n",
		"#vaultaire# sourcedir /run/chrony-dhcp\n",
		"\nserver a.fr iburst prefer\nserver b.fr iburst\n",
		"\ndriftfile /var/lib/chrony/drift\n",
	} {
		if !strings.Contains(pose, attendu) {
			t.Errorf("manque %q dans :\n%s", attendu, pose)
		}
	}
	if encore := avecBlocChrony(pose, []string{"a.fr"}, []string{"b.fr"}); encore != pose {
		t.Errorf("pas idempotent :\n%s", encore)
	}
	if rendu := sansBlocChrony(pose); rendu != chronyRocky {
		t.Errorf("retrait : %q", rendu)
	}
}

func TestLApplicationChronyEcritEtRelance(t *testing.T) {
	conf := filepath.Join(t.TempDir(), "chrony.conf")
	if err := os.WriteFile(conf, []byte(chronyRocky), 0o644); err != nil {
		t.Fatal(err)
	}
	confs, run := chronyConfs, runCommand
	t.Cleanup(func() { chronyConfs, runCommand = confs, run; ResetManifest() })
	chronyConfs = []string{conf}
	var relances int
	runCommand = func(nom string, args ...string) (string, error) {
		switch strings.Join(args, " ") {
		case "is-active chronyd":
			return "active\n", nil
		case "restart chronyd":
			relances++
		}
		return "", nil
	}
	ctx := Context{}
	m := Module{Params: map[string]string{"servers": "a.fr, b.fr", "state": "present"}}
	for range 2 {
		if _, err := applyNTPConfig(ctx, m); err != nil {
			t.Fatal(err)
		}
	}
	if relances != 1 {
		t.Errorf("relances = %d, attendu 1 (inchangé = pas de relance)", relances)
	}
	m.Params["state"] = "absent"
	if _, err := applyNTPConfig(ctx, m); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(conf); string(got) != chronyRocky {
		t.Errorf("après retrait : %q", got)
	}
}

func TestUnServeurQuiGlisseUneDirectiveEstRefuse(t *testing.T) {
	for _, mauvais := range []string{"-x", "a.fr;rm", "a.fr #x"} {
		if _, err := serveursValides(mauvais); err == nil {
			t.Errorf("%q accepté", mauvais)
		}
	}
}

func TestSourcesChrony(t *testing.T) {
	got := sourcesChrony("^,*,a.fr,2,6,377,1,0,0,0\n^,?,b.fr,0,6,0,-,0,0,0\n#,x,PHC0,0,4,377,1,0,0,0\n")
	if !reflect.DeepEqual(got, []string{"a.fr", "b.fr"}) {
		t.Errorf("sources = %v", got)
	}
}
