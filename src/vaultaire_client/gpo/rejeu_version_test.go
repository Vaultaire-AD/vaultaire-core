package gpo

import "testing"

func TestUnAgentMisAJourRejoueSesModules(t *testing.T) {
	etat := func() *ScopeState {
		return &ScopeState{
			Agent:       "ancien",
			Fingerprint: "f",
			Modules: map[string]string{
				"ntp_config:-":                  "1",
				"sysctl:x":                      "2",
				ModuleUserPasswordPolicy + ":-": "3",
			},
			Modes: map[string]string{"sysctl:x": string(DriftAudit)},
		}
	}

	s := etat()
	if n := s.oublierPourAgent("ancien"); n != 0 || s.Fingerprint != "f" {
		t.Errorf("même agent : %d rejoué(s)", n)
	}

	s = etat()
	if n := s.oublierPourAgent("neuf"); n != 1 {
		t.Fatalf("rejoués = %d, attendu 1", n)
	}
	if _, reste := s.Modules["ntp_config:-"]; reste || s.Fingerprint != "" {
		t.Errorf("ntp_config non oublié : %+v", s)
	}
	if len(s.Modules) != 2 {
		t.Errorf("l'audit et le mot de passe gardent leur empreinte : %v", s.Modules)
	}

	// Un état antérieur à ce champ est rejoué une fois.
	s = etat()
	s.Agent = ""
	if n := s.oublierPourAgent("neuf"); n != 1 {
		t.Errorf("état ancien : %d", n)
	}
}
