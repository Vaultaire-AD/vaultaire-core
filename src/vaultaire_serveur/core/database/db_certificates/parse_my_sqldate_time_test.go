package dbcertificates

import "testing"

func TestParseMySQLDateTime(t *testing.T) {
	for _, brut := range []string{
		"2026-12-28T22:57:17Z",       // pilote avec parseTime=true
		"2026-12-28 22:57:17",        // forme texte
		"2026-12-28 22:57:17.123456", // forme texte à microsecondes
	} {
		date, err := parseMySQLDateTime([]byte(brut))
		if err != nil || date.Format("2006-01-02 15:04:05") != "2026-12-28 22:57:17" {
			t.Errorf("%q : lu %v, erreur %v", brut, date, err)
		}
	}
}
