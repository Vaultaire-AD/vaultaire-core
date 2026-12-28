package dbcertificates

import (
	"time"
)

// parseMySQLDateTime convertit des bytes DATETIME MySQL en time.Time
func parseMySQLDateTime(b []byte) (time.Time, error) {
	if len(b) == 0 {
		return time.Time{}, nil
	}
	s := string(b)
	// La connexion est ouverte avec parseTime=true : le pilote rend alors un
	// time.Time, que la lecture dans des octets écrit en RFC 3339. Sans cette
	// forme, toutes les dates retombaient à 0001-01-01.
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t, nil
	}
	// Forme texte de MySQL : "2006-01-02 15:04:05" ou "2006-01-02 15:04:05.123456"
	if len(s) > 19 {
		s = s[:19]
	}
	return time.Parse("2006-01-02 15:04:05", s)
}
