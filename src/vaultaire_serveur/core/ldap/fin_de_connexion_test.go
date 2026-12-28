package ldap

import (
	"errors"
	"io"
	"net"
	"testing"
)

// TO-DO 266 : une coupure avant un message n'est pas une erreur ; au milieu, si.
func TestCoupureAvantOuPendantUnMessage(t *testing.T) {
	for _, cas := range []struct {
		nom   string
		envoi []byte
		entre bool
	}{
		{"rien", nil, true},
		{"en-tête tronqué", []byte{0x30}, false},
		{"corps tronqué", []byte{0x30, 0x05, 0x02}, false},
	} {
		serveur, client := net.Pipe()
		go func() {
			if len(cas.envoi) > 0 {
				_, _ = client.Write(cas.envoi)
			}
			_ = client.Close()
		}()
		_, err := readLDAPPacket(serveur)
		_ = serveur.Close()
		if err == nil {
			t.Fatalf("%s : erreur attendue", cas.nom)
		}
		if got := errors.As(err, new(finEntreRequetes)); got != cas.entre {
			t.Errorf("%s : entre requêtes = %t (%v)", cas.nom, got, err)
		}
		if cas.entre && !errors.Is(err, io.EOF) {
			t.Errorf("%s : EOF perdu : %v", cas.nom, err)
		}
	}
}
