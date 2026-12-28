package webserveur

import (
	"vaultaire/core/global/security/certimporte"
	duckykey "vaultaire/ducky-network/key_management"
)

// certificatImporte : un service qui sert un certificat lu dans un fichier, et
// non la ligne de la base que la table affiche (TO-DO 267).
type certificatImporte struct {
	Nom  string
	Etat certimporte.Etat
}

func certificatsImportes() []certificatImporte {
	var liste []certificatImporte
	for _, c := range []struct{ nom, service string }{
		{duckykey.LDAPSServerCertName, certimporte.ServiceLDAPS},
		{duckykey.WebServerCertName, certimporte.ServiceWeb},
		{duckykey.APIServerCertName, certimporte.ServiceAPI},
	} {
		if source := certimporte.Pour(c.service); source != nil {
			// Relu tout de suite, comme « certificate show ».
			source.Rafraichir(true)
			liste = append(liste, certificatImporte{Nom: c.nom, Etat: source.Etat()})
		}
	}
	return liste
}
