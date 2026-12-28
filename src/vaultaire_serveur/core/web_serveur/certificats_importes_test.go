package webserveur

import (
	"bytes"
	"html/template"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vaultaire/core/global/security/certimporte"
	"vaultaire/core/storage"
)

// TO-DO 267 : la page dit d'où vient le certificat réellement servi.
func TestPageCertificatsImportes(t *testing.T) {
	tmpl, err := template.ParseFiles(
		filepath.Join(cheminGabarits, "admin_sidebar.html"),
		filepath.Join(cheminGabarits, "admin_certificates.html"))
	if err != nil {
		t.Fatal(err)
	}
	rendre := func(importes []certificatImporte) string {
		var b bytes.Buffer
		err := tmpl.ExecuteTemplate(&b, "admin_certificates.html", struct {
			Certificates []storage.Certificate
			Importes     []certificatImporte
			Message      string
			Error        string
			Username     string
			DnsEnable    bool
			Section      string
		}{Importes: importes, Section: "certificates"})
		if err != nil {
			t.Fatal(err)
		}
		return b.String()
	}

	const titre = "Certificats servis depuis un fichier"
	if strings.Contains(rendre(nil), titre) {
		t.Error("sans certificat importé, la section ne doit pas paraître")
	}
	page := rendre([]certificatImporte{{Nom: "web", Etat: certimporte.Etat{
		CertFile: "/certs/tls.crt", Emetteur: "CN=AC de recette",
		NonApres:       time.Date(2027, 3, 1, 8, 0, 0, 0, time.UTC),
		ChargeLe:       time.Date(2026, 12, 28, 9, 30, 0, 0, time.UTC),
		DerniereErreur: "clé non assortie",
	}}})
	for _, voulu := range []string{titre, "/certs/tls.crt", "CN=AC de recette",
		"2027-03-01 08:00", "2026-12-28 09:30", "Relecture refusée", "clé non assortie"} {
		if !strings.Contains(page, voulu) {
			t.Errorf("la page ne montre pas %q", voulu)
		}
	}
}
