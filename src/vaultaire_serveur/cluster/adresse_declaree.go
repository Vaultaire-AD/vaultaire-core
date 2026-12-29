package cluster

import (
	"database/sql"
	"fmt"
	"net"
	"strings"

	clusterdatabase "vaultaire/cluster/cluster_database"
	clusterstorage "vaultaire/cluster/cluster_storage"
	"vaultaire/core/logs"
	"vaultaire/core/storage"
)

// Adresse des agents déclarée par la configuration du déploiement — TO-DO 260.
//
// En Kubernetes, chaque pod core a son propre Service, et le core ne peut pas
// deviner l'adresse externe de ce Service. La chart la donne à tous les pods
// dans VAULTAIRE_ADRESSES_AGENTS ; chacun y prend la ligne à son nom.
//
// Décision (Lorens, 29/12) : la configuration est PRIORITAIRE. Elle remplace
// à chaque enregistrement une saisie « cluster expose ». Un nœud absent de la
// liste n'est pas touché.

// adresseDeclaree cherche le nœud dans « nom=hôte[:port],… ». Un port absent
// vaut 0 : celui sur lequel le core écoute.
func adresseDeclaree(liste, noeud string) (adresse string, port int, trouve bool, err error) {
	for _, entree := range strings.Split(liste, ",") {
		entree = strings.TrimSpace(entree)
		if entree == "" {
			continue
		}
		nom, acces, ok := strings.Cut(entree, "=")
		if !ok {
			return "", 0, false, fmt.Errorf("entrée %q : forme attendue nœud=hôte[:port]", entree)
		}
		if strings.TrimSpace(nom) != noeud {
			continue
		}
		hote, brutPort := strings.TrimSpace(acces), ""
		if h, p, errCoupe := net.SplitHostPort(hote); errCoupe == nil {
			hote, brutPort = h, p
		}
		hote, err = clusterstorage.ValiderAdressePublique(hote)
		if err != nil {
			return "", 0, false, err
		}
		if hote == "" {
			return "", 0, false, fmt.Errorf("entrée %q : adresse vide", entree)
		}
		port, err = clusterstorage.ValiderPortPublic(brutPort)
		if err != nil {
			return "", 0, false, err
		}
		return hote, port, true, nil
	}
	return "", 0, false, nil
}

// declarerAdresse écrit l'adresse de ce core si la configuration en donne une.
func declarerAdresse(db *sql.DB, hostname string) {
	adresse, port, trouve, err := adresseDeclaree(storage.Cluster_AdressesAgents, hostname)
	if err != nil {
		logs.Write_Log("ERROR", "cluster: VAULTAIRE_ADRESSES_AGENTS refusée : "+err.Error())
		return
	}
	if !trouve {
		if storage.Cluster_AdressesAgents != "" {
			logs.Write_Log("WARNING", "cluster: VAULTAIRE_ADRESSES_AGENTS n'a pas de ligne pour "+
				hostname+" : adresse laissée telle quelle")
		}
		return
	}
	champs := clusterdatabase.ExpositionNoeud{AdressePublique: &adresse, PortPublic: &port}
	if err := clusterdatabase.MettreAJourExposition(db, hostname, champs); err != nil {
		logs.Write_Log("ERROR", "cluster: adresse déclarée non enregistrée : "+err.Error())
		return
	}
	logs.Write_Log("INFO", "cluster: les agents joindront "+hostname+" à "+
		clusterstorage.AdresseAffichee(adresse, port)+" (VAULTAIRE_ADRESSES_AGENTS)")
}
