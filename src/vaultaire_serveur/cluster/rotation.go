package cluster

import (
	"database/sql"
	"fmt"
	"sort"
	"strings"
	"time"

	clusterdatabase "vaultaire/cluster/cluster_database"
	"vaultaire/core/logs"
	"vaultaire/ducky-network/sessionmgr"
)

// Prévenir les agents d'un retrait de rotation — TO-DO 268.
//
// « rotation out » ne faisait qu'écrire un drapeau : les agents connectés ne
// l'apprenaient qu'à leur prochain tour de découverte (30 min par défaut).
//
// Comme pour la purge, c'est CHAQUE core qui agit, à son battement : ses
// tunnels vivent dans sa mémoire, et le core qui a reçu la commande ne voit pas
// ceux des autres. Comparer avec l'état du battement précédent couvre en même
// temps la ligne de commande, le portail et l'API.
//
// La 04_17 ne nomme aucun nœud à quitter : l'agent redemande sa liste, et ne
// bascule que si son nœud courant n'y figure plus. Si c'était le dernier, la
// liste est vide et il le garde.

// expositionVue : l'état au battement précédent. Nil tant qu'aucune lecture n'a
// réussi — au démarrage on note sans prévenir. Touché par la seule boucle de
// battement.
var expositionVue map[string]bool

// retiresDeRotation rend les nœuds qui étaient en rotation et n'y sont plus.
// Un nœud apparu directement hors rotation n'a jamais été servi : rien à dire.
func retiresDeRotation(avant, apres map[string]bool) []string {
	var retires []string
	for nom, expose := range apres {
		if !expose && avant[nom] {
			retires = append(retires, nom)
		}
	}
	sort.Strings(retires)
	return retires
}

// prevenirRotation pousse la 04_17 aux machines, étalée : elles se
// reconnectent dès la liste reçue, et toutes dans la même seconde ce serait une
// tempête sur les autres nœuds. Rend le nombre de machines prévenues.
func prevenirRotation(machines []string, motif string, etalement time.Duration, dormir func(time.Duration)) int {
	if len(machines) == 0 {
		return 0
	}
	pas := etalement / time.Duration(len(machines))
	prevenues := 0
	for i, m := range machines {
		if ok, _ := actualiser(m, motif); ok {
			prevenues++
		}
		if i < len(machines)-1 && pas > 0 {
			dormir(pas)
		}
	}
	return prevenues
}

// suivreRotation lit la rotation et prévient si un nœud vient d'en sortir.
func suivreRotation(db *sql.DB) {
	exposition, err := clusterdatabase.LireExposition(db)
	if err != nil {
		logs.Write_Log("WARNING", "cluster: "+err.Error())
		return
	}
	retires := retiresDeRotation(expositionVue, exposition)
	expositionVue = exposition
	if len(retires) == 0 {
		return
	}
	noms := strings.Join(retires, ", ")
	go func() {
		n := prevenirRotation(sessionmgr.Sessions.MachinesConnectees(),
			"retrait de rotation de "+noms, EtalementParDefaut, time.Sleep)
		logs.Write_Log("INFO", fmt.Sprintf(
			"cluster: %s hors rotation — %d machine(s) invitée(s) à redemander leur liste", noms, n))
	}()
}
