package gpo

import (
	"fmt"
	"strings"

	"duckynetworkclient/V1/duckynetwork/logs"
	"vaultaire_client/version"
)

// Rejeu des modules après une mise à jour de l'agent — TO-DO 250.
//
// Un module dont l'empreinte n'a pas bougé n'est pas rejoué : ce qu'un ancien
// agent avait mal appliqué, et déclaré « appliqué », le restait après la
// correction (ntp_config, recette du 29/10).
//
// Décision (Lorens, 29/12) : à chaque changement de version de l'agent, tous
// les modules sont rejoués une fois. Pas de numéro par type à entretenir.

// agentCourant identifie ce binaire : version, commit et date. Remplaçable par
// les tests.
var agentCourant = func() string { return version.Info().Complete() }

// nonRejouables : les modules dont la réapplication a un effet que la politique
// n'a demandé qu'une fois. user_password_policy peut porter « force_change » :
// le rejouer imposerait un nouveau mot de passe après chaque mise à jour.
var nonRejouables = map[string]bool{ModuleUserPasswordPolicy: true}

// oublierPourAgent retire l'empreinte des modules à rejouer si l'état a été
// écrit par un autre agent, et rend leur nombre.
//
// Les modules en AUDIT gardent leur empreinte : rejouer, c'est réécrire.
func (s *ScopeState) oublierPourAgent(agent string) int {
	if s == nil || s.Agent == agent {
		return 0
	}
	rejoues := 0
	for key := range s.Modules {
		typ, _, _ := strings.Cut(key, ":")
		if nonRejouables[typ] || s.ModuleMode(key) == DriftAudit {
			continue
		}
		delete(s.Modules, key)
		rejoues++
	}
	if rejoues > 0 {
		// Sans cela le serveur répondrait « politique inchangée ».
		s.Fingerprint = ""
	}
	return rejoues
}

// rejouerApresMiseAJour est appelé avant de demander la politique d'une portée.
func rejouerApresMiseAJour(scope, username string) {
	etat := LoadState().Scope(scope, username)
	rejoues := etat.oublierPourAgent(agentCourant())
	if rejoues == 0 {
		return
	}
	if err := SaveScopeState(scope, username, etat); err != nil {
		logs.Write_log("ERROR", "GPO: etat non enregistre avant le rejeu apres mise a jour : "+err.Error())
		return
	}
	logs.Write_log("INFO", fmt.Sprintf(
		"GPO: agent mis a jour, %d module(s) de %s rejoue(s) une fois", rejoues, scope+userLabel(username)))
}
