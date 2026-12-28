package pamcommunication

import (
	"encoding/json"
	"fmt"
	"net"
	"time"
	"vaultaire_client/pamstate"
	"vaultaire_client/sshauth"

	duckytool "duckynetworkclient/V1/duckynetwork/ducky_tool"
	"duckynetworkclient/V1/duckynetwork/logs"
	"duckynetworkclient/V1/duckynetwork/sendmessage"
	"duckynetworkclient/V1/duckynetwork/storage"
	"vaultaire_client/chrono"
	"vaultaire_client/gpo"
	"vaultaire_client/tools/sshreq"
)

func processPamRequest(conn net.Conn, reqType string, payload string) {
	var req PamPayload
	err := json.Unmarshal([]byte(payload), &req)
	if err != nil {
		logs.Write_log("ERROR", fmt.Sprintf("[%s] Erreur decodage JSON: %v", reqType, err))
		return
	}

	// Invalidation de la memoire du mot de passe en fin de fonction
	defer func() {
		req.Password = ""
	}()

	// 1. Validation des champs
	if !isValidUserInput(req.User) {
		logs.Write_log("ERROR", fmt.Sprintf("[%s] Nom d'utilisateur invalide: %s", reqType, req.User))
		sendResponse(conn, Response{Status: "failed"})
		return
	}

	logs.Write_log("INFO", fmt.Sprintf("[%s] Requete recue pour l'utilisateur: %s", reqType, req.User))

	// Chronométrage de l'ouverture, en mode debug seulement (TO-DO 199).
	debut := time.Now()
	var dureeCore, dureeProvisionnement, dureeGPO time.Duration
	gpoATemps, gpoJouee := true, false
	// statusRepFinal est lu par le chronométrage différé, posé juste avant
	// chaque réponse.
	statusRepFinal := "sans reponse"
	defer func() {
		chrono.Ecrire("%s", ligneChrono(reqType, req.User, statusRepFinal,
			dureeCore, dureeProvisionnement, dureeGPO, gpoJouee, gpoATemps, time.Since(debut)))
	}()

	// 2. Enregistrement du canal de reponse pour async/concurrence
	finalChan := make(chan pamstate.AuthResult, 1)
	sshreq.Register(req.User, finalChan)
	defer sshreq.Remove(req.User)

	statusRep := "failed"
	isAdminResult := false
	// notice ne vaut quelque chose que sur un succès : un refus n'a rien à dire
	// à l'utilisateur au-delà de son refus, et lui présenter « votre mot de
	// passe est provisoire » après un mot de passe faux lui apprendrait que le
	// compte existe.
	notice := ""
	// refus : le texte d'un refus affichable, vide sinon (TO-DO 171).
	refus := ""
	// Non nil dès le départ : voir parseSSHKeys, une tranche nil se sérialise en
	// `null` et le module PAM y lit « réponse illisible », donc « ne touche pas
	// à authorized_keys ».
	sshKeys := []string{}

	sess := duckytool.OpenVaultaireDefaultSession()
	if sess == nil || sess.DuckySession == nil {
		// Tunnel indisponible (core injoignable, reconnexion en cours) : on le
		// dit à PAM plutôt que de déréférencer une session absente — ce qui
		// paniquait la goroutine et laissait PAM attendre jusqu'à son délai.
		logs.Write_log("ERROR", fmt.Sprintf(
			"[%s] Aucune session machine disponible, authentification impossible pour %s", reqType, req.User))
		statusRepFinal = "timeout (aucune session machine)"
		sendResponse(conn, Response{Status: "timeout", Chrono: chrono.Actif(), SSHKeys: []string{}})
		return
	}

	// --- UN SEUL aller-retour : le mot de passe, dans le tunnel ---
	//
	// L'échange en comptait deux. Le poste demandait d'abord le SEL du compte
	// (03_04), le serveur le lui donnait avec un nonce (03_05), et le poste
	// renvoyait un HMAC calculé avec SHA-256(sel‖mot de passe) pour clé. Le mot
	// de passe ne quittait jamais la machine.
	//
	// Ce que cela coûtait est invisible d'ici : pour recalculer ce HMAC, le
	// serveur devait détenir la même clé, donc STOCKER cette clé. L'empreinte en
	// base était donc directement rejouable — la lire suffisait à ouvrir une
	// session SSH sur le compte, sans connaître le mot de passe. Le hachage ne
	// protégeait rien sur ce chemin, et interdisait de passer à argon2id.
	//
	// Le mot de passe transite maintenant comme sur les trois autres portes du
	// serveur — portail web, bind LDAP, trame 02_03 — c'est-à-dire à l'intérieur
	// de la session Ducky, déjà chiffrée et authentifiée. Le serveur vérifie
	// seul, et l'empreinte redevient une empreinte.
	//
	// Effet de bord : plus de premier aller-retour, donc une ouverture de session
	// plus courte et une fenêtre de moins où l'échange pouvait rester en plan.
	logs.Write_log("DEBUG", fmt.Sprintf("CLIENT SOFTWARE ID: %s", storage.Computeur_ID))
	// Le code de second facteur voyage EN QUEUE, sur une ligne préfixée
	// (TO-DO 95). Les deux premières lignes de contenu gardent leur rang : un
	// core resté à l'ancienne version les lit à l'identique et ignore le reste,
	// au lieu de prendre le code pour un mot de passe.
	//
	// La ligne n'est ajoutée que si le module PAM a envoyé le champ : son
	// ABSENCE est ce qui dit au core « agent ancien », et en fabriquer une
	// vide ferait passer cet agent pour à jour alors qu'il ne demande rien à
	// l'utilisateur.
	contenu := []string{req.User, req.Password}
	if req.Otp != "" {
		contenu = append(contenu, sshauth.PrefixeOTP+req.Otp)
	}

	authMsg := sendmessage.BuildClientTrame("03_01", "serveur_central",
		string(sess.DuckySession.SessionKey), "vaultaire", storage.Computeur_ID,
		contenu...)
	sendmessage.SendMessage(authMsg, sess.DuckySession)
	envoi := time.Now()

	//----------------------------------------------------------------
	// --- Attente du resultat final ---
	//----------------------------------------------------------------
	select {
	case result, recu := <-finalChan:
		dureeCore = time.Since(envoi)
		dureeProvisionnement = result.DureeProvisionnement
		motif := VerdictRefuse(result, recu)
		if motif != "" {
			logs.Write_log("WARNING", fmt.Sprintf(
				"[%s] Authentification REFUSEE pour %s : %s", reqType, req.User, motif))
			statusRep = "failed"
			// Seuls les deux motifs que la personne peut corriger seule
			// traversent (TO-DO 171) ; tout autre refus reste muet.
			refus = MessageDeRefus(result.MotifRefus)
			break
		}

		// Avant les GPO : un module de compte peut toucher aux groupes.
		if len(result.GroupesARattraper) > 0 {
			sshauth.RattraperGroupes(req.User, result.GroupesARattraper)
		}

		statusRep = "success"
		isAdminResult = result.IsAdmin
		sshKeys = parseSSHKeys(result.SSHKeys)
		// L'avertissement du serveur traverse SANS ÊTRE INTERPRÉTÉ (TO-DO 99).
		// Il n'est pas journalisé : ce n'est pas un événement, c'est un texte
		// destiné à un écran, et il serait répété à chaque ouverture de session.
		notice = result.Avertissement
		logs.Write_log("INFO", fmt.Sprintf("[%s] Reponse du serveur central recue %s (Admin: %t, Cles: %d)",
			reqType, req.User, isAdminResult, len(sshKeys)))

	case <-time.After(7 * time.Second):
		logs.Write_log("ERROR", fmt.Sprintf("[%s] Timeout d'authentification pour %s", reqType, req.User))
		statusRep = "timeout"
	}

	// GPO de scope user : le compte local est provisionné (fait à la réception de
	// 03_02) et l'authentification est validée, mais le droit de connexion n'est
	// pas encore rendu à PAM. C'est le seul moment où l'utilisateur trouvera son
	// environnement en place dès l'ouverture de session.
	//
	// Le cycle est lancé ICI et non dans le gestionnaire de trames : ce dernier
	// tourne dans la goroutine qui lit la connexion, et y attendre une réponse du
	// serveur bloquerait la lecture de cette même réponse. Cette goroutine-ci est
	// indépendante du lecteur, elle peut donc attendre sans rien bloquer.
	if statusRep == "success" {
		debutGPO := time.Now()
		gpoATemps = applyUserGPO(req.User, string(sess.DuckySession.SessionKey))
		dureeGPO, gpoJouee = time.Since(debutGPO), true
	}
	statusRepFinal = statusRep

	sendResponse(conn, Response{
		Status:  statusRep,
		Chrono:  chrono.Actif(),
		IsAdmin: isAdminResult,
		SSHKeys: sshKeys,
		Notice:  notice,
		Refus:   refus,
	})
}

// PlafondGPOConnexion borne le temps que la phase GPO de compte peut ajouter à
// une ouverture de session — TO-DO 198.
//
// Au-delà, l'accès est rendu à PAM et le cycle CONTINUE en arrière-plan : la
// règle « un incident GPO n'empêche pas de se connecter » existait pour les
// erreurs, elle vaut désormais pour le temps. Sans ce plafond, la phase pouvait
// ajouter 6 s d'attente de la politique, puis jusqu'à 10 s par commande de
// module, sans limite commune.
//
// 5 s : au-dessus du cycle normal (0,2 à 1,1 s mesurés au banc du 135), en
// dessous de ce qu'un utilisateur prend pour une machine figée. Le module PAM
// borne lui-même l'attente de l'agent à 20 s (VAULTAIRE_DELAI_REPONSE_MS).
var PlafondGPOConnexion = 5 * time.Second

// lancerCycleUtilisateur est une variable pour que les tests remplacent le
// cycle réel, qui parle au core.
var lancerCycleUtilisateur = gpo.RunUserCycle

// applyUserGPO applique les GPO de scope user avant de rendre la main à PAM,
// dans la limite de PlafondGPOConnexion.
//
// Un échec ou un dépassement n'empêche PAS la connexion : aucun module de scope
// user ne touche aux privilèges, alors qu'un annuaire qui bloque les connexions
// sur incident GPO serait un incident d'exploitation majeur. L'incident part
// dans les journaux et dans le rapport 05_12.
//
// Rend vrai si le cycle a fini dans le plafond.
func applyUserGPO(username, sessionKey string) bool {
	if sessionKey == "" {
		logs.Write_log("WARNING", "GPO: pas de cle de session, GPO user non appliquees pour "+username)
		return true
	}

	logs.Write_log("DEBUG", "GPO: application des GPO user pour "+username+" avant octroi de la connexion")

	// Canal à une place : le cycle qui finit APRÈS le plafond y dépose son
	// rapport sans attendre personne, et sa goroutine se termine.
	fini := make(chan gpo.Report, 1)
	logs.Go("cycle GPO de compte", func() {
		fini <- lancerCycleUtilisateur(sessionKey, username)
	})

	select {
	case report := <-fini:
		if report.Status != gpo.StatusApplied {
			logs.Write_log("WARNING", fmt.Sprintf(
				"GPO: politique user incomplete pour %s, connexion tout de meme accordee — %s",
				username, report.Summary()))
		}
		return true
	case <-time.After(PlafondGPOConnexion):
		// Le cycle tient le verrou du compte jusqu'à sa fin : une seconde
		// connexion rapprochée attendra ce cycle-ci au lieu d'en lancer un
		// concurrent. Son issue part au journal et dans le rapport 05_12, comme
		// s'il avait fini à temps.
		logs.Write_log("WARNING", fmt.Sprintf(
			"GPO: cycle de compte de %s encore en cours apres %s : acces rendu, le cycle se poursuit en arriere-plan",
			username, PlafondGPOConnexion))
		return false
	}
}

// ligneChrono compose la ligne du journal de debug des connexions.
//
// « core » va de l'envoi de 03_01 à la réception du verdict : l'aller-retour,
// la vérification au core, ET le provisionnement du compte, fait par l'agent
// à la réception de 03_02 avant de répondre — d'où le « dont ».
func ligneChrono(reqType, compte, statut string, core, prov, gpoD time.Duration,
	gpoJouee, gpoATemps bool, total time.Duration) string {
	gpoTexte := "non jouees"
	if gpoJouee {
		gpoTexte = fmt.Sprintf("%d ms", chrono.Ms(gpoD))
		if !gpoATemps {
			gpoTexte += " (plafond atteint, cycle poursuivi)"
		}
	}
	return fmt.Sprintf("ouverture %s [%s] %s : core %d ms (dont provisionnement %d ms), GPO %s, total agent %d ms",
		compte, reqType, statut, chrono.Ms(core), chrono.Ms(prov), gpoTexte, chrono.Ms(total))
}

// Helper interne d'envoi JSON vers le socket PAM
func sendResponse(conn net.Conn, resp Response) {
	encoder := json.NewEncoder(conn)
	if err := encoder.Encode(resp); err != nil {
		logs.Write_log("ERROR", fmt.Sprintf("Erreur envoi reponse PAM: %v", err))
	}
}
