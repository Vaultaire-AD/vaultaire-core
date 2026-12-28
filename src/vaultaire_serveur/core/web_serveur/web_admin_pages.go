package webserveur

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	dbclients "vaultaire/core/database/db_clients"
	dbdomains "vaultaire/core/database/db_domains"
	dbgroups "vaultaire/core/database/db_groups"
	dbusers "vaultaire/core/database/db_users"

	clusterdatabase "vaultaire/cluster/cluster_database"
	clusterstorage "vaultaire/cluster/cluster_storage"
	act "vaultaire/core/action"
	"vaultaire/core/database"
	dbauthpolicy "vaultaire/core/database/db_authpolicy"
	dbcertificates "vaultaire/core/database/db_certificates"
	dbgpo "vaultaire/core/database/db_gpo"
	dbpermission "vaultaire/core/database/db_permission"
	dbrevocation "vaultaire/core/database/db_revocation"
	"vaultaire/core/logs"
	"vaultaire/core/permission"
	"vaultaire/core/reglages"
	"vaultaire/core/revocation"
	"vaultaire/core/storage"
	newclient "vaultaire/ducky-network/new_client"
	revocationmanager "vaultaire/ducky-network/revocation_manager"
)

// generateSalt a été retirée : le sel et le haché du mot de passe sont produits
// par l'action user.create, une seule fois pour les deux façades.

func getUniqueDomains(db *sql.DB) []string {
	groups, err := dbdomains.GetAllGroupsWithDomains(db)
	if err != nil {
		return nil
	}
	seen := make(map[string]struct{})
	var out []string
	for _, g := range groups {
		dname := strings.TrimSpace(g.DomainName)
		if dname == "" {
			continue
		}
		if _, ok := seen[dname]; !ok {
			seen[dname] = struct{}{}
			out = append(out, dname)
		}
	}
	return out
}

// AdminUsersHandler lists users or shows user detail when ?user= is set.
// Access: web_admin + read:get:user to view; write:create|update|delete|add:user for POST actions (same as command package).
func AdminUsersHandler(w http.ResponseWriter, r *http.Request) {
	username, groupIDs, ok := requireWebAdminWithGroupIDs(w, r)
	if !ok {
		return
	}
	if !checkWebAdminRBAC(w, r, groupIDs, "read:get:user") {
		return
	}
	db := database.GetDatabase()
	detailUser := r.URL.Query().Get("user")

	if detailUser != "" {
		// --- Detail view: one user ---
		detailData := struct {
			User      *storage.GetUserInfoSingle
			AllGroups []string
			UserPerms []string
			Message   string
			Error     string
			Username  string
			DnsEnable bool
			Section   string
			// Kill switch : état de révocation du compte affiché, et historique
			// des ordres. L'historique survit à une suppression hard, c'est même
			// sa raison d'être — mais la page n'est alors plus atteignable, donc
			// il ne sert ici qu'aux verrouillages soft et à leurs levées.
			IsRevoked   bool
			Revocations []dbrevocation.Record
			KillReasons []revocation.Reason
			CanKill     bool
			// Suivi : où en est chaque ordre récent, machine par machine
			// (TO-DO 164). SuiviIndisponible dit pourquoi il n'est pas montré,
			// le cas échéant ; la fiche ne dépend pas de cette lecture.
			Suivi             []ordreSuiviVue
			SuiviPlusAnciens  int
			SuiviIndisponible string
			// Second facteur : état du compte affiché, et droit de le
			// réinitialiser. HasActionAnywhere et non un contrôle sur « * » — le
			// droit se délègue par domaine, comme le kill switch, et le contrôle
			// strict sur tous les domaines de la cible est fait à l'action.
			MFAEnabled  bool
			CanResetMFA bool
		}{Username: username, DnsEnable: storage.Dns_Enable, Section: "users",
			KillReasons: revocation.AllReasons()}
		// La fiche passe par l'action user.get.
		//
		// La lecture directe qui vivait ici n'était protégée que par
		// checkWebAdminRBAC, qui vérifie le droit N'IMPORTE OÙ. Un délégué de
		// paris ouvrant ?user=<compte-de-lyon> obtenait donc la fiche : son
		// droit sur paris suffisait, et la cible n'entrait jamais dans la
		// décision. L'action exige le droit sur les domaines DE LA CIBLE.
		res, err := ExecuterLecture("user.get", username, groupIDs,
			act.Params{"username": detailUser})
		if err != nil {
			// Introuvable et refusé rendent le même code.
			//
			// Répondre 403 sur un compte hors périmètre confirmerait son
			// existence à quelqu'un qui n'a pas le droit de la connaître —
			// c'est une fuite par le code de retour. Le refus est journalisé
			// par le registre, où il est utile ; la page, elle, ne distingue
			// pas.
			http.Error(w, "Utilisateur introuvable", http.StatusNotFound)
			return
		}
		userInfo, _ := res.Donnees.(*storage.GetUserInfoSingle)
		if userInfo == nil {
			http.Error(w, "Utilisateur introuvable", http.StatusNotFound)
			return
		}
		detailData.User = userInfo
		userPerms, _ := dbpermission.Command_GET_UserPermissionNamesByUsername(db, detailUser)
		detailData.UserPerms = userPerms
		allDetails, _ := dbgroups.Command_GET_GroupDetails(db)
		for _, g := range allDetails {
			detailData.AllGroups = append(detailData.AllGroups, g.GroupName)
		}

		if r.Method == http.MethodPost {
			action := r.FormValue("action")
			target := r.FormValue("target_user")
			if target == "" {
				target = detailUser
			}
			// Kill switch : les contrôles RBAC sont faits par Trigger, qui
			// exige write:killswitch sur tous les domaines de la cible (et
			// write:delete:user en plus pour le mode hard). On ne les redouble
			// pas ici — un contrôle dupliqué finit toujours par diverger de
			// celui qui compte.
			if action == "kill_user" {
				mode := revocation.Mode(r.FormValue("kill_mode"))
				reason := revocation.Reason(r.FormValue("kill_reason"))

				// Le mode destructeur exige de retaper le nom du compte. Ce
				// n'est pas une confirmation de confort : hard supprime le
				// compte et son répertoire personnel sur tout le parc, sans
				// retour possible. Le mode soft, réversible, n'en demande pas.
				if mode == revocation.ModeHard && r.FormValue("confirm_username") != target {
					detailData.Error = "Suppression définitive : saisissez exactement le nom du compte pour confirmer."
					action = ""
				} else if out, err := revocationmanager.Trigger(username, groupIDs, target, mode, reason); err != nil {
					detailData.Error = err.Error()
					action = ""
				} else {
					if mode == revocation.ModeHard {
						// Le compte n'existe plus : rester sur sa page
						// afficherait une fiche vide.
						http.Redirect(w, r, "/admin/users", http.StatusSeeOther)
						return
					}
					// Même vocabulaire que la ligne de commande (TO-DO 133) :
					// « session(s) fermée(s) » sans autre mot laissait croire
					// qu'un `ssh` venait d'être coupé, ce que ce compteur n'a
					// jamais compté.
					detailData.Message = fmt.Sprintf(
						"Ordre %d — %s. %d machine(s) visée(s), dont %d où une session du compte est ouverte ; "+
							"%d jointe(s) immédiatement — chacune verrouille le compte puis coupe ce qu'il a d'ouvert. "+
							"%d session(s) Vaultaire (portail, Ducky) fermée(s).",
						out.OrderID, out.Mode.Label(), out.TargetCount, out.MachinesEnSession,
						out.PushedNow, out.SessionsKilled)
					action = ""
				}
			}

			// Les six autres actions de cette page passent par le registre.
			//
			// La table « action → clé RBAC » et le `if actionKey != ""` qui la
			// suivait ont disparu : ce motif sautait la vérification pour toute
			// action absente de la table.
			//
			// Deux ajouts sont venus du portage : la suppression refuse
			// désormais de viser votre propre compte, et le mot de passe vide
			// est refusé plutôt qu'accepté silencieusement.
			//
			// La cible vient de l'URL quand le formulaire ne la répète pas.
			res, traite, errAction := ExecuterActionFormulaireAvec(r, username, groupIDs,
				act.Params{"username": detailUser})

			if traite {
				if errAction != nil {
					detailData.Error = MessageDActionPourAffichage(res, errAction)
				} else {
					detailData.Message = res.Message

					// La suppression renvoie vers la liste : la fiche d'un
					// compte supprimé serait vide.
					if action == "delete_user" {
						http.Redirect(w, r, "/admin/users", http.StatusSeeOther)
						return
					}

					// Un renommage change l'adresse de la page. La relecture
					// se fait sur le nouveau nom, sans quoi la fiche
					// afficherait un compte introuvable juste après une
					// modification réussie.
					if nouveau := r.FormValue("new_username"); nouveau != "" && nouveau != detailUser {
						detailUser = nouveau
					}
					if maj, err := dbusers.Command_GET_UserInfo(db, detailUser); err == nil {
						detailData.User = maj
					}
				}
			}
		}

		// État de révocation relu APRÈS les actions : un verrouillage qui vient
		// d'être posé ou levé doit se voir immédiatement sur la page.
		detailData.IsRevoked = dbrevocation.IsRevoked(db, detailUser)
		detailData.Revocations, _ = dbrevocation.HistoryFor(db, detailUser)
		detailData.CanKill = permission.HasActionAnywhere(groupIDs, permission.ActionKillSwitch)
		// Le suivi par machine, seulement pour qui voit la section où il
		// s'affiche, et seulement s'il y a un ordre à suivre.
		if detailData.CanKill && len(detailData.Revocations) > 0 {
			detailData.Suivi, detailData.SuiviPlusAnciens, detailData.SuiviIndisponible =
				suiviPourLaFiche(username, groupIDs, detailUser)
		}

		// Second facteur, relu après les actions pour la même raison : une
		// réinitialisation qui vient d'avoir lieu doit se voir sans recharger.
		if st, err := dbauthpolicy.GetAuthState(db, detailUser); err == nil {
			detailData.MFAEnabled = st.MFAEnabled && st.MFASecret != ""
		}
		detailData.CanResetMFA = permission.HasActionAnywhere(groupIDs, permission.ActionManageMFA)

		if err := executeAdminPage(w, "admin_user_detail.html", detailData); err != nil {
			http.Error(w, "Template manquant", http.StatusInternalServerError)
			return
		}
		return
	}

	// --- Vue liste ---
	data := struct {
		Username  string
		Users     []storage.GetUsers
		Message   string
		Error     string
		DnsEnable bool
		Section   string
		// Groupes proposés pour créer un compte DANS un groupe (TO-DO 265) :
		// ceux que l'appelant voit. Vide sans read:get:group — le champ reste
		// saisissable à la main.
		Groupes []storage.GroupDetails
	}{Username: username, DnsEnable: storage.Dns_Enable, Section: "users"}

	if r.Method == http.MethodPost {
		// Les actions user.create et user.delete portent leur clé RBAC et leur
		// portée. user.delete passe par la révocation : le compte est retiré du
		// parc, pas seulement de l'annuaire.
		res, traite, err := ExecuterActionFormulaire(r, username, groupIDs)
		if traite {
			if err != nil {
				data.Error = MessageDActionPourAffichage(res, err)
			} else {
				data.Message = res.Message
			}
		}
	}

	// La liste vient de l'action, filtrage compris.
	//
	// Le filtrage par domaine vivait ici seul : la ligne de commande, elle, ne
	// filtrait rien — `get -u` rendait l'annuaire entier dès qu'on avait
	// `read:get:user` quelque part. Le contrôle des écritures était pourtant
	// identique des deux côtés ; seule la visibilité divergeait, et par la
	// porte de derrière.
	resUsers, err := ExecuterLecture("user.list", username, groupIDs, act.Params{})
	if err != nil {
		logs.Write_LogCode("ERROR", logs.CodeWebAdmin, "webadmin: list users failed: "+err.Error())
		http.Error(w, "Erreur liste utilisateurs", http.StatusInternalServerError)
		return
	}
	data.Users, _ = resUsers.Donnees.([]storage.GetUsers)
	// Facultatif : un refus ici ne doit pas empêcher d'afficher la page.
	if resGroupes, errG := ExecuterLecture("group.list", username, groupIDs, act.Params{}); errG == nil {
		data.Groupes, _ = resGroupes.Donnees.([]storage.GroupDetails)
	}
	if err := executeAdminPage(w, "admin_users.html", data); err != nil {
		http.Error(w, "Template manquant", http.StatusInternalServerError)
		return
	}
}

// AdminGroupsHandler lists groups or shows group detail when ?group= is set.
// Access: web_admin + read:get:group to view; write:create|delete|add:group|user|client|permission for POST (same as command package).
func AdminGroupsHandler(w http.ResponseWriter, r *http.Request) {
	username, groupIDs, ok := requireWebAdminWithGroupIDs(w, r)
	if !ok {
		return
	}
	if !checkWebAdminRBAC(w, r, groupIDs, "read:get:group") {
		return
	}
	db := database.GetDatabase()
	detailGroup := r.URL.Query().Get("group")

	if detailGroup != "" {
		// Même raisonnement que pour la fiche utilisateur : l'action exige le
		// droit sur les domaines DU GROUPE visé, là où checkWebAdminRBAC se
		// contentait du droit n'importe où.
		resGroupe, err := ExecuterLecture("group.get", username, groupIDs,
			act.Params{"group": detailGroup})
		info, _ := resGroupe.Donnees.(*storage.GroupInfo)
		if err != nil || info == nil {
			// Introuvable et refusé rendent le même code : distinguer les deux
			// confirmerait l'existence d'un groupe hors périmètre.
			http.Error(w, "Groupe introuvable", http.StatusNotFound)
			return
		}
		// Les permissions client et les GPO étaient déjà lues par
		// Command_GET_GroupInfo mais n'étaient exposées nulle part dans
		// l'interface : elles n'étaient gérables qu'en ligne de commande.
		detailData := struct {
			Group       string
			Users       []string
			Clients     []string
			Perms       []string
			ClientPerms []string
			GPOs        []string
			AllUsers    []storage.GetUsers
			AllClients  []storage.GetClientsByPermission
			// NomsClients : identifiant de machine -> nom d'hôte, pour les
			// listes qui ne portent que l'identifiant (TO-DO 191).
			NomsClients    map[string]string
			AllPerms       []storage.UserPermission
			AllClientPerms []storage.ClientPermission
			AllGPOs        []string
			Message        string
			Error          string
			Username       string
			DnsEnable      bool
			Section        string
			// MFARequired : le groupe impose-t-il le second facteur à ses membres ?
			// Porté par le groupe et non par le compte, pour qu'un nouvel arrivant
			// y soit soumis du seul fait de son entrée, sans geste à ne pas
			// oublier.
			MFARequired bool
		}{
			Group: info.Name, Users: info.Users, Clients: info.Clients,
			Perms: info.Permissions, ClientPerms: info.ClientPerms, GPOs: info.GPOs,
			Username: username, DnsEnable: storage.Dns_Enable, Section: "groups",
		}

		if r.Method == http.MethodPost {
			action := r.FormValue("action")
			targetGroup := r.FormValue("target_group")
			if targetGroup == "" {
				targetGroup = detailGroup
			}
			// Les treize actions de cette page passent par le registre.
			//
			// La table « action → clé RBAC » qui vivait ici a disparu, et avec
			// elle le `if actionKey != ""` qui la suivait : ce motif sautait la
			// vérification des droits pour toute action absente de la table,
			// sans erreur ni journal.
			//
			// Deux corrections de droits sont venues du portage :
			//
			//   - « remove_permission » exigeait write:delete:group, ce qui
			//     paraît être une faute de recopie — retirer une permission
			//     n'est pas supprimer le groupe. C'est write:remove:permission
			//     (Détacher) — ni suppression du groupe, ni de la permission ;
			//   - les rattachements exigent maintenant le droit sur les domaines
			//     du groupe ET de l'entité rattachée. La ligne de commande ne
			//     contrôlait que l'un des deux, et pas toujours le même.
			//
			// Le groupe vient de l'URL quand le formulaire ne le répète pas.
			res, traite, errAction := ExecuterActionFormulaireAvec(r, username, groupIDs,
				act.Params{"group": targetGroup})

			if traite {
				if errAction != nil {
					detailData.Error = MessageDActionPourAffichage(res, errAction)
				} else {
					detailData.Message = res.Message

					// La suppression renvoie vers la liste : la page de détail
					// afficherait un groupe qui n'existe plus.
					if action == "delete_group" {
						http.Redirect(w, r, "/admin/groups", http.StatusSeeOther)
						return
					}
				}
			}

			// Relecture après toute action : plusieurs sections dépendent du même
			// enregistrement, et n'en rafraîchir qu'une afficherait un état
			// partiellement périmé juste après une modification.
			if refreshed, err := dbgroups.Command_GET_GroupInfo(db, targetGroup); err == nil {
				info = refreshed
				detailData.Users, detailData.Clients = info.Users, info.Clients
				detailData.Perms, detailData.ClientPerms = info.Permissions, info.ClientPerms
				detailData.GPOs = info.GPOs
			}
		}

		allUsers, _ := dbusers.Command_GET_AllUsers(db)
		allClients, _ := dbclients.Command_GET_AllClients(db)
		allPerms, _ := dbpermission.Command_GET_AllUserPermissions(db)
		allClientPerms, _ := dbpermission.Command_GET_AllClientPermissions(db)
		detailData.AllUsers, detailData.AllClients = allUsers, allClients
		detailData.NomsClients = NomsDesClients(allClients)
		detailData.AllPerms, detailData.AllClientPerms = allPerms, allClientPerms

		// Seules les GPO non encore liées sont proposées à l'ajout : offrir une
		// GPO déjà présente ne produirait qu'une erreur « déjà liée ».
		if policies, err := dbgpo.GetAllPolicies(db); err == nil {
			linked := make(map[string]bool, len(detailData.GPOs))
			for _, name := range detailData.GPOs {
				linked[name] = true
			}
			for _, p := range policies {
				if !linked[p.Name] {
					detailData.AllGPOs = append(detailData.AllGPOs, p.Name)
				}
			}
		}

		// Exigence de second facteur, relue après les actions pour que le réglage
		// qui vient d'être posé s'affiche sans recharger la page.
		_ = db.QueryRow(`SELECT mfa_required FROM groups WHERE group_name = ?`,
			detailGroup).Scan(&detailData.MFARequired)

		_ = executeAdminPage(w, "admin_group_detail.html", detailData)
		return
	}

	data := struct {
		Groups    []storage.GroupDetails
		Message   string
		Error     string
		Username  string
		DnsEnable bool
		Section   string
	}{Username: username, DnsEnable: storage.Dns_Enable, Section: "groups"}
	if r.Method == http.MethodPost {
		// Le formulaire de cette page nomme le groupe « group_name » ; l'action
		// attend « group ». L'alias est posé ici plutôt que dans la table
		// globale : « group_name » ne désigne un groupe QUE sur cette page, et
		// un alias global le ferait aussi valoir ailleurs, où le champ pourrait
		// avoir un autre sens.
		res, traite, err := ExecuterActionFormulaireAvec(r, username, groupIDs,
			act.Params{"group": r.FormValue("group_name")})
		if traite {
			if err != nil {
				data.Error = MessageDActionPourAffichage(res, err)
			} else {
				data.Message = res.Message
			}
		}
	}
	// Liste et filtrage viennent de l'action — voir AdminUsersHandler.
	resGroupes, err := ExecuterLecture("group.list", username, groupIDs, act.Params{})
	if err != nil {
		logs.Write_LogCode("ERROR", logs.CodeWebAdmin, "webadmin: list groups failed: "+err.Error())
		http.Error(w, "Erreur liste groupes", http.StatusInternalServerError)
		return
	}
	data.Groups, _ = resGroupes.Donnees.([]storage.GroupDetails)
	if err := executeAdminPage(w, "admin_groups.html", data); err != nil {
		http.Error(w, "Template manquant", http.StatusInternalServerError)
	}
}

// AdminClientsHandler lists clients or shows client detail when ?client= is set.
// Access: web_admin + read:get:client to view; write:create|update|delete:client for POST (same as command package).
func AdminClientsHandler(w http.ResponseWriter, r *http.Request) {
	username, groupIDs, ok := requireWebAdminWithGroupIDs(w, r)
	if !ok {
		return
	}
	if !checkWebAdminRBAC(w, r, groupIDs, "read:get:client") {
		return
	}
	db := database.GetDatabase()
	detailClient := r.URL.Query().Get("client")

	if detailClient != "" {
		client, err := dbclients.Command_GET_ClientByComputeurID(db, detailClient)
		if err != nil {
			http.Error(w, "Client introuvable", http.StatusNotFound)
			return
		}
		detailData := struct {
			Client    *storage.Software
			Message   string
			Error     string
			Username  string
			DnsEnable bool
			Section   string

			// Cibles : les nœuds que cette machine joindra, dans l'ordre.
			//
			// C'est la même liste que celle de la trame 04_04, calculée par la
			// même fonction. Sans elle, un administrateur qui constate qu'un
			// poste ne joint pas le bon proxy doit lire l'état du cluster, les
			// groupes du poste et les affinités de chaque nœud, puis refaire le
			// tri de tête — refaire à la main le calcul dont il cherche l'erreur.
			Cibles         []clusterdatabase.CibleClient
			SansGroupe     bool
			NoeudsEcartes  []string
			CiblesLisibles bool
		}{Client: client, Username: username, DnsEnable: storage.Dns_Enable, Section: "clients"}

		// La vue des cibles exige read:cluster, la fiche read:get:client.
		//
		// Deux droits distincts, parce que deux sujets distincts : la fiche
		// décrit la MACHINE, les cibles décrivent la TOPOLOGIE du cluster. Un
		// délégué qui peut lire ses machines ne reçoit donc pas d'office la
		// carte des nœuds — la section est simplement absente pour lui, plutôt
		// que de rendre la fiche entière inaccessible.
		if permission.HasActionAnywhere(groupIDs, permission.ActionReadCluster) {
			cibles, groupes, errC := clusterdatabase.CiblesDuClient(db, detailClient)
			if errC != nil {
				logs.Write_LogCode("WARNING", logs.CodeWebAdmin,
					"webadmin: cibles de "+detailClient+" illisibles : "+errC.Error())
			} else {
				detailData.Cibles = cibles
				detailData.SansGroupe = len(groupes) == 0
				detailData.CiblesLisibles = true
				detailData.NoeudsEcartes, _ = clusterdatabase.NoeudsEcartes(db)
			}
		}
		if r.Method == http.MethodPost {
			// Le contrôle des droits et l'effet vivent dans les actions
			// client.update et client.delete. La table « action → clé RBAC »
			// qui vivait ici a disparu avec le `if actionKey != ""` qui la
			// suivait — ce motif sautait la vérification pour toute action
			// absente de la table.
			//
			// La cible vient de l'URL quand le formulaire ne la répète pas.
			res, traite, err := ExecuterActionFormulaireAvec(r, username, groupIDs,
				act.Params{"computeur_id": detailClient})

			if traite {
				if err != nil {
					detailData.Error = MessageDActionPourAffichage(res, err)
				} else {
					detailData.Message = res.Message

					// La suppression renvoie vers la liste : la page de détail
					// afficherait une machine qui n'existe plus.
					if r.FormValue("action") == "delete_client" {
						http.Redirect(w, r, "/admin/clients", http.StatusSeeOther)
						return
					}
					// Relecture après mise à jour : la page doit montrer ce qui
					// est en base, pas ce qui vient d'être posté.
					if maj, ok := res.Donnees.(*storage.Software); ok && maj != nil {
						detailData.Client = maj
					}
				}
			}
		}
		_ = executeAdminPage(w, "admin_client_detail.html", detailData)
		return
	}

	data := struct {
		Clients   []storage.GetClientsByPermission
		Message   string
		Error     string
		Username  string
		DnsEnable bool
		Section   string

		// Le lien de téléchargement de l'identité, produit par la création ou
		// par un export, et valable une fois. Vide le reste du temps : il n'y a
		// pas de page où l'on « retrouve » un lien, et c'est le but.
		ArchiveLien    string
		ArchiveMachine string
		ArchiveSysteme string

		// Versions : la ligne « constaté vs attendu » de chaque agent, par
		// computeur_id (TO-DO 111). Nil quand l'administrateur n'a pas
		// read:log sur « * » : la colonne montre alors la version déclarée
		// seule, que la liste porte déjà.
		Versions map[string]*act.LigneAgent

		// PeutRelancer : le bouton « Relancer » d'un agent en retard (TO-DO
		// 205). agent.update est une action de portée GLOBALE : un write:server
		// limité à un domaine ne la passerait pas, et un bouton qui ne mène
		// qu'à un refus n'a rien à faire sur la page. Le registre contrôle de
		// toute façon à l'exécution.
		PeutRelancer bool
	}{Username: username, DnsEnable: storage.Dns_Enable, Section: "clients",
		PeutRelancer: permission.DomainsWhereAllowed(groupIDs, permission.ActionWriteServer).Global}
	if r.Method == http.MethodPost {
		// Les actions client.create, client.export et client.delete portent leur
		// clé RBAC.
		//
		// Le type n'est pas saisi : ce formulaire ne crée qu'un client basic.
		// Un client service s'enrôle lui-même avec sa propre paire de clés — sa
		// clé privée ne doit jamais quitter l'hôte qui l'utilisera.
		res, traite, err := ExecuterActionFormulaire(r, username, groupIDs)
		if traite {
			if err != nil {
				data.Error = MessageDActionPourAffichage(res, err)
			} else {
				data.Message = res.Message

				// Le jeton est émis ICI, jamais dans l'action : c'est une notion
				// de session web, et une commande en ligne n'en a que faire.
				machine, systeme := "", r.FormValue("systeme")
				switch d := res.Donnees.(type) {
				case map[string]string:
					// Création : la machine vient de naître, elle est
					// exportable par construction.
					machine = d["computeur_id"]
				case act.ArchiveClient:
					// Export : l'action a DÉJÀ composé l'archive, et l'a donc
					// validée. Les octets sont jetés — le téléchargement les
					// recomposera. C'est un aller-retour de plus, et c'est ce qui
					// permet de refuser dans la PAGE, avec un message lisible,
					// plutôt qu'au clic sur une erreur HTTP.
					machine, systeme = d.ComputeurID, d.Systeme
				}
				// Le système est validé ICI aussi.
				//
				// Sur le chemin EXPORT, l'action l'a déjà fait. Sur le chemin
				// CRÉATION, rien ne l'avait validé : « systeme=win » émettait un
				// jeton, affichait le lien, et le clic rendait un 403 — en
				// brûlant le jeton, qui est à usage unique. La machine était
				// créée, et il fallait relancer un export pour la récupérer.
				if machine != "" {
					valide, errS := newclient.SystemeValide(systeme)
					if errS != nil {
						data.Error = errS.Error()
						machine = ""
					} else {
						systeme = valide
					}
				}
				if machine != "" {
					if jeton, errJ := EmettreJetonArchive(username, machine, systeme); errJ == nil {
						data.ArchiveLien = "/admin/clients/archive?jeton=" + jeton
						data.ArchiveMachine = machine
						data.ArchiveSysteme = systeme
					} else {
						logs.Write_LogCode("WARNING", logs.CodeWebAdmin,
							"webadmin: jeton d'archive non émis pour "+machine+" : "+errJ.Error())
					}
				}
			}
		}
	}
	// Liste et filtrage viennent de l'action — voir AdminUsersHandler.
	resClients, err := ExecuterLecture("client.list", username, groupIDs, act.Params{})
	if err != nil {
		logs.Write_LogCode("ERROR", logs.CodeWebAdmin, "webadmin: list clients failed: "+err.Error())
		http.Error(w, "Erreur liste clients", http.StatusInternalServerError)
		return
	}
	data.Clients, _ = resClients.Donnees.([]storage.GetClientsByPermission)

	// La version attendue passe par sa propre action, et son propre droit.
	//
	// Un refus n'est pas une erreur de la page : un délégué qui lit ses
	// machines n'a pas à voir les cibles de version du parc, et la liste
	// reste utile sans elles. Une panne de lecture, elle, se journalise —
	// la colonne retombe sur la version déclarée seule.
	if resV, errV := ExecuterLecture("agent.status", username, groupIDs, act.Params{}); errV == nil {
		if vue, ok := resV.Donnees.(act.VueAgents); ok {
			data.Versions = vue.ParComputeurID()
		}
	} else {
		var refus *act.ErrRefusee
		if !errors.As(errV, &refus) {
			logs.Write_LogCode("WARNING", logs.CodeWebAdmin,
				"webadmin: versions attendues illisibles : "+errV.Error())
		}
	}
	if err := executeAdminPage(w, "admin_clients.html", data); err != nil {
		http.Error(w, "Template manquant", http.StatusInternalServerError)
	}
}

// permissionTabs liste les onglets de la page de détail d'une permission.
var permissionTabs = []string{"matrix", "groups", "settings"}

// permissionListTabs liste les onglets de la page liste des permissions.
var permissionListTabs = []string{"users", "clients", "create"}

// AdminPermissionsHandler lists permissions or shows permission detail when ?perm= is set.
// Access: web_admin + read:get:permission to view; write:create|update|delete:permission for POST (same as command package).
func AdminPermissionsHandler(w http.ResponseWriter, r *http.Request) {
	username, groupIDs, ok := requireWebAdminWithGroupIDs(w, r)
	if !ok {
		return
	}
	if !checkWebAdminRBAC(w, r, groupIDs, "read:get:permission") {
		return
	}
	db := database.GetDatabase()
	detailPerm := r.URL.Query().Get("perm")

	if detailPerm != "" {
		perm, err := dbpermission.Command_GET_UserPermissionByName(db, detailPerm)
		if err != nil || perm == nil {
			http.Error(w, "Permission introuvable", http.StatusNotFound)
			return
		}
		groups, _ := dbpermission.Command_GET_Groups_ByUserPermission(db, detailPerm)
		allDomains := getUniqueDomains(db)
		detailData := struct {
			Perm       *storage.UserPermission
			Groups     []string
			AllDomains []string
			Matrix     permissionMatrixView
			// Editor est la case ouverte dans l'éditeur unique. Une seule action
			// est éditable à la fois : c'est ce qui rend la page insensible au
			// nombre d'objets RBAC déclarés.
			Editor     permissionCell
			HasEditor  bool
			GroupCount int
			Message    string
			Error      string
			Username   string
			DnsEnable  bool
			Section    string
			ActiveTab  string
		}{Perm: perm, Groups: groups, AllDomains: allDomains,
			Username: username, DnsEnable: storage.Dns_Enable, Section: "permissions"}
		if r.Method == http.MethodPost {
			action := r.FormValue("action")
			detailData.ActiveTab = sanitizeTabFrom(r.FormValue("active_tab"), permissionTabs)
			// Les deux écritures de cette page passent par le registre.
			//
			// « update_permission_action » y est venue en dernier : elle
			// manipule la grammaire interne des permissions — nil, all, ajout
			// ou retrait d'un domaine avec propagation — et sa traduction
			// méritait d'être faite lentement plutôt que dans la foulée des
			// autres.
			//
			// Elle a révélé trois écarts avec « update -pu », son pendant en
			// ligne de commande, tous dans le sens du moins strict de ce
			// côté-là. Voir core/action/actions_permission_grammaire.go.
			if action == "delete_permission" {
				// La confirmation par ressaisie du nom est conservée : supprimer
				// une permission retire des droits à tous les groupes qui la
				// portent, d'un coup et sans retour.
				if r.FormValue("target_perm") != detailPerm {
					detailData.Error = "Suppression : saisissez exactement le nom de la permission pour confirmer."
				} else {
					res, traite, errAction := ExecuterActionFormulaireAvec(r, username, groupIDs,
						act.Params{"permission_name": detailPerm})
					if traite {
						if errAction != nil {
							detailData.Error = MessageDActionPourAffichage(res, errAction)
						} else {
							http.Redirect(w, r, "/admin/permissions", http.StatusSeeOther)
							return
						}
					}
				}
				action = ""
			}

			if action == "update_permission_action" {
				res, traite, errAction := ExecuterActionFormulaireAvec(r, username, groupIDs,
					act.Params{"permission_name": detailPerm})
				if traite {
					if errAction != nil {
						detailData.Error = MessageDActionPourAffichage(res, errAction)
					} else {
						detailData.Message = res.Message
					}
				}

				// L'éditeur reste ouvert sur l'action qu'on vient de modifier :
				// on enchaîne souvent plusieurs domaines sur la même action.
				detailData.Editor.Field = strings.TrimSpace(r.FormValue("field"))

				// La permission relue vient des données de l'action, et non
				// d'une seconde lecture faite ici.
				//
				// Relire de son côté, c'était deux requêtes et deux instants
				// pour une même écriture — donc deux affichages possibles selon
				// la façade. Un échec de relecture conserve l'objet précédent
				// plutôt que de le remplacer par nil : la page montrera des
				// valeurs d'avant l'écriture, ce qui déroute, mais une
				// déréférence de nil planterait la requête entière.
				// Le type suit celui de permission.get depuis que
				// permission.update_action rend aussi les droits RBAC. Cette
				// page n'en a pas l'usage — buildPermissionMatrix les relit
				// pour construire sa grille — mais elle a besoin de la
				// permission elle-même.
				if relue, ok := res.Donnees.(act.PermissionAvecActions); ok {
					perm = &relue.Permission
					detailData.Perm = perm
				}
			}
		}

		// Construction de la vue après les écritures, pour refléter la base et
		// non l'état supposé.
		detailData.Matrix = buildPermissionMatrix(db, detailData.Perm)
		detailData.GroupCount = len(groups)
		if detailData.ActiveTab == "" {
			detailData.ActiveTab = "matrix"
		}
		// L'action à ouvrir dans l'éditeur peut venir d'un POST précédent ou du
		// lien ?field= — dans les deux cas elle est relue depuis la matrice, pas
		// reconstruite, pour que l'éditeur montre la valeur réellement en base.
		editorField := detailData.Editor.Field
		if editorField == "" {
			editorField = r.URL.Query().Get("field")
		}
		if cell, ok := detailData.Matrix.editorCell(editorField); ok {
			detailData.Editor = cell
			detailData.HasEditor = true
		} else {
			detailData.Editor = permissionCell{}
		}

		if err := executeAdminPage(w, "admin_permission_detail.html", detailData); err != nil {
			logs.Write_LogCode("ERROR", logs.CodeWebTemplate, "webadmin: template admin_permission_detail.html: "+err.Error())
			http.Error(w, "Template manquant", http.StatusInternalServerError)
		}
		return
	}

	// Deux familles de permissions cohabitent et sont souvent confondues :
	// celles des UTILISATEURS (RBAC, LDAP, interface) et celles des CLIENTS
	// (les logiciels installés sur les machines). Les secondes n'étaient
	// gérables qu'en ligne de commande ; elles ont maintenant leur section.
	data := struct {
		Perms       []storage.UserPermission
		ClientPerms []storage.ClientPermission
		Message     string
		Error       string
		Username    string
		DnsEnable   bool
		Section     string
		UserCount   int
		ClientCount int
		ActiveTab   string
	}{Username: username, DnsEnable: storage.Dns_Enable, Section: "permissions"}
	if r.Method == http.MethodPost {
		data.ActiveTab = sanitizeTabFrom(r.FormValue("active_tab"), permissionListTabs)
		// Les cinq actions de cette page passent par le registre.
		//
		// Elles portent leur clé RBAC et journalisent en SECURITY les deux
		// réglages qui accordent un privilège : « web_admin » sur une
		// permission utilisateur ouvre l'administration, « is_admin » sur une
		// permission client donne les droits d'administration aux machines du
		// groupe qui la porte.
		//
		// Les messages nomment désormais cette conséquence — c'est le moment où
		// l'on peut encore revenir en arrière sans avoir rien cassé.
		//
		// Deux « break » silencieux ont disparu : update_client_permission et
		// delete_client_permission ne faisaient rien, sans un mot, quand le nom
		// était vide.
		res, traite, errAction := ExecuterActionFormulaire(r, username, groupIDs)
		if traite {
			if errAction != nil {
				data.Error = MessageDActionPourAffichage(res, errAction)
			} else {
				data.Message = res.Message
			}
		}
	}

	// Liste et filtrage viennent de l'action — voir AdminUsersHandler.
	resPerms, err := ExecuterLecture("permission.list", username, groupIDs, act.Params{})
	if err != nil {
		logs.Write_LogCode("ERROR", logs.CodeWebAdmin, "webadmin: list permissions failed: "+err.Error())
		http.Error(w, "Erreur liste permissions", http.StatusInternalServerError)
		return
	}
	data.Perms, _ = resPerms.Donnees.([]storage.UserPermission)

	// L'échec de lecture des permissions client n'empêche pas d'afficher les
	// permissions utilisateur : la page reste utile, et le bandeau d'erreur
	// signale ce qui manque plutôt que de renvoyer une page blanche.
	clientPerms, err := dbpermission.Command_GET_AllClientPermissions(db)
	if err != nil {
		logs.Write_LogCode("ERROR", logs.CodeWebAdmin, "webadmin: list client permissions failed: "+err.Error())
		data.Error = appendError(data.Error, "Permissions client illisibles : "+err.Error())
	} else {
		data.ClientPerms = clientPerms
	}

	data.UserCount = len(data.Perms)
	data.ClientCount = len(data.ClientPerms)
	if data.ActiveTab == "" {
		data.ActiveTab = "users"
	}

	if err := executeAdminPage(w, "admin_permissions.html", data); err != nil {
		http.Error(w, "Template manquant", http.StatusInternalServerError)
	}
}

// AdminCertificatesHandler liste les certificats, ou en affiche un si ?cert= est
// fourni.
//
// # Accès : web_admin ET read:certificate
//
// Le commentaire d'origine disait « web_admin only (no specific RBAC key for
// certificates; same as before) ». Il était vrai quand il a été écrit, et il est
// resté après que la clé `read:certificate` a été créée : cette page lisait la
// base directement, sans jamais passer par l'action `certificate.list` qui porte
// pourtant la clé.
//
// Conséquence : TOUT compte disposant de `web_admin` voyait les certificats du
// serveur, y compris celui à qui `read:certificate` avait été explicitement
// refusé. La ligne de commande, elle, refusait correctement — les deux façades
// répondaient donc l'inverse l'une de l'autre sur la même question.
//
// C'est la même classe de défaut que le registre existe pour supprimer : le
// contrôle vaut ce que vaut le chemin le plus court, et un chemin qui contourne
// le registre n'a aucun contrôle.
func AdminCertificatesHandler(w http.ResponseWriter, r *http.Request) {
	// requireWebAdminWithGroupIDs et non requireWebAdmin : les actions sur les
	// certificats exigent l'appartenance au groupe protégé, laquelle se lit
	// dans les groupes de l'appelant. Sans eux, le registre n'a rien à
	// examiner.
	username, groupIDs, ok := requireWebAdminWithGroupIDs(w, r)
	if !ok {
		return
	}

	appelant := act.Appelant{Username: username, GroupIDs: groupIDs}

	detailCertID := r.URL.Query().Get("cert")
	if detailCertID != "" {
		certID, err := strconv.Atoi(detailCertID)
		if err != nil {
			http.Error(w, "ID certificat invalide", http.StatusBadRequest)
			return
		}

		// Contrôle par le REGISTRE, sans rien exécuter.
		//
		// La fiche se lit par identifiant et l'action `certificate.get` prend un
		// nom : on ne peut donc pas l'employer telle quelle. Controler applique
		// néanmoins la même clé, la même portée et le même journal que
		// `certificate.list` — c'est le même chemin de décision, pas une
		// vérification recopiée. Voir Executeur.Controler et, côté ligne de
		// commande, verifierLectureCertificat, qui procède ainsi pour la même
		// raison.
		if _, err := act.Defaut.Controler("certificate.list", appelant, act.Params{}); err != nil {
			logs.Write_Log("SECURITY", "webadmin: "+username+
				" tente de consulter un certificat sans le droit "+permission.ActionReadCertificate)
			http.Redirect(w, r, "/profil", http.StatusSeeOther)
			return
		}

		cert, err := dbcertificates.GetCertificateByID(certID)
		if err != nil {
			http.Error(w, "Certificat introuvable", http.StatusNotFound)
			return
		}
		// Ne jamais exposer la clé privée dans l'interface web
		cert.PrivateKeyData = nil
		detailData := struct {
			Certificate *storage.Certificate
			Message     string
			Error       string
			Username    string
			DnsEnable   bool
			Section     string
		}{Certificate: cert, Username: username, DnsEnable: storage.Dns_Enable, Section: "certificates"}
		if r.Method == http.MethodPost {
			// L'action certificate.delete exige l'appartenance au groupe
			// protégé — un certificat ne porte aucun domaine, donc aucune clé
			// RBAC ne le couvre. Elle journalise aussi la suppression.
			//
			// L'identifiant vient de l'URL : le formulaire de détail ne le
			// répète pas.
			res, traite, err := ExecuterActionFormulaireAvec(r, username, groupIDs,
				act.Params{"certificate_id": strconv.Itoa(certID)})
			if traite {
				if err != nil {
					detailData.Error = MessageDActionPourAffichage(res, err)
				} else {
					http.Redirect(w, r, "/admin/certificates", http.StatusSeeOther)
					return
				}
			}
		}
		_ = executeAdminPage(w, "admin_certificate_detail.html", detailData)
		return
	}

	data := struct {
		Certificates []storage.Certificate
		Importes     []certificatImporte
		Message      string
		Error        string
		Username     string
		DnsEnable    bool
		Section      string
	}{Username: username, DnsEnable: storage.Dns_Enable, Section: "certificates"}

	if r.Method == http.MethodPost {
		// L'analyse de l'identifiant, le contrôle d'appartenance et la trace
		// vivent dans l'action certificate.delete.
		res, traite, err := ExecuterActionFormulaire(r, username, groupIDs)
		if traite {
			if err != nil {
				data.Error = MessageDActionPourAffichage(res, err)
			} else {
				data.Message = res.Message
			}
		}
	}

	// La liste vient de l'ACTION, pas d'une lecture directe de la base.
	//
	// C'est ce qui rend le contrôle ci-dessus difficile à contourner : le jour
	// où quelqu'un retire la garde de la page, l'action refusera quand même.
	// Lire la base ici, c'était s'en remettre entièrement à un `if` qu'un
	// remaniement pouvait déplacer sans que rien ne le signale — et c'est
	// exactement ce qui était arrivé.
	resCerts, err := act.Executer("certificate.list", appelant, act.Params{})
	if err != nil {
		// Le refus de droit renvoie vers /profil comme partout ailleurs ; une
		// panne de lecture reste une erreur 500. Les confondre ferait
		// disparaître une indisponibilité de la base derrière une redirection
		// muette.
		var refus *act.ErrRefusee
		if errors.As(err, &refus) {
			logs.Write_Log("SECURITY", "webadmin: "+username+
				" tente de consulter les certificats sans le droit "+permission.ActionReadCertificate)
			http.Redirect(w, r, "/profil", http.StatusSeeOther)
			return
		}
		logs.Write_LogCode("ERROR", logs.CodeWebAdmin, "webadmin: list certificates failed: "+err.Error())
		http.Error(w, "Erreur liste certificats", http.StatusInternalServerError)
		return
	}
	// Après le contrôle de droit : ces lignes disent ce qui est RÉELLEMENT servi.
	data.Importes = certificatsImportes()
	data.Certificates, _ = resCerts.Donnees.([]storage.Certificate)

	if err := executeAdminPage(w, "admin_certificates.html", data); err != nil {
		http.Error(w, "Template manquant", http.StatusInternalServerError)
	}
}

// AdminLogsHandler affiche la page du journal commun des cores.
// Access: web_admin + read:log. Les journaux couvrent tous les domaines, ils ne
// se rattachent donc à aucun droit de lecture par entité.
//
// La page ne porte aucune ligne : elle les demande à AdminLogsAPIHandler, qui
// passe par l'action `log.list` — la même que `vlt logs`.
func AdminLogsHandler(w http.ResponseWriter, r *http.Request) {
	username, groupIDs, ok := requireWebAdminWithGroupIDs(w, r)
	if !ok {
		return
	}
	// read:log, et non read:get:user comme auparavant.
	//
	// Les journaux ne se filtrent pas par domaine : une ligne de journal n'en
	// porte pas. Les adosser au droit de lire les utilisateurs revenait donc à
	// donner l'activité de TOUT le parc — tentatives d'authentification, refus
	// de permission, déclenchements de kill switch — à quiconque pouvait
	// consulter un annuaire, fût-ce sur un seul domaine.
	if !checkWebAdminRBAC(w, r, groupIDs, permission.ActionReadLog) {
		return
	}

	data := struct {
		Username  string
		DnsEnable bool
		Section   string
		CeCore    string
	}{
		Username:  username,
		DnsEnable: storage.Dns_Enable,
		Section:   "logs",
		CeCore:    logs.NomDuCore(),
	}

	if err := executeAdminPage(w, "admin_logs.html", data); err != nil {
		logs.Write_LogCode("ERROR", logs.CodeWebTemplate, "webadmin: template admin_logs.html missing: "+err.Error())
		http.Error(w, "Template manquant", http.StatusInternalServerError)
	}
}

// parametresJournal sont les paramètres de `log.list` recopiés depuis l'URL.
//
// Une liste fermée plutôt que toute la requête : un paramètre ajouté à l'URL
// par la page ou par un curieux ne doit pas atteindre l'action sans avoir été
// déclaré ici.
var parametresJournal = []string{"level", "core", "code", "since", "until", "page", "per_page"}

// AdminLogsAPIHandler rend une page du journal commun, en JSON.
// Access: web_admin + read:log, revérifié ici et pas seulement sur la page.
func AdminLogsAPIHandler(w http.ResponseWriter, r *http.Request) {
	username, groupIDs, ok := requireWebAdminWithGroupIDs(w, r)
	if !ok {
		http.Error(w, "Non autorisé", http.StatusUnauthorized)
		return
	}
	// Même droit que la page, vérifié séparément : l'API est appelée
	// directement par le navigateur et doit se défendre seule. S'en remettre au
	// contrôle de la page laisserait l'endpoint ouvert à qui connaît son URL.
	//
	// L'action le revérifie : cette garde-ci n'existe que pour répondre 403
	// sans solliciter la base.
	if !permission.HasActionAnywhere(groupIDs, permission.ActionReadLog) {
		logs.Write_Log("SECURITY", "webadmin: "+username+" tente de lire les journaux sans le droit "+permission.ActionReadLog)
		http.Error(w, "Permission refusée", http.StatusForbidden)
		return
	}

	p := act.Params{}
	for _, nom := range parametresJournal {
		if v := r.URL.Query().Get(nom); v != "" {
			p[nom] = v
		}
	}

	w.Header().Set("Content-Type", "application/json")
	// Des journaux ne se mettent pas en cache : un navigateur ou un
	// intermédiaire qui garderait la page montrerait un incident déjà passé
	// comme l'état présent — et garderait sur disque des lignes qui nomment
	// des comptes.
	w.Header().Set("Cache-Control", "no-store")

	res, err := act.Executer("log.list", act.Appelant{Username: username, GroupIDs: groupIDs}, p)
	if err != nil {
		// Hors refus de droit, la cause est une saisie illisible — une date mal
		// tapée : 400 et le message de l'action, qui dit la forme attendue.
		statut := http.StatusBadRequest
		var refus *act.ErrRefusee
		if errors.As(err, &refus) {
			statut = http.StatusForbidden
		}
		w.WriteHeader(statut)
		json.NewEncoder(w).Encode(map[string]string{"erreur": MessageDActionPourAffichage(res, err)})
		return
	}
	json.NewEncoder(w).Encode(res.Donnees)
}

// noeudChoisi rend le nœud dont le hostname est demandé, ou nil.
func noeudChoisi(nodes []clusterstorage.Node, hostname string) *clusterstorage.Node {
	if hostname == "" {
		return nil
	}
	for i := range nodes {
		if nodes[i].Hostname == hostname {
			return &nodes[i]
		}
	}
	return nil
}

// joindreValeursMultiples réunit les valeurs d'un champ multi-valué en une
// seule, séparées par des virgules.
//
// # Le défaut que cela ferme
//
// Un `<select multiple>` envoie une valeur par option choisie, sous le même nom.
// Le pont vers les actions ne garde que la PREMIÈRE — délibérément : prendre la
// dernière ferait dépendre le résultat de l'ordre du navigateur.
//
// Le mécanisme prévu pour les champs multi-valués, `bulk_field`, exécute l'action
// UNE FOIS PAR VALEUR. C'est juste pour lier une GPO à plusieurs groupes, où
// chaque exécution ajoute un lien. Ce serait faux ici : l'affinité se REMPLACE,
// donc la dernière exécution effacerait les précédentes et il ne resterait qu'un
// seul groupe — le dernier — sans qu'aucune erreur ne soit levée.
//
// L'action attend donc la liste complète en une valeur, et c'est ici qu'on la
// compose. Modifier `r.Form` avant l'appel fonctionne parce que `ParseForm` ne
// relit le corps de la requête qu'une fois : les appels suivants rendent la carte
// déjà construite.
//
// Un champ absent ou à valeur unique n'est pas touché.
func joindreValeursMultiples(r *http.Request, champ string) {
	if err := r.ParseForm(); err != nil {
		return
	}
	valeurs := r.Form[champ]
	if len(valeurs) <= 1 {
		return
	}
	r.Form.Set(champ, strings.Join(valeurs, ","))
}

// donneesCluster est ce que le gabarit admin_cluster.html reçoit.
//
// Un type NOMMÉ : le test qui rend le gabarit a besoin de le construire, et
// une structure anonyme dans le gestionnaire l'aurait obligé à la recopier —
// donc à diverger d'elle au premier champ ajouté.
type donneesCluster struct {
	Username  string
	Nodes     []clusterstorage.Node
	Selection *clusterstorage.Node
	AllGroups []string
	Message   string
	Error     string
	DnsEnable bool
	Section   string

	// RelaisProxy est nil hors de la fiche d'un proxy.
	RelaisProxy *clusterstorage.VueRelais
	// PeutPiloter : l'utilisateur porte write:relay. Les formulaires ne
	// sont montrés qu'à lui — et c'est l'ACTION qui contrôle, pas ce
	// drapeau : un formulaire forgé sans le droit est refusé pareil.
	PeutPiloter bool

	// Confirmation : une demande que l'action n'a PAS appliquée et
	// appliquera si on la confirme — le dernier core mis en maintenance
	// (TO-DO 147). La page la rejoue telle quelle.
	Confirmation *confirmationCluster
}

// confirmationCluster rejoue un formulaire de la page Cluster, « confirm » en plus.
type confirmationCluster struct {
	Motif  string
	Action string
	Champs act.Params
}

// AdminClusterHandler affiche l'état des nœuds du cluster et règle leur accès.
//
// # Lecture et écriture n'exigent pas la même clé
//
// La LECTURE exige `read:cluster` — la clé que portent les actions de lecture
// du cluster (`cluster.list_nodes`…). Elle était restée sur `read:get:client`,
// l'ancienne clé : quiconque lisait une seule machine ouvrait la carte des
// nœuds. L'ÉCRITURE passe par les actions `cluster.set_node_*`, qui portent
// `write:cluster` — et ce sont elles qui contrôlent, pas cette fonction.
//
// La distinction compte : l'adresse déclarée ici est distribuée à toutes les
// machines du parc par la trame 04_04. Voir l'état du cluster et décider par où
// le parc entier se connecte ne se délèguent pas de la même façon.
func AdminClusterHandler(w http.ResponseWriter, r *http.Request) {
	username, groupIDs, ok := requireWebAdminWithGroupIDs(w, r)
	if !ok {
		return
	}
	if !checkWebAdminRBAC(w, r, groupIDs, permission.ActionReadCluster) {
		return
	}

	db := database.GetDatabase()
	message, errMsg := "", ""
	var confirmation *confirmationCluster
	oublie := false

	// Le POST est traité AVANT la lecture, pour que la page rendue montre l'état
	// d'après. L'ordre inverse afficherait l'ancienne adresse à côté du message
	// annonçant la nouvelle, et on croirait l'écriture perdue.
	if r.Method == http.MethodPost {
		joindreValeursMultiples(r, "groups")

		res, traite, err := ExecuterActionFormulaireAvec(r, username, groupIDs, act.Params{})
		var attente *act.ErrConfirmationRequise
		switch {
		case errors.As(err, &attente):
			confirmation = &confirmationCluster{Motif: attente.Motif,
				Action: r.PostFormValue("action"), Champs: attente.Rejouer}
		case err != nil:
			errMsg = MessageDActionPourAffichage(res, err)
		case traite:
			message = res.Message
			// Un nœud oublié n'a plus de fiche : ne pas la rouvrir, ce qui
			// afficherait « introuvable » juste sous « oublié ».
			oublie = r.PostFormValue("action") == "forget_node"
		}
	}

	nodes, err := clusterdatabase.GetAllNodes(db)
	if err != nil {
		errMsg = "Erreur récupération nœuds: " + err.Error()
	}

	// Les groupes affins, pour l'affichage et pour cocher le formulaire.
	//
	// Un échec de lecture ne fait pas échouer la page : une affinité non affichée
	// est un manque, une page d'état de cluster indisponible est un incident.
	for i := range nodes {
		groupes, errG := clusterdatabase.NomsDesGroupesDuNoeud(db, nodes[i].ID)
		if errG != nil {
			logs.Write_LogCode("WARNING", logs.CodeWebAdmin,
				"webadmin: affinités du nœud "+nodes[i].Hostname+" illisibles : "+errG.Error())
			continue
		}
		nodes[i].GroupesAffins = groupes
	}

	// Les compteurs de relais remontés par les nœuds (04_05, TO-DO 108). Même
	// tolérance : une colonne vide plutôt qu'une page d'état indisponible.
	clusterdatabase.GarnirMetriquesRelais(db, nodes)
	// Les sessions des cores (TO-DO 148), même tolérance.
	clusterdatabase.GarnirMetriquesSessions(db, nodes,
		clusterdatabase.FraicheurPour(reglages.Duree(reglages.CleBattementCluster)))
	clusterdatabase.GarnirMaintenance(db, nodes)

	// La liste complète des groupes garnit le sélecteur du formulaire. Sans
	// elle, l'administrateur devrait taper les noms de mémoire — et une faute de
	// frappe est refusée par l'action, ce qui est juste mais pénible.
	var tousGroupes []string
	if groupesDomaines, errG := dbdomains.GetAllGroupsWithDomains(db); errG == nil {
		for _, g := range groupesDomaines {
			tousGroupes = append(tousGroupes, g.GroupName)
		}
	}

	// La FICHE d'un nœud, au clic (TO-DO 85).
	//
	// La page dépliait les formulaires de TOUS les nœuds les uns sous les
	// autres : avec le cluster, il fallait faire défiler pour trouver celui
	// qu'on voulait régler. La liste reste courte ; la configuration ne
	// s'affiche que pour le nœud choisi — par le lien de la liste, ou parce
	// qu'on vient d'enregistrer un de ses formulaires, pour voir le résultat à
	// côté du message.
	choisi := strings.TrimSpace(r.URL.Query().Get("noeud"))
	if choisi == "" && r.Method == http.MethodPost {
		choisi = strings.TrimSpace(r.PostFormValue("node"))
	}
	if oublie {
		choisi = ""
	}
	selection := noeudChoisi(nodes, choisi)
	if choisi != "" && selection == nil && errMsg == "" {
		errMsg = "Nœud « " + choisi + " » introuvable : il a peut-être été oublié après une longue absence."
	}

	// Les relais du proxy ouvert (TO-DO 141) : ce qu'il expose, vers quoi, et
	// où en est ce que le core lui demande.
	//
	// Par l'ACTION de lecture, la même que « vlt cluster relais » : la page et
	// la commande ne peuvent pas montrer deux états différents. Un échec ne
	// fait pas échouer la page — la fiche s'affiche sans cette section.
	var relaisDuProxy *clusterstorage.VueRelais
	if selection != nil && selection.Role == "proxy" {
		res, errR := act.Executer("cluster.relay_list",
			act.Appelant{Username: username, GroupIDs: groupIDs}, act.Params{"node": selection.Hostname})
		if errR != nil {
			logs.Write_LogCode("WARNING", logs.CodeWebAdmin,
				"webadmin: relais du proxy "+selection.Hostname+" illisibles : "+errR.Error())
		} else if d, ok := res.Donnees.(act.RelaisDuNoeud); ok {
			relaisDuProxy = &d.Vue
		}
	}

	data := donneesCluster{
		Username:    username,
		Nodes:       nodes,
		Selection:   selection,
		AllGroups:   tousGroupes,
		Message:     message,
		Error:       errMsg,
		DnsEnable:   storage.Dns_Enable,
		Section:     "cluster",
		RelaisProxy: relaisDuProxy,
		PeutPiloter: permission.HasActionAnywhere(groupIDs, permission.ActionWriteRelay),

		Confirmation: confirmation,
	}

	if err := executeAdminPage(w, "admin_cluster.html", data); err != nil {
		logs.Write_LogCode("ERROR", logs.CodeWebAdmin, "webadmin: template admin_cluster.html missing: "+err.Error())
		http.Error(w, "Template manquant", http.StatusInternalServerError)
	}
}
