package clusterdatabase

import (
	"database/sql"
	"fmt"
)

// LireExposition rend, par nom de nœud, s'il est en rotation (annoncé aux
// agents). Cores et proxies seulement : les autres services ne portent pas de
// tunnel d'agent.
func LireExposition(db *sql.DB) (map[string]bool, error) {
	if db == nil {
		return nil, fmt.Errorf("connexion base indisponible")
	}
	rows, err := db.Query(`SELECT hostname, expose_aux_agents FROM cluster_nodes WHERE role IN ('core', 'proxy')`)
	if err != nil {
		return nil, fmt.Errorf("lecture de la rotation : %w", err)
	}
	defer func() { _ = rows.Close() }()

	exposition := map[string]bool{}
	for rows.Next() {
		var nom string
		var expose bool
		if err := rows.Scan(&nom, &expose); err != nil {
			return nil, fmt.Errorf("lecture de la rotation : %w", err)
		}
		exposition[nom] = expose
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("lecture de la rotation : %w", err)
	}
	return exposition, nil
}
