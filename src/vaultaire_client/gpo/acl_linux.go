//go:build linux

package gpo

import (
	"os"
	"strconv"
	"syscall"
)

const attributACL = "system.posix_acl_access"

// lireACL rend l'ACL d'un fichier ordinaire, ou rien. Le dernier composant
// n'est pas suivi : la lecture passe par le descripteur ouvert, un lien posé
// entre deux appels ne la détourne pas.
func lireACL(chemin string) []byte {
	fd, err := syscall.Open(chemin,
		syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil
	}
	defer func() { _ = syscall.Close(fd) }()
	var st syscall.Stat_t
	if syscall.Fstat(fd, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return nil
	}
	tampon := make([]byte, 4096)
	n, err := syscall.Getxattr(cheminDuDescripteur(fd), attributACL, tampon)
	if err != nil || n <= 0 || !aclValide(tampon[:n]) {
		return nil
	}
	return tampon[:n]
}

// cheminDuDescripteur désigne un descripteur ouvert, sans résoudre à nouveau
// le chemin qui y a mené.
func cheminDuDescripteur(fd int) string { return "/proc/self/fd/" + strconv.Itoa(fd) }

// reporterACL recopie sur « neuf » l'ACL de « ancien », ajustée au mode voulu.
// Sans ACL sur l'ancien, rien n'est fait.
func reporterACL(ancien, neuf string, mode os.FileMode) error {
	acl := lireACL(ancien)
	if acl == nil {
		return nil
	}
	return syscall.Setxattr(neuf, attributACL, aclAvecMode(acl, mode), 0)
}

// modeSansACL rend le mode tel que la politique le déclare. Avec une ACL, les
// bits « groupe » de stat montrent le MASQUE et non les droits du groupe : sans
// cela, un fichier portant une ACL plus large serait en écart en permanence.
func modeSansACL(chemin string, mode os.FileMode) os.FileMode {
	if groupe, ok := droitsDuGroupe(lireACL(chemin)); ok {
		return mode&^0o070 | groupe<<3
	}
	return mode
}
