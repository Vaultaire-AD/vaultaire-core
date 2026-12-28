package gpo

import (
	"encoding/binary"
	"os"
)

// ACL POSIX d'accès, au format de l'attribut étendu « system.posix_acl_access » :
// une version sur 4 octets, puis des entrées {étiquette, droits, identifiant}
// de 8 octets. Lu et écrit tel quel : aucune commande à lancer (TO-DO 251).
const (
	aclEntete          = 4
	aclEntree          = 8
	aclVersion  uint32 = 2
	aclUserObj  uint16 = 0x01
	aclGroupObj uint16 = 0x04
	aclOther    uint16 = 0x20
)

func aclValide(acl []byte) bool {
	return len(acl) >= aclEntete && (len(acl)-aclEntete)%aclEntree == 0 &&
		binary.LittleEndian.Uint32(acl) == aclVersion
}

// aclAvecMode rend l'ACL dont le propriétaire, le groupe propriétaire et les
// autres suivent « mode ». Les entrées nommées et le masque sont gardés.
func aclAvecMode(acl []byte, mode os.FileMode) []byte {
	neuve := append([]byte(nil), acl...)
	for i := aclEntete; i < len(neuve); i += aclEntree {
		var droits os.FileMode
		switch binary.LittleEndian.Uint16(neuve[i:]) {
		case aclUserObj:
			droits = mode >> 6
		case aclGroupObj:
			droits = mode >> 3
		case aclOther:
			droits = mode
		default:
			continue
		}
		binary.LittleEndian.PutUint16(neuve[i+2:], uint16(droits&7))
	}
	return neuve
}

// droitsDuGroupe rend les droits du groupe propriétaire portés par l'ACL.
func droitsDuGroupe(acl []byte) (os.FileMode, bool) {
	for i := aclEntete; i < len(acl); i += aclEntree {
		if binary.LittleEndian.Uint16(acl[i:]) == aclGroupObj {
			return os.FileMode(binary.LittleEndian.Uint16(acl[i+2:]) & 7), true
		}
	}
	return 0, false
}
