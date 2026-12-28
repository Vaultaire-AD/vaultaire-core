package gpo

import (
	"encoding/binary"
	"testing"
)

func octetsEntreeACL(etiquette, droits uint16, id uint32) []byte {
	b := make([]byte, aclEntree)
	binary.LittleEndian.PutUint16(b, etiquette)
	binary.LittleEndian.PutUint16(b[2:], droits)
	binary.LittleEndian.PutUint32(b[4:], id)
	return b
}

// TO-DO 251 : le mode de la politique s'applique, l'entrée nommée survit.
func TestACLAvecMode(t *testing.T) {
	acl := []byte{2, 0, 0, 0}
	for _, e := range [][]byte{
		octetsEntreeACL(aclUserObj, 7, ^uint32(0)),
		octetsEntreeACL(0x02, 6, 65534), // u:nobody:rw
		octetsEntreeACL(aclGroupObj, 7, ^uint32(0)),
		octetsEntreeACL(0x10, 6, ^uint32(0)), // masque
		octetsEntreeACL(aclOther, 7, ^uint32(0)),
	} {
		acl = append(acl, e...)
	}
	neuve := aclAvecMode(acl, 0o640)
	droits := func(i int) uint16 { return binary.LittleEndian.Uint16(neuve[aclEntete+i*aclEntree+2:]) }
	for i, voulu := range []uint16{6, 6, 4, 6, 0} {
		if droits(i) != voulu {
			t.Errorf("entrée %d : %d, voulu %d", i, droits(i), voulu)
		}
	}
	if g, ok := droitsDuGroupe(neuve); !ok || g != 4 {
		t.Errorf("groupe : %o %t", g, ok)
	}
}
