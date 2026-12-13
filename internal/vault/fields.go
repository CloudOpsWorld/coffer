package vault

import (
	"encoding/binary"

	"coffer/internal/crypto/sym"
	"coffer/internal/secmem"
)

// infoField labels the per-item key of secret fields and starts their AAD.
const infoField = "coffer field v1"

// fieldAAD binds a sealed field value to the vault, the item (id, version
// and type) and the field itself (name, kind and file name): a seal moved
// to another field, item, version or vault, or a field whose name or kind
// was edited, no longer opens.
func fieldAAD(vaultID []byte, it *itemJSON, f *fieldJSON) []byte {
	b := []byte(infoField)
	b = appendLP(b, vaultID)
	b = appendLP(b, []byte(it.ID))
	b = binary.BigEndian.AppendUint64(b, it.Version)
	b = appendLP(b, []byte(it.Type))
	b = appendLP(b, []byte(f.Name))
	b = appendLP(b, []byte(f.Kind))
	return appendLP(b, []byte(f.FileName))
}

// sealField seals val as the value of secret field f of item it (whose ID,
// Version and Type are final) and stores it in f.Sealed.
func sealField(vdk, vaultID []byte, it *itemJSON, f *fieldJSON, val []byte) error {
	k := sym.Derive(vdk, infoField, []byte(it.ID))
	defer secmem.Wipe(k)
	ct, err := sym.Seal(k, val, fieldAAD(vaultID, it, f))
	if err != nil {
		return err
	}
	f.Sealed = ct
	return nil
}

// openField opens secret field f of item it. The result is a fresh slice
// the caller must wipe; a seal that does not open is ErrFormat.
func openField(vdk, vaultID []byte, it *itemJSON, f *fieldJSON) ([]byte, error) {
	k := sym.Derive(vdk, infoField, []byte(it.ID))
	defer secmem.Wipe(k)
	pt, err := sym.Open(k, f.Sealed, fieldAAD(vaultID, it, f))
	if err != nil {
		return nil, formatErr("field secret")
	}
	return pt, nil
}
