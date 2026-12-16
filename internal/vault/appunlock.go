package vault

// appUnlockChannel is the field the app-unlock setting applies to for an
// item type: the SSH private key, or the field git is given; "" for
// every other type.
func appUnlockChannel(t ItemType) string {
	switch t {
	case TypeSSHKey:
		return FieldPrivateKey
	case TypeLogin:
		return FieldPassword
	case TypeAPIToken:
		return FieldToken
	}
	return ""
}

// AppUnlockField returns the field the app-unlock setting of it applies
// to (desktop spec §10) and whether it can be set: the item has a lock
// and that field is inside it. field is "" for a type it never applies
// to.
func AppUnlockField(it Item) (field string, ok bool) {
	field = appUnlockChannel(it.Type)
	f, has := it.Field(field)
	return field, field != "" && has && it.Lock != nil && f.Level == LevelLocked
}

// appUnlockField is AppUnlockField over a stored record.
func (it *itemJSON) appUnlockField() (string, bool) {
	field := appUnlockChannel(it.Type)
	f := it.field(field)
	return field, field != "" && f != nil && it.Lock != nil && f.Level == LevelLocked
}

// SetAppUnlock turns the app-unlock setting of the item with id at
// version on or off. The item is stored again at the next version (its
// secret fields sealed anew under it, as a Put does); the lock is kept
// byte for byte. Turning it on needs AppUnlockField; ErrItemChanged if
// the item is no longer at version.
func (v *Vault) SetAppUnlock(id string, version uint64, on bool) error {
	v.lock()
	old, err := v.itemAtLocked(id, version)
	var it Item
	if err == nil {
		it = old.public()
	}
	v.unlock()
	if err != nil {
		return err
	}
	if _, ok := AppUnlockField(it); on && !ok {
		return errAppUnlockNotLocked
	}
	for i := range it.Fields {
		it.Fields[i].Value = nil
	}
	it.AppUnlock = on
	c, err := v.PreparePut(it, nil, nil, nil, DefaultLockKDF())
	if err != nil {
		return err
	}
	if c.base != version {
		c.Discard()
		return ErrItemChanged
	}
	return v.ApplyChange(c)
}
