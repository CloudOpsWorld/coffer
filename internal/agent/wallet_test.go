package agent

import (
	"errors"
	"testing"

	"coffer/internal/vault"
)

// An agent put (the JSON request the CLI sends) of a crypto-wallet with
// its template levels and no new lock password is refused like a card
// with its pin (items-v2 Q4): the recovery phrase is locked by default,
// and an item without a lock never holds locked fields. Nothing is
// stored and no presence prompt is shown. With the lock password the
// item is stored locked, and its main field is the password.
func TestPutCryptoWalletNeedsLockPassword(t *testing.T) {
	p := &countingPresence{}
	le := newLockEnv(t, p)
	ti, ok := vault.TypeOf(vault.TypeCryptoWallet)
	if !ok || ti.Main != vault.FieldPassword {
		t.Fatalf("crypto-wallet main field %q", ti.Main)
	}
	var specs []FieldSpec
	for _, f := range ti.Fields {
		specs = append(specs, fs(f.Name, f.Kind, f.Level))
	}
	vals := func() map[string][]byte {
		return map[string][]byte{"wallet": []byte("hardware"), "address": []byte("bc1qexample"), "recovery-phrase": []byte("abandon ability\nable about"),
			"password": []byte("wallet-PASSWORD")}
	}
	n := p.count()
	_, err := le.c.Put(PutArgs{Name: "w", Type: string(vault.TypeCryptoWallet), Fields: specs}, vals(), nil, nil)
	if !errors.Is(err, ErrLockPasswordRequired) {
		t.Fatalf("put without a lock password: %v", err)
	}
	if _, err := le.c.Show("w"); err == nil {
		t.Fatal("an item was stored")
	}
	if p.count() != n {
		t.Fatalf("%d presence prompts", p.count()-n)
	}
	m, err := le.c.Put(PutArgs{Name: "w", Type: string(vault.TypeCryptoWallet), Fields: specs}, vals(), nil, lockPW)
	if err != nil || !m.Locked {
		t.Fatalf("put with a lock password: %+v, %v", m, err)
	}
	if v, _, err := le.c.RevealField("w", "recovery-phrase", nil); !errors.Is(err, ErrLockPasswordRequired) || v != nil {
		t.Fatalf("reveal the phrase without the lock password: %v", err)
	}
}
