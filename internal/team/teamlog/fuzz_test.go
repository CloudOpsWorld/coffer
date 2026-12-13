package teamlog

import (
	"bytes"
	"testing"
)

func FuzzUnmarshalEntry(f *testing.F) {
	w := newWorld(f, 2, 1)
	A, B := w.founders[0], w.founders[1]
	ks := keys(f, 3)
	st := w.start(f)
	f.Add(w.genesisEntry().Marshal())
	ent := []Entry{
		scopeCreate(st, "eng", A, A, B),
		teamAdminRemove(st, B, A, A, B),
		memberAdd(st, ks[2], "c", "eng", A, A, B),
		witnessSet(st, w.genesis.Witnesses, 2, A, A, B),
	}
	for _, e := range ent {
		f.Add(e.Marshal())
	}
	f.Add([]byte{})
	f.Add([]byte{byte(KindNodeSet), 0, 0, 0, 0, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, b []byte) {
		e, err := UnmarshalEntry(b)
		if err != nil {
			return
		}
		if !bytes.Equal(e.Marshal(), b) {
			t.Fatalf("not canonical: %x", b)
		}
		before := st.Clone()
		_, _ = Apply(st, e)
		_, _ = Apply(nil, e)
		if st.Seq != before.Seq || st.LastHash != before.LastHash {
			t.Fatal("Apply mutated its input")
		}
	})
}
