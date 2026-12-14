package knock

import (
	"net/netip"
	"testing"
	"time"
)

// FuzzCheck feeds hostile packets and source addresses to Check: it must
// never panic, must stay within len(Keys()) HMACs, and an accepted knock
// must be refused on immediate replay.
func FuzzCheck(f *testing.F) {
	now := t0
	good, _, err := Make(key1, now)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(good[:], []byte{192, 0, 2, 1})
	f.Add(make([]byte, Size), []byte{})
	f.Add(good[:Size-1], []byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1})
	f.Fuzz(func(t *testing.T, data, src []byte) {
		var pkt [Size]byte
		copy(pkt[:], data)
		addr, _ := netip.AddrFromSlice(src) // zero Addr on bad length
		c := NewChecker(func() [][]byte { return [][]byte{key1, key2} })
		c.Now = func() time.Time { return now }
		hmacs := 0
		c.hmacHook = func() { hmacs++ }
		_, _, ok := c.Check(pkt, addr)
		if hmacs > 2 {
			t.Fatalf("%d HMACs", hmacs)
		}
		if ok {
			if _, _, again := c.Check(pkt, addr); again {
				t.Fatal("replay accepted")
			}
		}
	})
}
