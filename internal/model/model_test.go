package model

import "testing"

func TestNormalizeMAC(t *testing.T) {
	cases := []struct{ in, want string }{
		{"aa-bb-cc-dd-ee-ff", "AA:BB:CC:DD:EE:FF"},
		{"  aabb.ccdd.eeff  ", "AA:BB:CC:DD:EE:FF"},
		{"AA:BB:CC:DD:EE:FF", "AA:BB:CC:DD:EE:FF"},
		{"not-a-mac", "NOT-A-MAC"},
	}
	for _, c := range cases {
		if got := NormalizeMAC(c.in); got != c.want {
			t.Errorf("NormalizeMAC(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestEqualMAC(t *testing.T) {
	if !EqualMAC("aa-bb-cc-dd-ee-ff", "AA:BB:CC:DD:EE:FF") {
		t.Fatal("expected equal MACs")
	}
	if EqualMAC("", "") || EqualMAC("AA:BB:CC:DD:EE:FF", "AA:BB:CC:DD:EE:00") {
		t.Fatal("expected unequal MACs")
	}
}
