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

func TestValidMAC(t *testing.T) {
	for _, mac := range []string{"aa-bb-cc-dd-ee-ff", "AA:BB:CC:DD:EE:FF", "aabb.ccdd.eeff"} {
		if !ValidMAC(mac) {
			t.Errorf("expected valid 6-byte MAC: %q", mac)
		}
	}
	for _, mac := range []string{"", "not-a-mac", "aa:bb:cc:dd:ee:ff:00:11", "aa:bb:cc:dd:ee:ff:00:11:22:33:44"} {
		if ValidMAC(mac) {
			t.Errorf("expected invalid MAC: %q", mac)
		}
	}
}
