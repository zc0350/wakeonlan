package model

import (
	"strings"
	"testing"
)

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
	for _, zero := range []string{"00:00:00:00:00:00", "00-00-00-00-00-00", "0000.0000.0000"} {
		if ValidMAC(zero) {
			t.Errorf("expected zero MAC rejected: %q", zero)
		}
	}
}

func TestValidDeviceFields(t *testing.T) {
	if !ValidDeviceFields("PC", "notes") || !ValidDeviceFields(strings.Repeat("a", MaxNameBytes), strings.Repeat("b", MaxNotesBytes)) {
		t.Fatal("expected valid device fields")
	}
	if ValidDeviceFields(strings.Repeat("a", MaxNameBytes+1), "") ||
		ValidDeviceFields("PC", strings.Repeat("b", MaxNotesBytes+1)) {
		t.Fatal("expected oversized device fields rejected")
	}
}
