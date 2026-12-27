package lan

import (
	"fmt"
	"net"
	"testing"
)

func TestHostCount(t *testing.T) {
	cases := []struct {
		cidr string
		want uint64
	}{
		{"0.0.0.0/0", 4294967294},
		{"10.0.0.0/8", 16777214},
		{"192.168.1.0/24", 254},
		{"192.168.1.0/30", 2},
		{"192.168.1.0/31", 1},
		{"192.168.1.5/32", 1},
	}
	for _, c := range cases {
		_, ipnet, err := net.ParseCIDR(c.cidr)
		if err != nil {
			t.Fatal(err)
		}
		if got := hostCount(ipnet); got != c.want {
			t.Errorf("hostCount(%s) = %d, want %d", c.cidr, got, c.want)
		}
	}
}

func TestHostIPs(t *testing.T) {
	_, ipnet, _ := net.ParseCIDR("192.168.1.0/30")
	ips := hostIPs(ipnet)
	if len(ips) != 2 || ips[0].String() != "192.168.1.1" || ips[1].String() != "192.168.1.2" {
		t.Fatalf("unexpected hostIPs: %v", ips)
	}
}

func TestScanRejectsHugeCIDRWithoutAllocating(t *testing.T) {
	for _, cidr := range []string{"0.0.0.0/0", "10.0.0.0/8", "192.168.0.0/16"} {
		if _, err := Scan([]string{cidr}); err == nil {
			t.Errorf("expected error for %s", cidr)
		}
	}
	// 多个 /24 累计超限也必须拒绝。
	many := make([]string, 20)
	for i := range many {
		many[i] = fmt.Sprintf("10.0.%d.0/24", i)
	}
	if _, err := Scan(many); err == nil {
		t.Error("expected error when cumulative hosts exceed limit")
	}
}

func TestIsBroadcastOrMulticastMAC(t *testing.T) {
	if !isBroadcastOrMulticastMAC("") || !isBroadcastOrMulticastMAC("A") || !isBroadcastOrMulticastMAC("FF:FF:FF:FF:FF:FF") {
		t.Fatal("expected broadcast/multicast")
	}
	if isBroadcastOrMulticastMAC("AA:BB:CC:DD:EE:FF") {
		t.Fatal("unicast MAC rejected")
	}
}
