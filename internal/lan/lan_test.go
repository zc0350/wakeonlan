package lan

import (
	"context"
	"errors"
	"fmt"
	"net"
	"testing"
	"time"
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
		{"192.168.1.0/31", 2},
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
	// RFC 3021：/31 两个地址均可用。
	_, ipnet, _ = net.ParseCIDR("192.168.1.0/31")
	ips = hostIPs(ipnet)
	if len(ips) != 2 || ips[0].String() != "192.168.1.0" || ips[1].String() != "192.168.1.1" {
		t.Fatalf("unexpected /31 hostIPs: %v", ips)
	}
	_, ipnet, _ = net.ParseCIDR("192.168.1.5/32")
	ips = hostIPs(ipnet)
	if len(ips) != 1 || ips[0].String() != "192.168.1.5" {
		t.Fatalf("unexpected /32 hostIPs: %v", ips)
	}
}

func TestScanBusyReturnsErrBusy(t *testing.T) {
	scanSem <- struct{}{}
	scanSem <- struct{}{}
	defer func() {
		<-scanSem
		<-scanSem
	}()
	if _, err := Scan(context.Background(), []string{"192.168.1.0/24"}); !errors.Is(err, ErrBusy) {
		t.Fatalf("Scan when busy err = %v, want ErrBusy", err)
	}
}

func TestScanRejectsHugeCIDRWithoutAllocating(t *testing.T) {
	for _, cidr := range []string{"0.0.0.0/0", "10.0.0.0/8", "192.168.0.0/16"} {
		if _, err := Scan(context.Background(), []string{cidr}); err == nil {
			t.Errorf("expected error for %s", cidr)
		}
	}
	// 多个 /24 累计超限也必须拒绝。
	many := make([]string, 20)
	for i := range many {
		many[i] = fmt.Sprintf("10.0.%d.0/24", i)
	}
	if _, err := Scan(context.Background(), many); err == nil {
		t.Error("expected error when cumulative hosts exceed limit")
	}
}

func TestScanRespectsContextCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Scan(ctx, []string{"192.168.1.0/24"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled Scan err = %v, want context.Canceled", err)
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

func TestParseProcARPFlags(t *testing.T) {
	data := []byte("IP address       HW type     Flags       HW address            Mask     Device\n" +
		"192.168.1.1      0x1         0x2         aa:bb:cc:dd:ee:01     *        eth0\n" +
		"192.168.1.2      0x1         0x6         aa:bb:cc:dd:ee:02     *        eth0\n" +
		"192.168.1.3      0x1         0x0         00:00:00:00:00:00     *        eth0\n" +
		"192.168.1.4      0x1         0x2         not-a-mac             *        eth0\n")
	entries := parseProcARP(data)
	if len(entries) != 2 {
		t.Fatalf("parsed %d entries, want 2: %+v", len(entries), entries)
	}
	if entries[0].ip != "192.168.1.1" || entries[1].ip != "192.168.1.2" {
		t.Fatalf("unexpected entries: %+v", entries)
	}
}

func TestResolveHostnamesTimeoutDoesNotTouchHosts(t *testing.T) {
	oldLookup, oldStage := lookupAddr, hostnameStageTimeout
	defer func() {
		lookupAddr, hostnameStageTimeout = oldLookup, oldStage
	}()
	gate := make(chan struct{})
	done := make(chan struct{})
	lookupAddr = func(ctx context.Context, ip string) ([]string, error) {
		<-gate // 模拟系统解析器无视 ctx 长时间不返回
		close(done)
		return []string{"late-host."}, nil
	}
	hostnameStageTimeout = 30 * time.Millisecond
	hosts := []Host{{IP: "192.168.1.10"}}
	start := time.Now()
	resolveHostnames(context.Background(), hosts)
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("resolveHostnames blocked too long: %v", elapsed)
	}
	if hosts[0].Hostname != "" {
		t.Fatalf("timed-out hostname leaked into result: %q", hosts[0].Hostname)
	}
	close(gate)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("late lookup did not finish")
	}
}

func TestResolveHostnamesSuccess(t *testing.T) {
	oldLookup := lookupAddr
	defer func() { lookupAddr = oldLookup }()
	lookupAddr = func(ctx context.Context, ip string) ([]string, error) {
		if ip == "192.168.1.10" {
			return []string{"my-pc.lan."}, nil
		}
		return nil, fmt.Errorf("not found")
	}
	hosts := []Host{{IP: "192.168.1.10"}, {IP: "192.168.1.11"}}
	resolveHostnames(context.Background(), hosts)
	if hosts[0].Hostname != "my-pc.lan" || hosts[1].Hostname != "" {
		t.Fatalf("unexpected hostnames: %+v", hosts)
	}
}

func TestResolveHostnamesRespectsContextCancel(t *testing.T) {
	oldLookup, oldStage := lookupAddr, hostnameStageTimeout
	defer func() {
		lookupAddr, hostnameStageTimeout = oldLookup, oldStage
	}()
	gate := make(chan struct{})
	defer close(gate)
	lookupAddr = func(ctx context.Context, ip string) ([]string, error) {
		<-gate
		return nil, nil
	}
	hostnameStageTimeout = 5 * time.Second
	ctx, cancel := context.WithCancel(context.Background())
	hosts := []Host{{IP: "192.168.1.10"}}
	start := time.Now()
	go func() {
		time.Sleep(30 * time.Millisecond)
		cancel()
	}()
	resolveHostnames(ctx, hosts)
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("resolveHostnames ignored canceled context: %v", elapsed)
	}
}
