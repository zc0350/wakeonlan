package wol

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

func TestBuildMagicPacket(t *testing.T) {
	mac, err := net.ParseMAC("aa:bb:cc:dd:ee:ff")
	if err != nil {
		t.Fatal(err)
	}
	pkt, err := buildMagicPacket(mac)
	if err != nil {
		t.Fatal(err)
	}
	if len(pkt) != 102 {
		t.Fatalf("packet length = %d, want 102", len(pkt))
	}
	for i := 0; i < 6; i++ {
		if pkt[i] != 0xFF {
			t.Fatalf("sync byte %d = %x", i, pkt[i])
		}
	}
	for i := 0; i < 16; i++ {
		for j := 0; j < 6; j++ {
			if pkt[6+i*6+j] != mac[j] {
				t.Fatalf("mac repetition %d byte %d mismatch", i, j)
			}
		}
	}
	if _, err := buildMagicPacket(net.HardwareAddr{1, 2, 3}); err == nil {
		t.Fatal("expected error for non-6-byte MAC")
	}
}

func TestOptionsDefaultsAndLimits(t *testing.T) {
	if o := (Options{}); o.attempts() != DefaultAttempts || o.interval() != DefaultInterval {
		t.Fatalf("zero Options = (%d, %v), want (%d, %v)", o.attempts(), o.interval(), DefaultAttempts, DefaultInterval)
	}
	if o := (Options{Attempts: 999, Interval: time.Hour}); o.attempts() != maxAttempts || o.interval() != maxInterval {
		t.Fatalf("oversized Options = (%d, %v)", o.attempts(), o.interval())
	}
	if o := (Options{Attempts: 2, Interval: 30 * time.Millisecond}); o.attempts() != 2 || o.interval() != 30*time.Millisecond {
		t.Fatalf("custom Options = (%d, %v)", o.attempts(), o.interval())
	}
}

func TestEffectiveAttemptsDurationBudget(t *testing.T) {
	cases := []struct {
		name string
		opts Options
		want int
	}{
		{"default", Options{}, DefaultAttempts},
		{"short", Options{Attempts: 5, Interval: 100 * time.Millisecond}, 5},
		{"oversized", Options{Attempts: 20, Interval: 5 * time.Second}, 7}, // 6×5s=30s
	}
	for _, c := range cases {
		if got := effectiveAttempts(c.opts); got != c.want {
			t.Errorf("%s: effectiveAttempts = %d, want %d", c.name, got, c.want)
		}
	}
	if got := (Options{Attempts: 20, Interval: 5 * time.Second}); time.Duration(effectiveAttempts(got)-1)*got.interval() > MaxWakeDuration {
		t.Fatal("duration budget exceeded")
	}
}

func TestWakeContextCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := WakeContext(ctx, "aa:bb:cc:dd:ee:ff", "", Options{})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("WakeContext with cancelled ctx err = %v, want context.Canceled", err)
	}
}

func TestWakeContextResolveHonoursContext(t *testing.T) {
	oldLookup := lookupHostIPv4
	defer func() { lookupHostIPv4 = oldLookup }()
	lookupHostIPv4 = func(ctx context.Context, host string) ([]net.IP, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	err := WakeContext(ctx, "aa:bb:cc:dd:ee:ff", "legacy-host.invalid", Options{})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("WakeContext err = %v, want context.DeadlineExceeded", err)
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("WakeContext did not cancel hostname resolution promptly: %v", elapsed)
	}
}

func TestWakeContextDeadlineInterruptsSleep(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()
	start := time.Now()
	err := WakeContext(ctx, "aa:bb:cc:dd:ee:ff", "127.0.0.1", Options{Attempts: 5, Interval: 100 * time.Millisecond})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("WakeContext err = %v, want context.DeadlineExceeded", err)
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("WakeContext did not abort promptly: %v", elapsed)
	}
}
