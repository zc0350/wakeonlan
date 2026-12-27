// Package wol 负责构造并发送 Wake-on-LAN 魔术包。
package wol

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"
)

// DefaultBroadcast 是魔术包默认发送到的广播地址。
const DefaultBroadcast = "255.255.255.255"

// DefaultPort 是 Wake-on-LAN 使用的 UDP 端口（9 为常用端口，部分设备也用 7）。
const DefaultPort = 9

// DefaultAttempts 是未配置时每台设备唤醒包的发送次数。
const DefaultAttempts = 3

// DefaultInterval 是两次发送之间的默认间隔。
const DefaultInterval = 100 * time.Millisecond

// maxAttempts 是发送次数的防呆上限，避免误配置导致长时间阻塞。
const maxAttempts = 20

// maxInterval 是发送间隔的防呆上限。
const maxInterval = 5 * time.Second

// MaxWakeDuration 是单次唤醒发包的最大持续时长（不含单次写耗时），
// 防止极端配置（如 20 次 × 5s）超过 HTTP 写超时导致请求悬挂。
const MaxWakeDuration = 30 * time.Second

// lookupHostIPv4 抽成变量便于测试替换与模拟慢解析。
var lookupHostIPv4 = func(ctx context.Context, host string) ([]net.IP, error) {
	return net.DefaultResolver.LookupIP(ctx, "ip4", host)
}

// Options 控制魔术包的发送行为。零值/非法字段自动回退到包级默认值。
type Options struct {
	// Attempts 是魔术包发送次数；<=0 时使用 DefaultAttempts，超过 20 按 20 处理。
	Attempts int
	// Interval 是两次发送之间的间隔；<=0 时使用 DefaultInterval，超过 5s 按 5s 处理。
	Interval time.Duration
}

func (o Options) attempts() int {
	if o.Attempts <= 0 {
		return DefaultAttempts
	}
	if o.Attempts > maxAttempts {
		return maxAttempts
	}
	return o.Attempts
}

func (o Options) interval() time.Duration {
	switch {
	case o.Interval <= 0:
		return DefaultInterval
	case o.Interval > maxInterval:
		return maxInterval
	default:
		return o.Interval
	}
}

// effectiveAttempts 在发包次数与间隔确定后，进一步约束总跨度不超过 MaxWakeDuration。
func effectiveAttempts(o Options) int {
	attempts, interval := o.attempts(), o.interval()
	if attempts > 1 {
		maxSpans := int64(MaxWakeDuration / interval)
		if int64(attempts-1) > maxSpans {
			return int(maxSpans) + 1
		}
	}
	return attempts
}

// Wake 向指定广播地址发送目标 MAC 的唤醒魔术包。
// 为保证可靠性，会按 opts 配置连续发送若干次。
func Wake(macStr, broadcast string, opts Options) error {
	return WakeContext(context.Background(), macStr, broadcast, opts)
}

// WakeContext 与 Wake 相同，但会在 ctx 取消/超时时中止剩余发包并返回 ctx.Err()。
// UDP socket 的 SO_BROADCAST 由 Go 标准库 net 在创建 UDP socket 时默认开启。
func WakeContext(ctx context.Context, macStr, broadcast string, opts Options) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	mac, err := net.ParseMAC(strings.TrimSpace(macStr))
	if err != nil {
		return fmt.Errorf("invalid MAC address %q: %w", macStr, err)
	}
	if broadcast == "" {
		broadcast = DefaultBroadcast
	}

	packet, err := buildMagicPacket(mac)
	if err != nil {
		return err
	}

	addr, err := resolveBroadcast(ctx, broadcast)
	if err != nil {
		return err
	}

	// 使用 DialUDP 建立到广播地址的连接；标准库已为 UDP socket 默认设置 SO_BROADCAST。
	conn, err := net.DialUDP("udp4", nil, addr)
	if err != nil {
		return fmt.Errorf("dial broadcast: %w", err)
	}
	defer conn.Close()

	attempts := effectiveAttempts(opts)
	interval := opts.interval()
	var lastErr error
	for i := 0; i < attempts; i++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		if _, err := conn.Write(packet); err != nil {
			lastErr = err
			if err := sleepCtx(ctx, 50*time.Millisecond); err != nil {
				return err
			}
			continue
		}
		lastErr = nil
		// 最后一发之后无需再等待。
		if i < attempts-1 {
			if err := sleepCtx(ctx, interval); err != nil {
				return err
			}
		}
	}
	if lastErr != nil {
		return fmt.Errorf("send magic packet: %w", lastErr)
	}
	return nil
}

// resolveBroadcast 在 ctx 约束下解析广播地址：
// IPv4 字面量直接使用；兼容历史数据里的主机名时通过可取消的 DNS 查询解析为 IPv4。
func resolveBroadcast(ctx context.Context, broadcast string) (*net.UDPAddr, error) {
	host := strings.TrimSpace(broadcast)
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return &net.UDPAddr{IP: v4, Port: DefaultPort}, nil
		}
	}
	ips, err := lookupHostIPv4(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("resolve broadcast address: %w", err)
	}
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil {
			return &net.UDPAddr{IP: v4, Port: DefaultPort}, nil
		}
	}
	return nil, fmt.Errorf("resolve broadcast address: no IPv4 address for %q", broadcast)
}

// sleepCtx 等待 d，期间 ctx 被取消则立即返回 ctx.Err()。
func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// buildMagicPacket 构造 6 字节 0xFF 前缀 + 16 次重复 MAC 的 102 字节魔术包。
func buildMagicPacket(mac net.HardwareAddr) ([]byte, error) {
	if len(mac) != 6 {
		return nil, fmt.Errorf("MAC must be 6 bytes, got %d", len(mac))
	}
	packet := make([]byte, 6+16*6)
	for i := 0; i < 6; i++ {
		packet[i] = 0xFF
	}
	for i := 0; i < 16; i++ {
		copy(packet[6+i*6:], mac)
	}
	return packet, nil
}
