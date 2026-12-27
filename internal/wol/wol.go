// Package wol 负责构造并发送 Wake-on-LAN 魔术包。
package wol

import (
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

	addr, err := net.ResolveUDPAddr("udp4", net.JoinHostPort(broadcast, fmt.Sprintf("%d", DefaultPort)))
	if err != nil {
		return fmt.Errorf("resolve broadcast address: %w", err)
	}

	// 使用 DialUDP 建立到广播地址的连接，并设置 SO_BROADCAST 以便发送到 255.255.255.255。
	conn, err := net.DialUDP("udp4", nil, addr)
	if err != nil {
		return fmt.Errorf("dial broadcast: %w", err)
	}
	defer conn.Close()

	// 通过底层 socket 选项 SO_BROADCAST 允许向广播地址（255.255.255.255 或子网广播）发包。
	raw, err := conn.SyscallConn()
	if err != nil {
		return fmt.Errorf("获取底层套接字: %w", err)
	}
	var sockErr error
	if err := raw.Control(func(fd uintptr) { sockErr = setBroadcast(fd) }); err != nil {
		return fmt.Errorf("设置 SO_BROADCAST: %w", err)
	}
	if sockErr != nil {
		return fmt.Errorf("设置 SO_BROADCAST: %w", sockErr)
	}

	attempts := effectiveAttempts(opts)
	interval := opts.interval()
	var lastErr error
	for i := 0; i < attempts; i++ {
		if _, err := conn.Write(packet); err != nil {
			lastErr = err
			time.Sleep(50 * time.Millisecond)
			continue
		}
		lastErr = nil
		// 最后一发之后无需再等待。
		if i < attempts-1 {
			time.Sleep(interval)
		}
	}
	if lastErr != nil {
		return fmt.Errorf("send magic packet: %w", lastErr)
	}
	return nil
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
