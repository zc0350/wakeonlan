package model

import (
	"fmt"
	"net"
	"strings"
	"time"
)

// MaxUsernameBytes 是管理员用户名允许的最大字节数（按 UTF-8 字节计）。
const MaxUsernameBytes = 64

// ParseMAC 解析并校验 6 字节以太网 MAC 地址；EUI-64 等非 6 字节地址会被拒绝，
// 因为 Wake-on-LAN 魔术包只支持 6 字节 MAC。
func ParseMAC(mac string) (net.HardwareAddr, error) {
	parsed, err := net.ParseMAC(strings.TrimSpace(mac))
	if err != nil {
		return nil, err
	}
	if len(parsed) != 6 {
		return nil, fmt.Errorf("MAC must be 6 bytes, got %d", len(parsed))
	}
	return parsed, nil
}

// ValidMAC 判断是否为合法的 6 字节以太网 MAC 地址。
func ValidMAC(mac string) bool {
	_, err := ParseMAC(mac)
	return err == nil
}

// NormalizeMAC 将 MAC 地址规范化为冒号分隔的大写形式（如 AA:BB:CC:DD:EE:FF）。
// 解析失败时原样返回去空格的大写字符串。
func NormalizeMAC(mac string) string {
	mac = strings.TrimSpace(mac)
	parsed, err := ParseMAC(mac)
	if err != nil {
		return strings.ToUpper(mac)
	}
	return strings.ToUpper(parsed.String())
}

// Device 表示局域网中被管理的设备。
type Device struct {
	ID        int64     `json:"id"`
	Name      string    `json:"name"`
	MAC       string    `json:"mac"`
	Broadcast string    `json:"broadcast"` // 唤醒包发送到的广播地址，默认 255.255.255.255
	Notes     string    `json:"notes"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Admin 表示平台管理员。密码哈希不会出现在该结构体中，避免泄露。
type Admin struct {
	ID        int64     `json:"id"`
	Username  string    `json:"username"`
	CreatedAt time.Time `json:"created_at"`
}
