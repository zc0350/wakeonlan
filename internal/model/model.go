package model

import (
	"fmt"
	"net"
	"strings"
	"time"
)

const (
	// MaxUsernameBytes 是管理员用户名允许的最大字节数（按 UTF-8 字节计）。
	MaxUsernameBytes = 64
	// MaxNameBytes / MaxNotesBytes 是设备名称与备注的最大字节数。
	MaxNameBytes  = 128
	MaxNotesBytes = 1024
	// ZeroMAC 是全零 MAC，不代表任何真实网卡，不能作为 WOL 设备。
	ZeroMAC = "00:00:00:00:00:00"
)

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

// ValidMAC 判断是否为可用于 WOL 的 6 字节以太网 MAC：
// 拒绝 EUI-64 等非 6 字节地址以及全零地址（既非真实设备，也会在 ARP 表中伪装为未解析条目）。
func ValidMAC(mac string) bool {
	parsed, err := ParseMAC(mac)
	if err != nil {
		return false
	}
	for _, b := range parsed {
		if b != 0 {
			return true
		}
	}
	return false
}

// ValidDeviceFields 校验设备名称与备注的长度上限（按 UTF-8 字节计）。
func ValidDeviceFields(name, notes string) bool {
	return len(strings.TrimSpace(name)) <= MaxNameBytes && len(strings.TrimSpace(notes)) <= MaxNotesBytes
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
