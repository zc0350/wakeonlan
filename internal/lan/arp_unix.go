//go:build !windows

package lan

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"strings"
)

// readARP 读取系统 ARP 表：优先读 /proc/net/arp（Linux），
// 失败时回退到解析 arp -an 输出（其他 Unix）。
func readARP(ctx context.Context) ([]arpEntry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if entries, err := readProcARP(); err == nil {
		return entries, nil
	}
	return parseArpCommand(ctx)
}

// readProcARP 解析 Linux 的 /proc/net/arp。
func readProcARP() ([]arpEntry, error) {
	data, err := os.ReadFile("/proc/net/arp")
	if err != nil {
		return nil, err
	}
	return parseProcARP(data), nil
}

// parseArpCommand 解析 `arp -an` 输出（BSD/macOS 风格）：
// ? (192.168.1.1) at aa:bb:cc:dd:ee:ff on eth0
func parseArpCommand(parent context.Context) ([]arpEntry, error) {
	ctx, cancel := context.WithTimeout(parent, arpCommandTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, "arp", "-an").Output()
	if err != nil {
		if parent.Err() != nil {
			return nil, parent.Err()
		}
		return nil, fmt.Errorf("%w（/proc/net/arp 与 arp 命令均不可用）: %v", ErrARP, err)
	}
	re := regexp.MustCompile(`\((\d+\.\d+\.\d+\.\d+)\)\s+at\s+([0-9a-fA-F]{1,2}(?::[0-9a-fA-F]{1,2}){5})`)
	var entries []arpEntry
	for _, line := range strings.Split(string(out), "\n") {
		m := re.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		if net.ParseIP(m[1]) == nil {
			continue
		}
		entries = append(entries, arpEntry{ip: m[1], mac: m[2]})
	}
	return entries, nil
}
