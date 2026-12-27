//go:build windows

package lan

import (
	"context"
	"fmt"
	"os/exec"
	"regexp"
	"strings"
)

// readARP 通过解析 `arp -a` 输出读取 Windows ARP 表。
// 数据行格式：192.168.1.1          aa-bb-cc-dd-ee-ff     动态
// 中文系统的类型列为 GBK 编码可能乱码，但 IP/MAC 为 ASCII 不受影响。
func readARP(parent context.Context) ([]arpEntry, error) {
	if err := parent.Err(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(parent, arpCommandTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, "arp", "-a").Output()
	if err != nil {
		if parent.Err() != nil {
			return nil, parent.Err()
		}
		return nil, fmt.Errorf("%w（执行 arp -a 失败）: %v", ErrARP, err)
	}
	re := regexp.MustCompile(
		`^\s*(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{2}(?:[-:][0-9a-fA-F]{2}){5})(?:\s+\S+)?\s*$`)
	var entries []arpEntry
	for _, line := range strings.Split(string(out), "\n") {
		m := re.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		entries = append(entries, arpEntry{ip: m[1], mac: m[2]})
	}
	return entries, nil
}
