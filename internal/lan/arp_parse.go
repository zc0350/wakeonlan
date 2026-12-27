package lan

import (
	"net"
	"strconv"
	"strings"
)

// arpEntry 是 ARP 表中的一条记录。
type arpEntry struct {
	ip  string
	mac string
}

// parseProcARP 解析 Linux /proc/net/arp 内容。
// 表项 Flags 是位掩码：0x2（ATF_COM）表示已解析到 MAC，必须置位；
// 0x0 未完成需过滤，0x6 等静态项（0x2|0x4）也应保留。
func parseProcARP(data []byte) []arpEntry {
	var out []arpEntry
	for i, line := range strings.Split(string(data), "\n") {
		if i == 0 { // 首行为表头
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		ip, flagsRaw, mac := fields[0], fields[2], fields[3]
		flagsRaw = strings.TrimPrefix(strings.ToLower(flagsRaw), "0x")
		flags, err := strconv.ParseUint(flagsRaw, 16, 32)
		if err != nil || flags&0x2 == 0 {
			continue
		}
		if net.ParseIP(ip) == nil || net.ParseIP(ip).To4() == nil {
			continue
		}
		if _, err := net.ParseMAC(mac); err != nil {
			continue
		}
		out = append(out, arpEntry{ip: ip, mac: mac})
	}
	return out
}
