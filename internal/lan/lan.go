// Package lan 提供局域网设备发现能力。
//
// 原理：向子网内各 IPv4 地址并发发送单个 UDP 探测包，促使操作系统内核
// 发起 ARP 解析（无需目标端口有监听者，也无需 root / 原始套接字权限），
// 稍候片刻再读取系统 ARP 表，即可得到「IP + MAC」的在线设备列表。
package lan

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"wol/internal/model"
)

// Host 是扫描发现的局域网主机。
type Host struct {
	IP       string `json:"ip"`
	MAC      string `json:"mac"`
	Hostname string `json:"hostname,omitempty"`
}

// ErrARP 标识读取系统 ARP 表失败（服务端环境问题，非用户网段参数错误）。
var ErrARP = errors.New("read system ARP table")

// ErrBusy 表示当前并发扫描任务已达上限。
var ErrBusy = errors.New("扫描任务繁忙，请稍后再试")

// maxScanHosts 限制单次扫描的主机地址总数，防止误扫超大网段（如 0.0.0.0/0）。
const maxScanHosts = 4096

// maxConcurrentScans 限制同时进行的扫描请求数，防止并发扫描耗尽 fd/内存。
const maxConcurrentScans = 2

var scanSem = make(chan struct{}, maxConcurrentScans)

// lookupAddr / 超时参数抽成变量便于测试替换与缩短耗时。
var (
	lookupAddr            = net.DefaultResolver.LookupAddr
	hostnameLookupTimeout = 800 * time.Millisecond
	hostnameStageTimeout  = 2 * time.Second
	// arpCommandTimeout 限制外部 arp 命令的执行时长，避免子进程挂起拖垮扫描。
	arpCommandTimeout = 3 * time.Second
)

// DefaultCIDRs 自动检测本机所有非回环 IPv4 地址所在的 /24 网段。
func DefaultCIDRs() ([]string, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, fmt.Errorf("获取本机网络地址失败: %w", err)
	}
	seen := map[string]bool{}
	var out []string
	for _, addr := range addrs {
		ipnet, ok := addr.(*net.IPNet)
		if !ok {
			continue
		}
		ip := ipnet.IP.To4()
		if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
			continue
		}
		cidr := fmt.Sprintf("%d.%d.%d.%d/24", ip[0], ip[1], ip[2], 0)
		if !seen[cidr] {
			seen[cidr] = true
			out = append(out, cidr)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("未检测到本机局域网 IPv4 地址，请手动指定网段（如 192.168.1.0/24）")
	}
	return out, nil
}

// Scan 扫描给定网段（如 192.168.1.0/24），返回发现的 IP+MAC 列表。
// 全流程响应 ctx 取消（客户端断开或服务关闭时及时退出）。
// 结果按 IP 升序排列，同一 MAC 只保留一个条目，全零/组播/广播 MAC 已过滤。
func Scan(ctx context.Context, cidrs []string) ([]Host, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	select {
	case scanSem <- struct{}{}:
		defer func() { <-scanSem }()
	default:
		return nil, ErrBusy
	}

	var targets []net.IP
	for _, c := range cidrs {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		_, ipnet, err := net.ParseCIDR(c)
		if err != nil {
			return nil, fmt.Errorf("无效网段 %q（示例：192.168.1.0/24）", c)
		}
		if ipnet.IP.To4() == nil {
			return nil, fmt.Errorf("仅支持 IPv4 网段：%s", c)
		}
		// 先做纯算术预检，绝不在超限网段上分配主机切片，避免 OOM。
		count := hostCount(ipnet)
		if count > maxScanHosts || uint64(len(targets))+count > maxScanHosts {
			return nil, fmt.Errorf("网段 %s 包含 %d 个主机地址，超过单次上限 %d，请缩小范围", c, count, maxScanHosts)
		}
		targets = append(targets, hostIPs(ipnet)...)
	}
	if len(targets) == 0 {
		return nil, errors.New("网段内没有可扫描的主机地址")
	}

	probeAll(ctx, targets)
	// 等待 ARP 应答在内核中汇聚完成。
	select {
	case <-time.After(600 * time.Millisecond):
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	entries, err := readARP(ctx)
	if err != nil {
		return nil, err
	}

	allowed := make(map[string]bool, len(targets))
	for _, ip := range targets {
		allowed[ip.String()] = true
	}

	seenMAC := map[string]bool{}
	var out []Host
	for _, e := range entries {
		if !allowed[e.ip] {
			continue
		}
		mac := model.NormalizeMAC(e.mac)
		if !model.ValidMAC(mac) || isBroadcastOrMulticastMAC(mac) {
			continue
		}
		if seenMAC[mac] {
			continue
		}
		seenMAC[mac] = true
		out = append(out, Host{IP: e.ip, MAC: mac})
	}

	resolveHostnames(ctx, out)
	sort.Slice(out, func(i, j int) bool { return ipLess(out[i].IP, out[j].IP) })
	return out, nil
}

// hostCount 纯算术计算网段可用主机数，不分配切片。
// /31 按 RFC 3021 两个地址都可用，/32 为单个地址。
func hostCount(ipnet *net.IPNet) uint64 {
	ones, _ := ipnet.Mask.Size()
	switch ones {
	case 32:
		return 1
	case 31:
		return 2
	default:
		return (uint64(1) << (32 - ones)) - 2
	}
}

// hostIPs 枚举网段内所有可用主机地址（/31 包含两个地址，/32 为单个地址）。
func hostIPs(ipnet *net.IPNet) []net.IP {
	base := ipnet.IP.To4()
	ones, _ := ipnet.Mask.Size()
	network := uint64(binary.BigEndian.Uint32(base))

	var start, end uint64
	switch ones {
	case 32:
		start, end = network, network
	case 31:
		start, end = network, network+1
	default:
		size := uint64(1) << (32 - ones)
		start = network + 1
		end = network + size - 2
	}

	out := make([]net.IP, 0, end-start+1)
	for i := start; i <= end; i++ {
		ip := make(net.IP, 4)
		binary.BigEndian.PutUint32(ip, uint32(i))
		out = append(out, ip)
	}
	return out
}

// probeAll 并发向各 IP 的 UDP 9 端口写入 1 字节，触发内核 ARP 解析。
// 目标端口无需有进程监听；即使包被丢弃，ARP 解析也已经发生。
// 整体探测预算 5s，避免大量不可达路由导致请求悬挂。
func probeAll(parent context.Context, ips []net.IP) {
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()

	sem := make(chan struct{}, 128)
	var wg sync.WaitGroup
	for _, ip := range ips {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		go func(ip net.IP) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			if ctx.Err() != nil {
				return
			}
			conn, err := net.DialTimeout("udp", net.JoinHostPort(ip.String(), "9"), 300*time.Millisecond)
			if err != nil {
				return
			}
			// DialTimeout 只约束建连；对不可达路由（如 VPN 虚拟网段），
			// Write 可能长时间阻塞，必须单独设置写超时。
			_ = conn.SetWriteDeadline(time.Now().Add(300 * time.Millisecond))
			_, _ = conn.Write([]byte{0})
			_ = conn.Close()
		}(ip)
	}
	wg.Wait()
}

// resolveHostnames 并发做反向 DNS 解析。
// 每个查询限时 800ms；整个阶段最多等待 2s，超时后未完成的主机名留空——
// 局域网内多数设备没有 PTR 记录，DNS 服务器慢响应不应拖慢整体扫描。
//
// 每个 goroutine 只写入独立的 names 切片（互斥锁保护），不直接触碰 hosts；
// 阶段等待（或超时）结束后由主 goroutine 一次性把 names 拷贝进 hosts，
// 因此即使个别解析在超时后才返回，也不会与 Scan 后续的排序/序列化产生数据竞争。
func resolveHostnames(ctx context.Context, hosts []Host) {
	if len(hosts) == 0 {
		return
	}
	ips := make([]string, len(hosts))
	for i := range hosts {
		ips[i] = hosts[i].IP
	}
	// 在启动 goroutine 前捕获函数值与超时参数，保证测试替换包级变量时不存在数据竞争。
	lookup := lookupAddr
	lookupTimeout := hostnameLookupTimeout
	names := make([]string, len(hosts))
	var mu sync.Mutex
	var wg sync.WaitGroup
	for i := range ips {
		wg.Add(1)
		go func(i int, ip string) {
			defer wg.Done()
			lookupCtx, cancel := context.WithTimeout(ctx, lookupTimeout)
			defer cancel()
			// 使用系统解析器（Windows 上可利用 NetBIOS/DNS 缓存拿到主机名），
			// 即使个别查询不受 ctx 控制拖尾，外层总预算也会保证整体时长。
			resolved, err := lookup(lookupCtx, ip)
			if err != nil || len(resolved) == 0 {
				return
			}
			name := strings.TrimSuffix(strings.TrimSpace(resolved[0]), ".")
			if name == "" {
				return
			}
			mu.Lock()
			names[i] = name
			mu.Unlock()
		}(i, ips[i])
	}

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
		return
	case <-time.After(hostnameStageTimeout):
		// 放弃等待，已解析到的保留，未完成的主机名留空。
	}
	mu.Lock()
	for i, name := range names {
		hosts[i].Hostname = name
	}
	mu.Unlock()
}

// isBroadcastOrMulticastMAC 判断是否为广播/组播 MAC（首字节最低位为 1）。
func isBroadcastOrMulticastMAC(mac string) bool {
	if len(mac) < 2 {
		return true
	}
	first, err := strconv.ParseUint(mac[0:2], 16, 8)
	if err != nil {
		return true
	}
	return first&0x01 == 0x01
}

// ipLess 按 IPv4 数值比较两个点分十进制地址。
func ipLess(a, b string) bool {
	ia, ib := net.ParseIP(a).To4(), net.ParseIP(b).To4()
	if ia == nil || ib == nil {
		return a < b
	}
	return binary.BigEndian.Uint32(ia) < binary.BigEndian.Uint32(ib)
}
