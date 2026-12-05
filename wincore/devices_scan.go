/*
 * devices_scan.go - 主动内网发现。
 *
 * 为什么需要这个：`arp -a` / `/proc/net/arp` 读的是**本机 ARP 缓存**，不是扫描结果。
 * 缓存里只有「本机曾经通信过」的邻居 —— 网关（一直在通信）、本机自己，以及少数
 * 被访问过的设备。所以会出现「网关和宿主机扫得到，同一网段的虚拟机扫不到」：
 * 虚拟机只跟网关说话，宿主机从没跟它通过信，宿主机的 ARP 表里自然没有它。
 *
 * 解法就是主动把 ARP 请求打出去：向网段内每个地址发一个 UDP 报文（端口 9），
 * UDP 本身不保证送达，但 L2 发送必须先解析目的 MAC —— 内核一定会先发 ARP 请求，
 * 在线的设备就会应答，ARP 表随即多出条目。之后照常读表即可。
 *
 * 另外在路由器上补一条更省事的路：dnsmasq 的 DHCP 租约表本来就把所有拿过地址的
 * 设备（含虚拟机、手机、主机）记得清清楚楚，直接读文件比扫全网段还准。
 */
package main

import (
	"log"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// 网段主机数上限：再大就不扫了（/22 有 1022 个，够覆盖家用场景；
	// Docker/WSL 那种 /16 扫一遍要几分钟，对设备列表毫无价值）
	maxSweepHosts = 1022
	// 触发 ARP 的并发度：太高会被 Windows 的 ARP 队列拖慢，太低又慢
	sweepParallel = 64
	// 两次主动扫描的最小间隔：设备列表被前端反复轮询，不能每次都全网段打一遍
	scanInterval = 30 * time.Second
	// ARP 应答回来的等待时间（发完包到读表之间）
	arpSettle = 220 * time.Millisecond
)

type localNet struct {
	iface string
	ip    net.IP
	mac   string
	net   *net.IPNet
}

var (
	scanMu      sync.Mutex
	lastScanAt  time.Time
	scanRunning bool
)

// localIPv4Nets：本机所有可用的 IPv4 网段（含 VMware/VirtualBox 的虚拟网卡 ——
// NAT 模式下的虚拟机就躲在那些网段里，正是要能看见的对象）。
func localIPv4Nets() []localNet {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []localNet
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip4 := ipn.IP.To4()
			if ip4 == nil || ip4.IsLoopback() || ip4.IsLinkLocalUnicast() {
				continue
			}
			ones, bits := ipn.Mask.Size()
			if bits != 32 || ones >= 31 {
				continue
			}
			out = append(out, localNet{iface: ifc.Name, ip: ip4, mac: normalizeMac(ifc.HardwareAddr.String()), net: ipn})
		}
	}
	return out
}

// sweepNet：把整个网段的 ARP 请求打出去，返回本次探测的地址数。
func sweepNet(n localNet) int {
	ones, bits := n.net.Mask.Size()
	if bits != 32 || ones > 30 {
		return 0
	}
	hostBits := 32 - ones
	if hostBits > 10 || (1<<hostBits) > maxSweepHosts+2 {
		return 0 // 网段太大，跳过（日志里提一句就够，不刷屏）
	}
	base := n.net.IP.Mask(n.net.Mask).To4()
	if base == nil {
		return 0
	}
	total := 1 << hostBits
	if total < 2 {
		return 0
	}
	// 掐掉网络地址与广播地址
	start := uint32(base[0])<<24 | uint32(base[1])<<16 | uint32(base[2])<<8 | uint32(base[3])
	self := uint32(n.ip[0])<<24 | uint32(n.ip[1])<<16 | uint32(n.ip[2])<<8 | uint32(n.ip[3])

	sem := make(chan struct{}, sweepParallel)
	var wg sync.WaitGroup
	count := 0
	for i := 1; i < total-1; i++ {
		addr := start + uint32(i)
		if addr == self {
			continue // 自己不用探
		}
		ip := net.IPv4(byte(addr>>24), byte(addr>>16), byte(addr>>8), byte(addr)).String()
		count++
		wg.Add(1)
		sem <- struct{}{}
		go func(dst string) {
			defer wg.Done()
			defer func() { <-sem }()
			conn, err := net.DialTimeout("udp4", net.JoinHostPort(dst, "9"), 300*time.Millisecond)
			if err != nil {
				return
			}
			// 真正把包推出去才会触发 ARP 解析；一个字节足够。
			conn.Write([]byte{0})
			conn.Close()
		}(ip)
	}
	wg.Wait()
	return count
}

// readDHCPLeases：读 dnsmasq 租约表（OpenWrt `/tmp/dhcp.leases`、
// 通用发行版 `/var/lib/misc/dnsmasq.leases`）。
// 行格式：<过期时间> <MAC> <IP> <主机名> <clientid>
// 这是路由器上最完整的设备来源：只要设备拿过 DHCP，就一定在这里。
func readDHCPLeases() [][3]string {
	var out [][3]string
	for _, p := range []string{"/tmp/dhcp.leases", "/var/lib/misc/dnsmasq.leases", "/var/dhcp.leases"} {
		text, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(text), "\n") {
			f := strings.Fields(line)
			if len(f) < 4 {
				continue
			}
			mac := normalizeMac(f[1])
			if mac == "" || net.ParseIP(f[2]) == nil {
				continue
			}
			host := f[3]
			if host == "*" {
				host = ""
			}
			out = append(out, [3]string{f[2], mac, host})
		}
	}
	return out
}

// devicesScanOnce：扫一遍（租约 + 本机网卡 + 主动 ARP），把结果并进设备表。
func devicesScanOnce() {
	// 0) 本机网卡本身：ARP 表永远不含自己，但加速的目标设备恰恰可能是本机
	//    （在虚拟机里跑本程序、要加速虚拟机自身流量时就是这样）。
	//    漏掉它，用户在设备列表里根本选不到"自己"。
	localN := localIPv4Nets()
	host, _ := os.Hostname()
	for _, n := range localN {
		if n.mac == "" {
			continue
		}
		deviceUpsert(n.ip.String(), n.mac, host, "")
	}

	// 1) DHCP 租约（路由器上一步到位，包含从没跟本机通信过的设备）
	leases := readDHCPLeases()
	for _, l := range leases {
		deviceUpsert(l[0], l[1], l[2], "")
	}

	// 2) 主动把 ARP 打出去，再读表
	probed := 0
	for _, n := range localN {
		probed += sweepNet(n)
	}
	if probed > 0 {
		time.Sleep(arpSettle)
	}
	devicesRefresh()

	if probed > 0 || len(leases) > 0 {
		log.Printf("[scan] 内网扫描完成：本机网卡 %d、探测 %d 个地址（%d 个网段）、租约 %d 条，设备表 %d 台",
			len(localN), probed, len(localN), len(leases), len(deviceList()))
	}
}

// isLocalIP：该地址是否属于本机某块网卡
func isLocalIP(ip string) bool {
	p := net.ParseIP(ip)
	if p == nil {
		return false
	}
	for _, n := range localIPv4Nets() {
		if n.ip.Equal(p) {
			return true
		}
	}
	return p.IsLoopback()
}

// devicesScanAsync：节流后的后台扫描。force=true 时忽略节流（用户点「刷新」）。
func devicesScanAsync(force bool) {
	scanMu.Lock()
	if scanRunning {
		scanMu.Unlock()
		return
	}
	if !force && time.Since(lastScanAt) < scanInterval {
		scanMu.Unlock()
		return
	}
	scanRunning = true
	lastScanAt = time.Now()
	scanMu.Unlock()

	go func() {
		defer func() {
			scanMu.Lock()
			scanRunning = false
			scanMu.Unlock()
		}()
		devicesScanOnce()
	}()
}

// devicesScanSync：首次调用时同步等一轮（最多 wait），保证前端第一次打开设备弹窗
// 就能看到完整列表，而不是先看到两台、几秒后突然多出一堆。
func devicesScanSync(wait time.Duration) {
	scanMu.Lock()
	done := !lastScanAt.IsZero()
	scanMu.Unlock()
	if done {
		return
	}
	scanMu.Lock()
	scanRunning = true
	lastScanAt = time.Now()
	scanMu.Unlock()

	fin := make(chan struct{})
	go func() {
		devicesScanOnce()
		scanMu.Lock()
		scanRunning = false
		scanMu.Unlock()
		close(fin)
	}()
	select {
	case <-fin:
	case <-time.After(wait):
		// 后台继续跑，接口先返回
	}
}

// 设备列表里标注虚拟化平台，便于用户认出"这台是我的虚拟机"
var virtualOUI = map[string]string{
	"00:0c:29": "VMware", "00:50:56": "VMware", "00:05:69": "VMware", "00:1c:14": "VMware",
	"00:15:5d": "Hyper-V", "08:00:27": "VirtualBox", "52:54:00": "QEMU/KVM",
	"00:1c:42": "Parallels", "00:16:3e": "Xen", "00:03:ff": "Microsoft (虚拟机)",
}

// virtualVendor：MAC 属于虚拟化平台时返回平台名（否则空串）
func virtualVendor(mac string) string {
	if len(mac) < 17 {
		return ""
	}
	return virtualOUI[strings.ToLower(mac[:8])]
}

// subnetOf：某 IP 落在本机哪个网段（供状态页/排障显示）
func subnetOf(ip string) string {
	p := net.ParseIP(ip)
	if p == nil {
		return ""
	}
	for _, n := range localIPv4Nets() {
		if n.net.Contains(p) {
			ones, _ := n.net.Mask.Size()
			return n.iface + " " + n.net.IP.String() + "/" + strconv.Itoa(ones)
		}
	}
	return ""
}
