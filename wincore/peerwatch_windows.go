//go:build windows

/*
 * peerwatch_windows.go - 按进程锚定目标：从系统连接表读游戏「真实在连谁」
 *
 * 为什么需要它（2026-11-04 猛兽派对那一轮）：
 *
 *	猛兽派对的服务端路由表只有 62 条（Steam 商店 1006 条、橡胶强盗 3106 条），
 *	里面全是 Valve/Steam 平台段，**没有游戏自己的服务器**。实测：
 *	    52.192.126.159:443（AWS 东京，游戏后端）→ Ethernet0   ← 没进隧道
 *	    18.138.38.140:443 （AWS 新加坡）        → Ethernet0   ← 没进隧道
 *	    65.8.76.86:443    （CloudFront）        → Ethernet0   ← 没进隧道
 *	    18.136.56.5、52.119.161.9（在表里）     → akd0
 *	于是 check 里 dials=0、游戏延迟一点没变 —— 因为要加速的流量压根没进隧道。
 *
 *	routelearn.go 的 noteTunnelTarget 学不到它：那条路只记录「已经进了隧道」
 *	的目标，进不去的永远学不到，是自锁。DNS 层也救不了：DNS 旁听里只有
 *	store.steampowered.com，游戏自己的域名是 Steam 网络栈解析的，不经过本机
 *	DNS。原端靠 WFP 按进程抓流量，天然没有这个问题；我们没有驱动，就只能
 *	把「进程 → 对端」这一步从系统连接表里读出来，反过来补路由。
 *
 * 数据来源：GetExtendedTcpTable(TCP_TABLE_OWNER_PID_ALL)。每行带 OwningPID，
 * 用 processExeName 换成 exe 名，与 verify 下发的 process_name 白名单比对
 * （proclist.go）。命中就把它连的对端 /24 补进目标集。
 *
 * 为什么只做 TCP：MIB_UDPROW_OWNER_PID 里没有 dwRemoteAddr 字段，UDP 表根本
 * 不记录对端；而且游戏普遍用 sendto 发 UDP（socket 不 connect），内核里就没
 * 有「对端」这个概念。所以 UDP 侧不存在可读的对端，只能靠 TCP 的对端先把
 * 同一片服务器网段拉进隧道，游戏随后的 UDP 才可能落进来。
 *
 * 纯读，不改任何流量；补路由的动作交给 routelearn.go 的收敛协程。
 */

package main

import (
	"net/netip"
	"sort"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	tcpTableOwnerPIDAll = 5   // TCP_TABLE_CLASS::TCP_TABLE_OWNER_PID_ALL
	peerScanMax         = 512 // 单次扫描最多认这么多段，防止表异常时刷爆路由
)

var procGetExtendedTcpTable = windows.NewLazySystemDLL("iphlpapi.dll").
	NewProc("GetExtendedTcpTable")

// mibTCPRowOwnerPID 对应 MIB_TCPROW_OWNER_PID（6×DWORD）。
// 端口字段是「网络字节序塞在 DWORD 低 16 位」，地址字段是 in_addr 原样。
type mibTCPRowOwnerPID struct {
	State      uint32
	LocalAddr  uint32
	LocalPort  uint32
	RemoteAddr uint32
	RemotePort uint32
	OwningPID  uint32
}

// scanGamePeers：枚举 TCP 表，挑出「白名单进程」的远程对端。
func (c *Core) scanGamePeers() peerScan {
	var out peerScan
	if !gameProcKnown() {
		return out // 白名单还没拿到（没 verify 过），任何判定都不成立
	}
	nodeIP := netip.Addr{}
	if a := c.ro().Accel; a.NodeIP != "" {
		nodeIP, _ = netip.ParseAddr(a.NodeIP)
	}

	var size uint32
	procGetExtendedTcpTable.Call(0, uintptr(unsafe.Pointer(&size)), 0,
		afInet, tcpTableOwnerPIDAll, 0)
	if size == 0 {
		size = 256 * 1024
	}

	seen := map[uint32]struct{}{}
	procs := map[string]struct{}{}
	for try := 0; try < 4; try++ {
		buf := make([]byte, size)
		r, _, _ := procGetExtendedTcpTable.Call(
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&size)),
			0, afInet, tcpTableOwnerPIDAll, 0)
		if r != 0 {
			if size == 0 {
				return out
			}
			continue // 期间表变长了，size 被更新，重试
		}
		hdr := unsafe.Pointer(&buf[0])
		n := *(*uint32)(hdr)
		rowSize := unsafe.Sizeof(mibTCPRowOwnerPID{})
		if max := uint32(len(buf) / int(rowSize)); n > max {
			n = max
		}
		nameCache := map[uint32]string{}
		for i := uint32(0); i < n; i++ {
			row := (*mibTCPRowOwnerPID)(unsafe.Add(hdr, 4+uintptr(i)*rowSize))
			if row.RemoteAddr == 0 || row.RemotePort == 0 {
				continue // LISTEN：没有对端
			}
			name, ok := nameCache[row.OwningPID]
			if !ok {
				name = processExeName(row.OwningPID)
				nameCache[row.OwningPID] = name
			}
			if !isGameProc(name) {
				continue
			}
			a := row.RemoteAddr
			ip := netip.AddrFrom4([4]byte{byte(a), byte(a >> 8), byte(a >> 16), byte(a >> 24)})
			if !peerRoutable(ip, nodeIP) {
				continue
			}
			out.Conns++
			procs[name] = struct{}{}
			key := net24Key(ip)
			if key == 0 {
				continue
			}
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
		}
		break
	}

	for k := range seen {
		out.Prefixes = append(out.Prefixes, netip.PrefixFrom(netip.AddrFrom4(u32To4(k)), 24))
	}
	sort.Slice(out.Prefixes, func(i, j int) bool {
		return out.Prefixes[i].Addr().Less(out.Prefixes[j].Addr())
	})
	if len(out.Prefixes) > peerScanMax {
		out.Prefixes = out.Prefixes[:peerScanMax]
	}
	for p := range procs {
		out.Procs = append(out.Procs, p)
	}
	sort.Strings(out.Procs)
	return out
}

// peerRoutable：这个对端值不值得往隧道里拉。
//
// 排除项都不是"保守估计"，每一条都有具体后果：
//   - 节点 IP 本身：把节点路由进隧道 = 中继 socket 自己绕回 TUN，直接死锁；
//   - TUN 自身网段（isTunDest）/ 回环 / 内网 / 链路本地 / 组播 / 未指定：
//     这些本来就不该走节点，拉进去只会把局域网访问搞坏；
//   - 境内 IP（isChinaIP）：加速器只该加速跨境流量。实测同一台机器
//     www.baidu.com 直连 60ms / 走隧道 5768ms，把境内段拉进节点是纯亏，
//     还会与 split.go 的分流反复打架（路由进 TUN、拨号又判直连）。
func peerRoutable(ip netip.Addr, nodeIP netip.Addr) bool {
	if !ip.IsValid() || !ip.Is4() {
		return false
	}
	if nodeIP.IsValid() && ip == nodeIP {
		return false
	}
	if isTunDest(ip) || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	if isChinaIP(ip) {
		return false
	}
	return true
}
