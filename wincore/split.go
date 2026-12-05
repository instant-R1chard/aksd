/*
 * split.go - 加速隧道分流：哪些目标该走节点，哪些该本地直连
 *
 * 背景（2026-11-04 韩服商店实测）：
 *   Windows 端 TUN 是全机接管，而节点是「通用出口」——任意外网目标都转发，
 *   但一律绕到首尔出口。实测同一台机器：
 *     www.baidu.com   直连 60ms / 走隧道 5768ms
 *     国内 DNS、微信、系统更新同理
 *   于是"加速一开整机卡死"，用户感受就是"接管了全部流量导致阻塞"。
 *
 *   原端没有这个问题：它按 process_name 只把游戏进程的流量捞进隧道，再靠
 *   subagent 的 setrouteserver IP 表决定单条连接走隧道还是直连。我们没有
 *   进程识别能力，所以在「目标」维度做等价判断：大陆/内网直连，境外走节点。
 *
 * 这条规则对加速语义也是对的：加速器只该加速跨境流量。
 */
package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

var (
	socksDirectN atomic.Uint64 // 命中直连的连接数（status 里可观测）
	socksTunnelN atomic.Uint64 // 走节点的连接数
)

/*
directControl：直连套接字的出口绑定（平台相关，见 egress_windows.go / egress_other.go）。

为什么必须有：Windows 端 TUN 会下发 0.0.0.0/0 -> 198.18.0.1（metric 1），此后的
**每一次**按路由表拨号都会回到 wintun —— 包括 akd 自己"为了不绕韩国"而发起的
境内直连。于是 dialDirect(baidu) 的包进 TUN → 再判直连 → 再拨 → 死循环。

2026-11-04 01:32 的实测日志就是这个形态：198.18.0.1 -> 198.18.0.255:137
（NetBIOS 广播）被反复重新拨号，一秒几百条、源端口一路递增，整机网络当场瘫。

钉住出口网卡后，直连包的出接口仍走原物理网卡，不会再回头。
*/
var directControl func(network, address string, c syscall.RawConn) error

/*
tunDestPrefix：wintun 用掉的 198.18.0.0/15（RFC 2544 基准测试网段，内网/公网都不会用到）。

	发往这里的连接一律不能在"直连出口"上拨——那是我们自己网卡的地址空间，放出去
	只会被默认路由再送回 TUN，形成自我放大的回环。
*/
var tunDestPrefix = netip.MustParsePrefix("198.18.0.0/15")

// errTunDest：目标落在 TUN 自己的地址空间（或广播地址），必须丢弃。
var errTunDest = errors.New("目标在 TUN 网段/广播地址内，丢弃以免回环")

// isTunDest：这条目标是否必须直接丢弃（而不是"直连"）。
func isTunDest(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	if !ip.Is4() {
		return false
	}
	// 198.18.0.0/15：我们自己的网卡 + 它的子网广播（198.18.0.255）
	// 255.255.255.255：受限广播，拨出去同样会被送进 TUN
	return tunDestPrefix.Contains(ip) || ip.IsUnspecified() ||
		ip == netip.AddrFrom4([4]byte{255, 255, 255, 255})
}

// dialDirect：本地直连（不经节点），出口钉在原物理网卡上（Windows）。
// 超时比隧道短——直连再慢就没有意义了。
func dialDirect(target string, port int) (net.Conn, error) {
	if ip, err := netip.ParseAddr(target); err == nil && isTunDest(ip) {
		return nil, errTunDest
	}
	d := &net.Dialer{Timeout: 8 * time.Second, Control: directControl}
	return d.Dial("tcp4", net.JoinHostPort(target, strconv.Itoa(port)))
}

/* ------------------------------------------------------------ 目标地址解析 */

type dnsEntry struct {
	ip  netip.Addr
	exp time.Time
}

var (
	dnsMu    sync.Mutex
	dnsCache = map[string]dnsEntry{}
)

const (
	dnsTTL      = 60 * time.Second
	dnsCacheMax = 2048
)

// resolveTargetIP：把 SOCKS 目标解析成 IPv4 地址（带 60s 缓存）。
//
// 为什么要缓存：走 TUN 时目标本来就是 IP（gVisor 已解析），这条路径命中
// 字面量解析、零开销；只有局域网设备直连域名（--socks5-hostname 语义）才
// 真正查 DNS，而每个新连接都查一次会明显拖慢首包。
func resolveTargetIP(target string, port int) (netip.Addr, bool) {
	if ip, err := netip.ParseAddr(target); err == nil {
		return ip, true
	}
	key := target + ":" + strconv.Itoa(port)
	now := time.Now()
	dnsMu.Lock()
	if e, ok := dnsCache[key]; ok && now.Before(e.exp) {
		dnsMu.Unlock()
		return e.ip, true
	}
	dnsMu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", target)
	if err != nil || len(ips) == 0 {
		return netip.Addr{}, false
	}
	ip := ips[0].Unmap()

	dnsMu.Lock()
	if len(dnsCache) >= dnsCacheMax {
		dnsCache = map[string]dnsEntry{} // 简单粗暴但足够：满了两千条就清空重建
	}
	dnsCache[key] = dnsEntry{ip: ip, exp: now.Add(dnsTTL)}
	dnsMu.Unlock()
	return ip, true
}
