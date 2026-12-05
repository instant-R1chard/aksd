/*
 * chnroute.go - 中国大陆 IPv4 网段判定（TUN 模式下的分流依据）
 *
 * 为什么需要它：
 *   Windows 端 TUN 是「全机接管」——不像 OpenWrt 端有 nft 按 ip saddr 只捞
 *   绑定设备的流量，也不像原端客户端能按 process_name 只捞游戏进程。于是
 *   浏览器、微信、系统更新、国内视频……全都进了隧道。
 *
 *   实测（2026-11-04，韩国 5821 节点）：节点是通用出口，任意外网目标都能
 *   转发，但一律绕到首尔出口——www.baidu.com 走隧道 5.7s，直连 60ms。
 *   全机流量都这么绕就是「加速一开、整机变卡」的直接原因。
 *
 * 策略：目标在大陆网段 → 本地直连；其余（境外游戏 / 商店 / 社交）→ 走节点。
 *   这正是加速器的语义：只加速跨境流量，国内流量不该被绕出国。
 *
 * 数据：assets/chnroute.txt（ispip.clang.cn/all_cn.txt，IPv4 CIDR，2026-11）。
 *   解析成 [start,end] 区间后合并、排序、二分——4300 条前缀也能在 O(log n)
 *   内判定，单次 < 200ns，不会成为每条新连接的瓶颈。
 */
package main

import (
	_ "embed"
	"math/bits"
	"net/netip"
	"sort"
	"strings"
	"sync"
)

//go:embed assets/chnroute.txt
var chnRouteRaw string

type ipRange struct {
	start uint32
	end   uint32
}

var (
	chnOnce   sync.Once
	chnRanges []ipRange
)

// ipv4ToU32：大端拼成 uint32（区间比较用）
func ipv4ToU32(a [4]byte) uint32 {
	return uint32(a[0])<<24 | uint32(a[1])<<16 | uint32(a[2])<<8 | uint32(a[3])
}

// loadChnRanges：解析 CIDR → 区间 → 合并重叠 → 排序（首次调用时执行一次）
func loadChnRanges() []ipRange {
	chnOnce.Do(func() {
		var rs []ipRange
		for _, line := range strings.Split(chnRouteRaw, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			p, err := netip.ParsePrefix(line)
			if err != nil || !p.Addr().Is4() || p.Bits() > 32 {
				continue
			}
			start := ipv4ToU32(p.Masked().Addr().As4())
			// /31 → 2 个地址，/24 → 256；bits==32 时 size=1（1<<0）
			size := uint32(1) << uint(32-p.Bits())
			rs = append(rs, ipRange{start: start, end: start + size - 1})
		}
		if len(rs) == 0 {
			chnRanges = nil
			return
		}
		sort.Slice(rs, func(i, j int) bool { return rs[i].start < rs[j].start })
		// 合并重叠/相邻区间：减少二分深度，也避免数据源里的重复段
		merged := rs[:1]
		for _, r := range rs[1:] {
			last := &merged[len(merged)-1]
			if r.start <= last.end || (last.end != ^uint32(0) && r.start == last.end+1) {
				if r.end > last.end {
					last.end = r.end
				}
				continue
			}
			merged = append(merged, r)
		}
		chnRanges = merged
	})
	return chnRanges
}

// isChinaIP：目标是否落在大陆网段（只判 IPv4；IPv6 一律返回 false → 走隧道）
func isChinaIP(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	ip = ip.Unmap() // 4-in-6 归一成 IPv4；纯 v6 保持不变
	if !ip.Is4() {
		return false
	}
	rs := loadChnRanges()
	if len(rs) == 0 {
		return false
	}
	v := ipv4ToU32(ip.As4())
	i := sort.Search(len(rs), func(k int) bool { return rs[k].end >= v })
	return i < len(rs) && rs[i].start <= v
}

// shouldDirectDial：这条目标连接是否应该「本地直连」而不是走加速节点。
//
// 三条依据：
//  1. 内网 / 回环 / 链路本地 / 组播 —— 永远直连（节点也不该被用来访问内网）；
//  2. 大陆网段 —— 直连（绕韩国一圈只会更慢，实测差 20~90 倍）；
//  3. 其余 —— 走节点（这才是被加速的部分）。
func shouldDirectDial(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	if ip.Is4In6() {
		ip = ip.Unmap()
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() ||
		ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	return isChinaIP(ip)
}

/* ------------------------------------------------ 白名单：要导入隧道的前缀集合 */

/*
 * 为什么需要「补集」而不是继续用默认路由（2026-11-04 03:16 bing 403 之后定案）
 *
 * 两种接管方式的方向相反，失败后果也相反：
 *
 *   黑名单（旧）：抢 0.0.0.0/0，再靠 chnroute 把国内流量判回直连。
 *                 表漏一段 → 那段国内流量被绕出国 → cn.bing.com 落到首尔
 *                 Akamai 边缘，直接 403；同时整机被拖慢。
 *                 失败方向 fail-open：漏一条就出事，且 TUN 一挂整机断网。
 *
 *   白名单（本函数）：不碰默认路由，只把「境外目标段」逐条加明细路由指向 TUN。
 *                 表漏一段 → 那段不加速而已，流量仍走物理网卡。
 *                 失败方向 fail-safe：原端模式五（WintunSocks.exe 用
 *                 CreateIpForwardEntry 逐条加）就是这个结构，所以它 17 次加速
 *                 零次整机断网、也从没出现「浏览器被踢出国」。
 *
 * 数据来源不引入第二份表：直接对 chnroute 求补集，换表时自动跟随，不会漂移。
 * 代价是条数多（数千条），但 netsh 批处理一次进程调用即可下发，实测可接受。
 */

// reservedRanges：永远不该进隧道的保留段（私网、回环、链路本地、组播、TUN 自身）。
// 这些段在 chnroute 里本来也不存在，不排除就会白白占几千条路由。
var reservedPrefixes = []string{
	"0.0.0.0/8",      // 本网络
	"10.0.0.0/8",     // 私网 A
	"100.64.0.0/10",  // CGNAT（运营商级 NAT）
	"127.0.0.0/8",    // 回环
	"169.254.0.0/16", // 链路本地（APIPA）
	"172.16.0.0/12",  // 私网 B
	"192.0.0.0/24",   // IETF 协议分配
	"192.0.2.0/24",   // TEST-NET-1
	"192.88.99.0/24", // 6to4 中继
	"192.168.0.0/16", // 私网 C
	"198.18.0.0/15",  // 我们自己的 wintun 网卡
	"224.0.0.0/4",    // 组播
	"240.0.0.0/4",    // 保留 + 受限广播
}

// u32To4：uint32 → [4]byte（rangeToPrefixes 用）
func u32To4(v uint32) [4]byte {
	return [4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}
}

// rangeToPrefixes：把连续区间 [start,end] 拆成最少量的 CIDR 前缀。
// 规则：每一步取「起点对齐约束」和「剩余大小约束」的交集，得到最大可覆盖块。
func rangeToPrefixes(start, end uint32) []netip.Prefix {
	var out []netip.Prefix
	for {
		// 起点决定了能对齐到多大的块：末尾 0 的个数就是可用的主机位数
		align := 32
		if start != 0 {
			align = bits.TrailingZeros32(start)
		}
		size := uint64(1) << uint(align)
		remain := uint64(end) - uint64(start) + 1
		for size > remain {
			size >>= 1
			align--
		}
		out = append(out, netip.PrefixFrom(netip.AddrFrom4(u32To4(start)), 32-align))
		if uint64(start)+size-1 >= uint64(end) {
			break
		}
		start += uint32(size)
	}
	return out
}

// mergeRanges：区间排序 + 合并（重叠或相邻），供补集计算复用。
func mergeRanges(rs []ipRange) []ipRange {
	if len(rs) == 0 {
		return nil
	}
	sort.Slice(rs, func(i, j int) bool { return rs[i].start < rs[j].start })
	merged := rs[:1]
	for _, r := range rs[1:] {
		last := &merged[len(merged)-1]
		if r.start <= last.end || (last.end != ^uint32(0) && r.start == last.end+1) {
			if r.end > last.end {
				last.end = r.end
			}
			continue
		}
		merged = append(merged, r)
	}
	return merged
}

var (
	tunPrefixOnce sync.Once
	tunPrefixes   []netip.Prefix
)

// tunnelPrefixes：全部 IPv4 减去（chnroute ∪ 保留段），结果已最小化成 CIDR 列表。
// 这就是「应当导入 TUN 的目标集合」，也是白名单模式的全部依据。
func tunnelPrefixes() []netip.Prefix {
	tunPrefixOnce.Do(func() {
		rs := make([]ipRange, 0, len(loadChnRanges())+len(reservedPrefixes))
		rs = append(rs, loadChnRanges()...)
		for _, s := range reservedPrefixes {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				continue
			}
			start := ipv4ToU32(p.Masked().Addr().As4())
			size := uint32(1) << uint(32-p.Bits())
			rs = append(rs, ipRange{start: start, end: start + size - 1})
		}
		rs = mergeRanges(rs)

		var out []netip.Prefix
		cur := uint64(0)
		const last = uint64(0xFFFFFFFF)
		for _, r := range rs {
			if uint64(r.start) > cur {
				out = append(out, rangeToPrefixes(uint32(cur), r.start-1)...)
			}
			if uint64(r.end)+1 > cur {
				cur = uint64(r.end) + 1
			}
			if cur > last {
				break
			}
		}
		if cur <= last {
			out = append(out, rangeToPrefixes(uint32(cur), uint32(last))...)
		}
		tunPrefixes = out
	})
	return tunPrefixes
}
