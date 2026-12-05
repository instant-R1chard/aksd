/*
 * dnsroute.go - 「域名解析结果」→「隧道目标集」的判定与增量下发
 *
 * 判定规则只有一条，而且是通用的：**邻域外推**。
 *
 *	游戏下发的 route_table 是该游戏服务端的"采样段"。同一个 CDN 家族（同一个
 *	/16）里，采样点覆盖不到的那些 /24，正是应用实际连的。所以：域名解析出来的
 *	IP，只要它所在的 /16 与"已下发的目标集"有交集，就认为它属于同一个服务端
 *	家族，收进目标集。
 *
 *	Steam 商店就是这么破的：表里 23.45.x 有采样段，store 解析到 23.45.138.131，
 *	同 /16 → 收下 23.45.138.0/24 → connect 时路由已经在。
 *
 * 为什么不做域名后缀白名单：
 *
 *	加速器不是 Steam 专用工具。写死 steampowered.com 只是把"特判"从 IP 层搬
 *	到域名层，换一个游戏照样漏。邻域外推用的是"这张表本来就在描述这个游戏的
 *	服务端"这一事实，对任何游戏都成立，不需要知道游戏叫什么。
 *
 * 三道安全阀：
 *
 *	1) 只收境外：isChinaIP / 保留段 / TUN 网段一律跳过——邻域外推的 /16 可能
 *	   横跨国内外（比如某 CDN 的 /16 里既有境外边缘也有国内边缘）。
 *	2) 只在"表已下发"时工作：routeCur 为空表示当前没进白名单模式（Linux 走
 *	   nft 按设备抓），此时什么都不做。
 *	3) 总量上限 dnsLearnMax：一个域名被投毒或应用疯狂轮询不同 CDN 时，不能
 *	   让目标集无限膨胀，把整机流量慢慢拖进隧道。
 */
package main

import (
	"log"
	"net/netip"
	"sort"
	"sync"
	"time"
)

const (
	// DNS 层最多额外补进多少个 /24：512 段 ≈ 13 万个地址，够覆盖多个 CDN 家族，
	// 又不至于把"按游戏收敛"变成"整机接管"。
	dnsLearnMax = 512
	// 域名记录保留多久（只用于诊断与去重，不影响路由）
	dnsHostTTL = 30 * time.Minute
	dnsHostMax = 1024
)

type dnsHostEntry struct {
	ips    []string
	at     time.Time
	routed bool // 是否已经为这个域名加过路由（日志节流用，每个域名只打一次）
}

var (
	dnsHostMu sync.Mutex
	dnsHosts  = map[string]*dnsHostEntry{}
	dnsAddedN int // 由 DNS 层补进来的 /24 计数（含历史，用于上限）
)

/*
noteDomainResolved：一条 DNS 应答旁听完之后的落点。返回本次新增的段数。

调用方（dnsProxy）会在把应答交还给应用**之前**调用它，所以这里的下发是
同步的：路由先进内核，应用才拿到 IP。
*/
func (c *Core) noteDomainResolved(host string, ips []netip.Addr) int {
	cur, _, _ := c.routeSet()
	if len(cur) == 0 {
		return 0 // 不在白名单模式（Linux 设备级 / full 模式），不参与
	}
	curRanges := make([]ipRange, 0, len(cur))
	for _, p := range cur {
		if r, ok := prefixToRange(p); ok {
			curRanges = append(curRanges, r)
		}
	}
	if len(curRanges) == 0 {
		return 0
	}

	/* 平台伴随（launcher.go）：这个游戏如果是 steam:// 拉起的，Steam 平台
	   自己的域名（商店/社区/下载）不走"邻域外推"——它们的 CDN 和游戏服务器
	   通常完全不在一个 /16，靠邻域永远盖不到。这里按后缀直接放行。 */
	platformSuffix, _ := c.platformSuffixes()
	isPlatform := hostMatchesSuffix(host, platformSuffix)

	var add []netip.Prefix
	seen := map[uint32]bool{}
	for _, ip := range ips {
		ip = ip.Unmap()
		if !ip.Is4() || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
			ip.IsMulticast() || ip.IsUnspecified() {
			continue
		}
		if isTunDest(ip) || prefixesCover(cur, ip) {
			continue
		}
		key := net24Key(ip)
		if key == 0 || seen[key] {
			continue
		}
		/* 闸门：要么与已下发目标同 /16（邻域外推），要么命中本次加速平台的
		   域名（平台伴随）。两者都不沾就是"其它网站"，拉进隧道等于整机绕出国。 */
		if !isPlatform && !sameFamily(curRanges, ip) {
			continue
		}
		// 只收境外：/16 可能横跨国内外，国内边缘必须留给直连
		if isChinaIP(ip) {
			continue
		}
		seen[key] = true
		add = append(add, netip.PrefixFrom(netip.AddrFrom4(u32To4(key)), 24))
	}

	recordDomain(host, ips, len(add) > 0)
	if len(add) == 0 {
		return 0
	}

	/* 上限只统计"DNS 层补进来的"增量，不把游戏表本身的段算进去：
	   表有 1000 段是原端的事，我们的扩张必须可数、可停。 */
	dnsHostMu.Lock()
	room := dnsLearnMax - dnsAddedN
	dnsHostMu.Unlock()
	if room <= 0 {
		return 0
	}
	if len(add) > room {
		add = add[:room]
	}

	n := c.addRoutes(add)
	if n > 0 {
		rememberLearned(host, add)
		dnsHostMu.Lock()
		dnsAddedN += n
		total := dnsAddedN
		dnsHostMu.Unlock()
		log.Printf("[dns] %s → 补进隧道 %d 段（本次解析 %d 个 IP，DNS 层累计补 %d 段）",
			host, n, len(ips), total)
	}
	return n
}

// sameFamily：ip 是否与已下发目标集共享 /16。
func sameFamily(cur []ipRange, ip netip.Addr) bool {
	s := ipv4ToU32(ip.As4())
	lo := s & 0xFFFF0000
	hi := lo | 0x0000FFFF
	for _, r := range cur {
		if r.start <= hi && r.end >= lo {
			return true
		}
	}
	return false
}

// addRoutes：把 add 并进当前目标集并立即下发。返回新增段数。
//
// 与收敛协程共用 routeApplyMu：收敛会一次性替换整张表，这里做增量并集，
// 两者交错会让 winTunPushed 与 routeCur 对不上（表现为每隔 30 秒路由抖一次）。
func (c *Core) addRoutes(add []netip.Prefix) int {
	if len(add) == 0 {
		return 0
	}
	c.routeApplyMu.Lock()
	defer c.routeApplyMu.Unlock()

	cur, src, note := c.routeSet()
	next := unionPrefixes(cur, add)
	if len(next) <= len(cur) {
		return 0
	}
	c.routeMu.Lock()
	prune := c.routePrune
	c.routeMu.Unlock()
	if prune == nil {
		return 0 // 当前平台没有按条增删能力（Linux 走 nft）
	}
	prune(next)
	c.setRouteSet(next, src, note)
	return len(next) - len(cur)
}

// rememberLearned：把新收的段写进运行期学习集，这样收敛（routelearn.go）
// 不会把它们当成"兜底带进来的垃圾"撤掉，停止加速时也会一并落盘。
func rememberLearned(host string, add []netip.Prefix) {
	learnMu.Lock()
	if learnHits == nil {
		learnHits = make(map[uint32]int, 256)
	}
	for _, p := range add {
		learnHits[ipv4ToU32(p.Masked().Addr().As4())]++
	}
	learnMu.Unlock()
}

func recordDomain(host string, ips []netip.Addr, routed bool) {
	if host == "" {
		return
	}
	strs := make([]string, 0, len(ips))
	for _, ip := range ips {
		strs = append(strs, ip.String())
	}
	dnsHostMu.Lock()
	defer dnsHostMu.Unlock()
	if dnsHosts == nil {
		dnsHosts = map[string]*dnsHostEntry{}
	}
	e, ok := dnsHosts[host]
	if !ok {
		if len(dnsHosts) >= dnsHostMax {
			// 简单粗暴：满了整体清空重建。这里只服务诊断，没有正确性要求。
			dnsHosts = map[string]*dnsHostEntry{}
		}
		e = &dnsHostEntry{}
		dnsHosts[host] = e
	}
	e.ips = strs
	e.at = time.Now()
	if routed {
		e.routed = true
	}
}

// dnsLearnStatus：给 /api/status 的 DNS 层摘要。
func dnsLearnStatus() map[string]any {
	dnsHostMu.Lock()
	defer dnsHostMu.Unlock()
	cut := time.Now().Add(-dnsHostTTL)
	routed := 0
	type row struct {
		Host   string   `json:"host"`
		IPs    []string `json:"ips"`
		Routed bool     `json:"routed"`
		AgeS   int64    `json:"age_s"`
	}
	rows := make([]row, 0, 16)
	for h, e := range dnsHosts {
		if e.at.Before(cut) {
			delete(dnsHosts, h)
			continue
		}
		if e.routed {
			routed++
		}
		rows = append(rows, row{Host: h, IPs: e.ips, Routed: e.routed,
			AgeS: int64(time.Since(e.at).Seconds())})
	}
	/* 最近解析的 16 个域名。这一项是给"游戏连的服务器到底叫什么"用的：
	   如果开了加速、进了对局，这里却看不到任何游戏相关域名，说明游戏根本没走
	   系统 DNS（很多游戏用内置 DoH 或直接拿 IP），那就只能靠 TUN 那边的
	   udp_relay.dests 反推。 */
	sort.Slice(rows, func(i, j int) bool { return rows[i].AgeS < rows[j].AgeS })
	if len(rows) > 16 {
		rows = rows[:16]
	}
	return map[string]any{
		"domains": len(dnsHosts),
		"routed":  routed,
		"added":   dnsAddedN,
		"cap":     dnsLearnMax,
		"recent":  rows,
	}
}
