/*
 * peerwatch.go - 「按进程锚定目标」的跨平台部分
 *
 * 背景见 peerwatch_windows.go 文件头：游戏服务端路由表可能压根没有游戏自己
 * 的服务器（猛兽派对 62 条全是 Steam 平台段），而运行期学习只学「已经进了
 * 隧道」的目标，是自锁。Windows 侧从系统 TCP 表读「白名单进程在连谁」，
 * 这里负责把它接进收敛循环，并把结果记进学习集。
 *
 * 为什么补的是 /24 而不是 /32 或 /16：
 *
 *	/32：游戏换一台服务器（同一片机房的下一个 IP）就立刻失效；
 *	/16：AWS 一个 /16 是整个 region，会把大量无关服务一起拖进节点；
 *	/24：与 routelearn.go 里 CDN 边缘池的判断一致，一个 /24 通常就是一个
 *	     服务的一小片地址池，换机器也还在里面。
 */
package main

import (
	"log"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const peerWatchTick = 3 * time.Second

// peerScan：一次扫描的结论（Windows 侧填充，其它平台为空）。
type peerScan struct {
	Prefixes []netip.Prefix // 对端所在 /24（已去重排序）
	Procs    []string       // 命中的进程名（去重，便于在状态里看清是谁带来的）
	Conns    int            // 观察到的游戏进程远程连接条数
}

var (
	peerGen   int64 // 会话代号：停加速/换游戏后旧协程自行退出
	peerMu    sync.Mutex
	peerAdded int64 // 累计补进目标集的段数
	peerScans int64 // 累计扫描次数
	peerLast  []netip.Prefix
	peerProcs []string
	peerConns int
)

/*
startPeerWatch：加速期间按进程持续发现目标。

节奏 3 秒是刻意的：游戏进对局的那一刻就要能用上补出来的路由，等 45 秒的
收敛热身期就太晚了（那时候人已经在被打了）。这里做完立刻 addRoutes，
不等收敛循环。

注意不要跟 startRouteDrain 抢 learnGen —— 那个代号是收敛协程自己的，
这里另用一个 peerGen。
*/
func (c *Core) startPeerWatch(gameID int64) {
	gen := atomic.AddInt64(&peerGen, 1)
	go func() {
		for {
			time.Sleep(peerWatchTick)
			if atomic.LoadInt64(&peerGen) != gen {
				return
			}
			st := c.ro()
			if !st.Accel.Running || st.Accel.GameID != gameID {
				return
			}
			sc := c.scanGamePeers()
			atomic.AddInt64(&peerScans, 1)
			peerMu.Lock()
			peerLast, peerProcs, peerConns = sc.Prefixes, sc.Procs, sc.Conns
			peerMu.Unlock()
			if len(sc.Prefixes) == 0 {
				continue
			}
			cur, _, _ := c.routeSet()
			add := prefixesNotCovered(cur, sc.Prefixes)
			if len(add) == 0 {
				continue
			}
			/* 先记进学习集，再下发：顺序反了的话，下一次收敛会把这些段当成
			   "表外兜底带进来的垃圾"撤掉（见 routelearn.go 收敛段）。 */
			rememberLearned("peerwatch", add)
			n := c.addRoutes(add)
			if n <= 0 {
				continue
			}
			atomic.AddInt64(&peerAdded, int64(len(add)))
			log.Printf("[peer] 按进程补充 %d 段目标（%s 在连）：%s%s",
				len(add), strings.Join(sc.Procs, ","), samplePrefixes(add, 6), moreHint(len(add), 6))
		}
	}()
}

// stopPeerWatch：停掉发现协程（由 stopRouteDrain 一并调用）。
func stopPeerWatch() { atomic.AddInt64(&peerGen, 1) }

// peerWatchStatus：给 status.accel.peer_watch 用。
//
// prefixes 只回前 24 段：这个字段是给人看"到底补了哪一片"的，不是数据集；
// 一次几百段会把 status 撑大，而真正要看的量是 added。
func peerWatchStatus() map[string]any {
	peerMu.Lock()
	defer peerMu.Unlock()
	n := len(peerLast)
	if n > 24 {
		n = 24
	}
	strs := make([]string, 0, n)
	for _, p := range peerLast[:n] {
		strs = append(strs, p.String())
	}
	return map[string]any{
		"scans":    atomic.LoadInt64(&peerScans),
		"added":    atomic.LoadInt64(&peerAdded),
		"conns":    peerConns,
		"total":    len(peerLast),
		"procs":    append([]string(nil), peerProcs...),
		"prefixes": strs,
	}
}

// prefixesNotCovered：want 里那些当前目标集覆盖不到的段。
//
// 当前目标集动辄几千段，逐段线性比对是 O(n·m)。这里把它化成有序不相交
// 区间，再用二分查一次，几百段也能立刻算完。
func prefixesNotCovered(cur, want []netip.Prefix) []netip.Prefix {
	rs := make([]ipRange, 0, len(cur))
	for _, p := range cur {
		if r, ok := prefixToRange(p); ok {
			rs = append(rs, r)
		}
	}
	sort.Slice(rs, func(i, j int) bool { return rs[i].start < rs[j].start })
	rs = mergeRanges(rs)

	var out []netip.Prefix
	for _, p := range want {
		r, ok := prefixToRange(p)
		if !ok {
			continue
		}
		if coveredBy(rs, r) {
			continue
		}
		out = append(out, p)
	}
	return out
}

// coveredBy：r 是否被有序不相交区间集合完整覆盖。
func coveredBy(rs []ipRange, r ipRange) bool {
	i := sort.Search(len(rs), func(i int) bool { return rs[i].end >= r.start })
	return i < len(rs) && rs[i].start <= r.start && rs[i].end >= r.end
}

// samplePrefixes：日志里只打前 n 段，避免一次刷屏。
func samplePrefixes(ps []netip.Prefix, n int) string {
	if len(ps) < n {
		n = len(ps)
	}
	out := make([]string, 0, n)
	for _, p := range ps[:n] {
		out = append(out, p.String())
	}
	return strings.Join(out, " ")
}

func moreHint(total, shown int) string {
	if total <= shown {
		return ""
	}
	return " …"
}
