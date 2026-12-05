/*
 * routelearn.go - 运行期目标学习：让「游戏路由表」自己长出缺口，而不是靠人工补表
 *
 * 为什么需要它：
 *
 *	游戏表是原端按游戏下发的静态段（Steam 商店 1006 条、橡胶强盗 3106 条），
 *	但实测 Steam 商店表里没有 store.steampowered.com 现在的 CDN 段
 *	（23.45.138.0/24 一带）——原端客户端内商店是靠 WFP 按进程抓的，不依赖这张表。
 *
 *	我们没有进程维度，只有路由层。严格按表下发，Steam 会立刻"没效果"；
 *	退回全境外补集，就回到整机绕出国、bing 403 的老路。两条都不对。
 *
 * 解法：/16 提升打底 + 运行期学习
 *
 *	0) 清洗阶段先把表的采样段提升到 /16（routetable.go promoteTo16），
 *	   Steam 商店 967 段 → 83 段且命中 store，不再需要"首次并全境外"兜底。
 *	1) 启动：游戏表 ∪ 学习集。
 *	2) 运行：隧道里每建一条 TCP，把目标所在 /24 记一笔 —— 这一定是
 *	   「这个游戏真的在用」的目标。
 *	3) 45 秒后、之后每 30 秒：把「已下发但既不在游戏表、也不在学习集」的路由撤掉
 *	   （正常情况下没有可撤的，这一步只防御表外目标被兜底带进来）。
 *
 *	学习是必要的：/16 只覆盖同一 CDN 的邻居，跨 CDN 的目标（Steam 还会连
 *	Akamai/Fastly/Cloudflare 之外的段）靠运行期补齐，下次启动直接用。
 *
 * 为什么按 /24 聚合而不是 /32：
 *
 *	CDN 同一批边缘节点落在同 /24（Akamai 23.45.138.x），/32 会导致换一个边缘
 *	IP 就断；/24 正好覆盖一个边缘池，也不会扩散到邻段。
 */
package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net/netip"
	"os"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

/*
收敛节奏：
  - 首次收敛等 45 秒：给「打开游戏/商店、DNS 解析、CDN 选边」留时间，
    太早收敛会把还没用到的目标误删；
  - 之后每 30 秒增量收敛：新学到的补进来，仍然没用上的继续撤。
*/
const (
	learnWarmup    = 45 * time.Second
	learnSweep     = 30 * time.Second
	learnFlushEach = 60 * time.Second
)

// learnedFile：学习集落盘格式。
type learnedFile struct {
	GameID    int64    `json:"game_id"`
	UpdatedAt int64    `json:"updated_at"`
	Prefixes  []string `json:"prefixes"`
}

var (
	learnMu   sync.Mutex
	learnHits map[uint32]int // key = /24 网络地址，value = 命中次数
	learnGen  int64          // 会话代号：换游戏/停加速后旧协程自行退出
)

// net24Key：目标地址 → 所在 /24 的网络地址（uint32）。
func net24Key(ip netip.Addr) uint32 {
	ip = ip.Unmap()
	if !ip.Is4() {
		return 0
	}
	return ipv4ToU32(ip.As4()) & 0xFFFFFF00
}

// noteTunnelTarget：记录一个「确实走了隧道」的目标（由分流拨号器调用）。
// 内网/回环/组播/TUN 自身不记：它们本来就不该进目标集。
func noteTunnelTarget(ip netip.Addr) {
	if !ip.IsValid() {
		return
	}
	if ip.Is4In6() {
		ip = ip.Unmap()
	}
	if !ip.Is4() {
		return
	}
	if isTunDest(ip) || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsMulticast() || ip.IsUnspecified() {
		return
	}
	key := net24Key(ip)
	if key == 0 {
		return
	}
	learnMu.Lock()
	if learnHits == nil {
		learnHits = make(map[uint32]int, 256)
	}
	learnHits[key]++
	learnMu.Unlock()
}

// snapshotLearned：已记录目标 → /24 前缀列表（按网络地址排序，便于比对）。
func snapshotLearned() []netip.Prefix {
	learnMu.Lock()
	defer learnMu.Unlock()
	if len(learnHits) == 0 {
		return nil
	}
	keys := make([]uint32, 0, len(learnHits))
	for k := range learnHits {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
	out := make([]netip.Prefix, 0, len(keys))
	for _, k := range keys {
		out = append(out, netip.PrefixFrom(netip.AddrFrom4(u32To4(k)), 24))
	}
	return out
}

func resetLearned() {
	learnMu.Lock()
	learnHits = nil
	learnMu.Unlock()
}

/* ------------------------------------------------------------ 落盘 */

func (c *Core) learnedPath(gameID int64) string {
	return fmt.Sprintf("%s/%d_learned.json", c.routeTableDir(), gameID)
}

// loadLearnedRoutes：读这个游戏的历史学习集（不存在就返回 nil）。
func (c *Core) loadLearnedRoutes(gameID int64) []netip.Prefix {
	if gameID <= 0 {
		return nil
	}
	b, err := os.ReadFile(c.learnedPath(gameID))
	if err != nil {
		return nil
	}
	var f learnedFile
	if err := json.Unmarshal(b, &f); err != nil {
		return nil
	}
	var out []netip.Prefix
	for _, s := range f.Prefixes {
		if p, err := netip.ParsePrefix(s); err == nil && p.Addr().Is4() {
			out = append(out, p)
		}
	}
	return out
}

// flushLearned：把本轮学到的目标并入磁盘学习集。
// 学习集只增不减（表外的历史目标下次还要用），上限 4096 条防文件膨胀。
func (c *Core) flushLearned(gameID int64) {
	if gameID <= 0 {
		return
	}
	fresh := snapshotLearned()
	if len(fresh) == 0 {
		return
	}
	merged := unionPrefixes(c.loadLearnedRoutes(gameID), fresh)
	if len(merged) > 4096 {
		merged = merged[:4096]
	}
	f := learnedFile{
		GameID:    gameID,
		UpdatedAt: time.Now().Unix(),
		Prefixes:  sortedPrefixStrings(merged),
	}
	if err := os.MkdirAll(c.routeTableDir(), 0o755); err != nil {
		log.Printf("[route] 建学习集目录失败：%v", err)
		return
	}
	b, err := json.Marshal(f)
	if err != nil {
		return
	}
	tmp := c.learnedPath(gameID) + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		log.Printf("[route] 写学习集失败：%v", err)
		return
	}
	_ = os.Rename(tmp, c.learnedPath(gameID))
	log.Printf("[route] 学习集已保存：game_id=%d 共 %d 段", gameID, len(merged))
}

/* ------------------------------------------------------------ 收敛循环 */

// startRouteDrain：加速启动后拉起收敛协程。
//
// keep 的算法与启动时一致（游戏表 ∪ 学习集），所以收敛结果 == 下次启动直接
// 用的集合，不会出现"每次启动表都不一样"。
func (c *Core) startRouteDrain(gameID int64) {
	c.routeMu.Lock()
	hasPrune := c.routePrune != nil
	c.routeMu.Unlock()
	if !hasPrune || gameID <= 0 {
		return // 当前平台没有按条撤路由的能力（Linux 走 nft，不需要）
	}
	gen := atomic.AddInt64(&learnGen, 1)
	go func() {
		start := time.Now()
		lastFlush := start
		for {
			time.Sleep(3 * time.Second)
			if atomic.LoadInt64(&learnGen) != gen {
				return
			}
			st := c.ro()
			if !st.Accel.Running || st.Accel.GameID != gameID {
				return
			}
			if time.Since(start) < learnWarmup {
				continue
			}
			// 一条目标都没学到时不要收敛：那会把兜底宽集合整块撤掉，
			// 之后用户再访问境外就完全不加速了。
			learnedNow := snapshotLearned()
			if len(learnedNow) == 0 {
				continue
			}
			f, err := c.gameRouteTable(gameID)
			if err != nil {
				continue
			}
			stat := cleanGameRoutes(f.Raw)
			keep := unionPrefixes(stat.List, learnedNow, c.loadLearnedRoutes(gameID))
			if len(keep) == 0 {
				continue
			}
			kept, dropped := c.routePruneWith(keep)
			if dropped > 0 {
				log.Printf("[route] 收敛：目标集 %d 段（保留 %d / 撤回 %d）",
					len(keep), kept, dropped)
				c.setRouteSet(keep, "game", fmt.Sprintf(
					"%s：游戏目标 %d 段 + 学习集 %d 段（已收敛，撤回 %d 条兜底路由）",
					f.GameName, len(stat.List), len(learnedNow), dropped))
			}
			if time.Since(lastFlush) >= learnFlushEach {
				c.flushLearned(gameID)
				lastFlush = time.Now()
			}
			time.Sleep(learnSweep)
		}
	}()
}

// routePruneWith：把 keep 之外、当前已下发的路由撤掉。返回 (保留数, 撤回数)。
func (c *Core) routePruneWith(keep []netip.Prefix) (int, int) {
	// 与 DNS 层的增量下发串行（见 Core.routeApplyMu 的注释）
	c.routeApplyMu.Lock()
	defer c.routeApplyMu.Unlock()

	c.routeMu.Lock()
	prune := c.routePrune
	cur := c.routeCur
	if prune == nil {
		c.routeMu.Unlock()
		return 0, 0
	}
	// 集合没变就不重复下发/撤销（收敛循环每 30 秒跑一次，不能每次都全量重来）
	same := len(cur) == len(keep)
	if same {
		a := sortedPrefixStrings(cur)
		b := sortedPrefixStrings(keep)
		for i := range a {
			if a[i] != b[i] {
				same = false
				break
			}
		}
	}
	c.routeMu.Unlock()
	if same {
		return len(keep), 0
	}
	kept, dropped := prune(keep)
	if dropped > 0 {
		c.routeMu.Lock()
		c.routeCur = keep
		c.routeMu.Unlock()
	}
	return kept, dropped
}

// stopRouteDrain：会话结束时停掉收敛协程并落盘学习集。
func (c *Core) stopRouteDrain(gameID int64) {
	atomic.AddInt64(&learnGen, 1)
	stopPeerWatch() // 按进程发现（peerwatch.go）也属于本次会话，一并停
	if gameID > 0 {
		c.flushLearned(gameID)
	}
	resetLearned()
}
