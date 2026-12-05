/*
 * routetable.go - 按游戏下发的目标网段表（对齐原端 route_table_new）
 *
 * 原端怎么做（逆向 + 实测，2026-11-04 定案）：
 *
 *	POST /api/v1/game/yb_new_detail  {"id": game_id}
 *	  → data.route_table_new   逗号分隔的 IPv4 CIDR
 *
 *	Steam 商店社区 1006 条、橡胶强盗 3106 条。原端模式五（WintunSocks.exe）
 *	拿这张表逐条 CreateIpForwardEntry 指向 wintun，从不改默认路由 —— 也就是
 *	「只把这个游戏要用的段导进隧道」，不是整机接管。
 *
 * 为什么必须收敛到游戏维度：
 *
 *	上一版用「全部 IPv4 − chnroute」当目标集（11180 条），等于把整台机器的境外
 *	流量都塞进隧道：浏览器、微信、系统更新全在里头。国内站点表漏一段就绕出国
 *	（cn.bing.com → 首尔 Akamai → 403 就是这么来的）。原端根本没这个问题，
 *	因为它的目标集从一开始就只有这一个游戏。
 *
 * 清洗（原始表不能直接下发）：
 *
 *	1) 表里夹带私网 / CGNAT / 组播段（有些游戏表最粗到 /4），这些绝不能进隧道；
 *	2) 表里夹带大陆段（游戏有国服或国内 CDN），绕出国只会更慢。
 *
 *	所以下发前做 表 −（保留段 ∪ chnroute）：区间减法后重新拆成 CIDR。
 *	这一步不改语义（游戏对端都在境外），只是不给隧道塞无关流量。
 *
 * 表的缺口与学习层：
 *
 *	实测 Steam 商店表 1006 条里**不含** store.steampowered.com 现在的 CDN 段
 *	（23.45.138.0/24 一带）—— 原端客户端内商店靠 WFP 按进程抓，不依赖这张表。
 *	我们没有进程维度，照抄这张表会把「能用的」变成「不能用的」：2026-11-04 04:00
 *	实测 977 段里 0 命中 store，连接直接走 Ethernet0，出口是中国 IP，商店判区 CN。
 *
 *	两级补救：
 *	1) 清洗时把每个采样段提升到 /16（见 promoteTo16）——同一 CDN 的边缘节点
 *	   落在同一 /16 的不同 /24，提升一级正好覆盖邻居。Steam 967 段 → 83 段，
 *	   且命中 store，比「全境外补集」11180 条省两个数量级。
 *	2) 运行期学习（routelearn.go）：隧道里真正用到的目标按 /24 补进学习集，
 *	   下次启动直接用。
 */
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

/*
缓存有效期：游戏详情是纯读、跟版本走，但原端每次进详情都现拉。

	6 小时是折中：既不每次加速都等网络，也不至于拿到过期的表。
*/
const gameRouteTTL = 6 * time.Hour

// gameRouteFile：落盘的游戏路由表（原始字符串 + 拉取时间，清洗在用时做，
// 这样改清洗规则不需要重新联网拉一遍）。
type gameRouteFile struct {
	GameID    int64  `json:"game_id"`
	GameName  string `json:"game_name"`
	FetchedAt int64  `json:"fetched_at"`
	Raw       string `json:"raw"`
	/* Startup —— 游戏详情里的启动 URI（如 steam://rungameid/1260320）。
	   平台伴随（launcher.go）据此判断"这个游戏由哪个平台拉起"，从而把
	   该平台自己的域名也放进目标集。空值表示老缓存或非客户端游戏。 */
	Startup string `json:"startup,omitempty"`
}

// gameRouteStat：清洗结果，用于日志与 status 展示。
type gameRouteStat struct {
	Raw      int // 原始条目数
	Parsed   int // 可解析为 IPv4 CIDR 的条目数
	Kept     int // 扣掉保留段与大陆段后剩下的区间数
	Prefixes int // 最终 CIDR 条数
	Addrs    uint64
	List     []netip.Prefix
}

func (s gameRouteStat) String() string {
	return fmt.Sprintf("原始 %d → 可用 %d 段（约 %.1f 万个地址）",
		s.Raw, s.Prefixes, float64(s.Addrs)/10000)
}

/* ------------------------------------------------------------ 解析与清洗 */

// prefixToRange：CIDR → 闭区间。非 IPv4 返回 false。
func prefixToRange(p netip.Prefix) (ipRange, bool) {
	if !p.Addr().Is4() || p.Bits() > 32 {
		return ipRange{}, false
	}
	start := ipv4ToU32(p.Masked().Addr().As4())
	size := uint64(1) << uint(32-p.Bits())
	return ipRange{start: start, end: uint32(uint64(start) + size - 1)}, true
}

// promoteTo16：把比 /16 更细的区间提升到所在 /16。
//
// 用途见 cleanGameRoutes 里的注释：原端的 route_table_new 是 CDN 边缘采样，
// 同一个 CDN 的邻居边缘节点在同一个 /16 的不同 /24，只按采样点下发会漏掉
// 真正在用的那个 /24（Steam 商店就是这么漏的）。
func promoteTo16(rs []ipRange) []ipRange {
	if len(rs) == 0 {
		return rs
	}
	out := make([]ipRange, 0, len(rs))
	for _, r := range rs {
		// 区间已经 >= /16（65536 个地址）就原样保留，不再扩张
		if uint64(r.end)-uint64(r.start)+1 >= 1<<16 {
			out = append(out, r)
			continue
		}
		start := r.start & 0xFFFF0000
		out = append(out, ipRange{start: start, end: start | 0x0000FFFF})
	}
	return mergeRanges(out)
}

// parseRouteTable：逗号分隔的 CIDR → 合并后的区间。第二返回值是解析失败条数。
func parseRouteTable(raw string) ([]ipRange, int) {
	var rs []ipRange
	bad := 0
	n := 0
	for _, tok := range strings.Split(raw, ",") {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		n++
		p, err := netip.ParsePrefix(tok)
		if err != nil {
			bad++
			continue
		}
		r, ok := prefixToRange(p)
		if !ok {
			bad++
			continue
		}
		rs = append(rs, r)
	}
	return mergeRanges(rs), bad
}

// subtractRanges：a − b（都要求已排序合并）。返回新的切片，不修改入参。
//
// 用 uint64 做游标：x.end 可能等于 0xFFFFFFFF，uint32 上加一会溢出成 0，
// 那会让减法的边界判断整段错位（表现为漏掉一整块或死循环）。
func subtractRanges(a, b []ipRange) []ipRange {
	if len(a) == 0 {
		return nil
	}
	out := make([]ipRange, 0, len(a))
	for _, r := range a {
		cur := uint64(r.start)
		end := uint64(r.end)
		alive := true
		for _, x := range b {
			xs, xe := uint64(x.start), uint64(x.end)
			if xe < cur {
				continue
			}
			if xs > end {
				break
			}
			if xs > cur {
				out = append(out, ipRange{start: uint32(cur), end: uint32(xs - 1)})
			}
			if xe >= end {
				alive = false
				break
			}
			cur = xe + 1
		}
		if alive && cur <= end {
			out = append(out, ipRange{start: uint32(cur), end: uint32(end)})
		}
	}
	return out
}

// rangesToPrefixes：区间列表 → 最少量的 CIDR。
func rangesToPrefixes(rs []ipRange) []netip.Prefix {
	var out []netip.Prefix
	for _, r := range rs {
		out = append(out, rangeToPrefixes(r.start, r.end)...)
	}
	return out
}

// excludeRanges：保留段 ∪ 大陆段。两者都是「不该进隧道」的目标。
func excludeRanges() []ipRange {
	src := loadChnRanges()
	rs := make([]ipRange, 0, len(src)+len(reservedPrefixes))
	rs = append(rs, src...)
	for _, s := range reservedPrefixes {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			continue
		}
		if r, ok := prefixToRange(p); ok {
			rs = append(rs, r)
		}
	}
	return mergeRanges(rs)
}

// cleanGameRoutes：原始表 → 可下发的目标前缀集合。
func cleanGameRoutes(raw string) gameRouteStat {
	st := gameRouteStat{}
	rs, bad := parseRouteTable(raw)
	st.Raw = len(strings.Split(strings.Trim(raw, ", "), ","))
	if rs == nil {
		return st
	}
	// Parsed 统计的是「能解析的不同区间数」，用来和 Raw 对照看数据质量
	st.Parsed = len(rs)
	if bad > 0 {
		log.Printf("[route] 游戏路由表有 %d 条无法解析（非 IPv4 CIDR），已跳过", bad)
	}
	/* 先把「采样点」提升到 /16，再做减法。
	   原端的表是 CDN 边缘的采样清单，不是完整的服务端清单：Steam 商店 1006 条
	   里 449 条落在 23.x 的 /24，但真正在用的 23.45.138.0/24 不在表里
	   （2026-11-04 04:00 实测：store.steampowered.com → 23.45.138.131 →
	   不在 977 段 → 直连 → 出口是中国 IP → 商店判区 CN、货币 CNY）。
	   同一 CDN 的边缘节点落在同一个 /16 的不同 /24，提升一级正好覆盖邻居，
	   又不会像「全境外补集」那样铺到 11180 条。 */
	rs = promoteTo16(rs)
	/* 减法会把大区间切成一堆碎片，其中很多碎片仍然首尾相接（被不同排除段
	   各切一刀，中间又接回来）。不重新合并就直接拆 CIDR，会把 951 个段拆成
	   9517 条路由——实测差 10 倍，纯属白占内核路由表。 */
	kept := mergeRanges(subtractRanges(rs, excludeRanges()))
	st.Kept = len(kept)
	st.List = rangesToPrefixes(kept)
	st.Prefixes = len(st.List)
	for _, p := range st.List {
		size := uint64(1) << uint(32-p.Bits())
		st.Addrs += size
	}
	return st
}

/* ------------------------------------------------------------ 缓存与拉取 */

func (c *Core) routeTableDir() string {
	return filepath.Join(c.dataDir, "routetable")
}

func (c *Core) routeTablePath(gameID int64) string {
	return filepath.Join(c.routeTableDir(), fmt.Sprintf("%d.json", gameID))
}

func (c *Core) readRouteTableFile(gameID int64) (*gameRouteFile, error) {
	b, err := os.ReadFile(c.routeTablePath(gameID))
	if err != nil {
		return nil, err
	}
	var f gameRouteFile
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, err
	}
	if strings.TrimSpace(f.Raw) == "" {
		return nil, errors.New("缓存里没有 route_table_new")
	}
	return &f, nil
}

func (c *Core) writeRouteTableFile(f *gameRouteFile) {
	if err := os.MkdirAll(c.routeTableDir(), 0o755); err != nil {
		log.Printf("[route] 建缓存目录失败：%v", err)
		return
	}
	b, err := json.Marshal(f)
	if err != nil {
		return
	}
	tmp := c.routeTablePath(f.GameID) + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		log.Printf("[route] 写缓存失败：%v", err)
		return
	}
	_ = os.Rename(tmp, c.routeTablePath(f.GameID))
}

// fetchGameRouteTable：回源 yb_new_detail 取该游戏的 route_table_new。
// 复用 gameServersDetail 的路径改写（client/detail → yb_new_detail）。
func (c *Core) fetchGameRouteTable(gameID int64) (*gameRouteFile, error) {
	detailURL := strings.Replace(c.cfg.URLs.GameDetail, "/client/detail", "/yb_new_detail", 1)
	if detailURL == c.cfg.URLs.GameDetail {
		return nil, errors.New("GameDetail 地址里没有 /client/detail，无法推导详情接口")
	}
	r, err := c.apiCall("POST", detailURL, map[string]any{"id": gameID})
	if err != nil {
		return nil, err
	}
	d := unwrap(r)
	raw := strings.TrimSpace(asString(d["route_table_new"]))
	if raw == "" {
		return nil, errors.New("该游戏没有下发 route_table_new")
	}
	return &gameRouteFile{
		GameID:    gameID,
		GameName:  asString(d["game_name"]),
		FetchedAt: time.Now().Unix(),
		Raw:       raw,
		Startup:   asString(d["startup"]),
	}, nil
}

// gameRouteTable：优先用 6 小时内的缓存，过期/缺失才回源。
// 回源失败时退回旧缓存（stale）——旧表比没有表好，且调用方还有兜底。
func (c *Core) gameRouteTable(gameID int64) (*gameRouteFile, error) {
	if f, err := c.readRouteTableFile(gameID); err == nil {
		/* Startup 为空 = 这个缓存是加平台伴随之前写的。重新回源一次，
		   否则老用户升上来之后"加速游戏带平台"对他们永远不生效。
		   回源失败会走下面的 stale 分支，返回的就是这份老缓存。 */
		if time.Since(time.Unix(f.FetchedAt, 0)) < gameRouteTTL && f.Startup != "" {
			return f, nil
		}
	}
	f, err := c.fetchGameRouteTable(gameID)
	if err == nil {
		c.writeRouteTableFile(f)
		return f, nil
	}
	if old, e2 := c.readRouteTableFile(gameID); e2 == nil {
		log.Printf("[route] 拉取游戏路由表失败（%v），沿用 %s 的旧表（%s）",
			err, time.Unix(old.FetchedAt, 0).Format("01-02 15:04"), old.GameName)
		return old, nil
	}
	return nil, err
}

/* ------------------------------------------------------------ 目标集准备 */

// prepareGameRoute：加速启动前把「这次要导入隧道的目标集」算好。
//
// 三档（由 AKD_DIVERT 决定，见 winTunRouteMode）：
//
//	game    —— 游戏 route_table ∪ 学习集（首次没有学习集时用「表 + 境外补集」兜底，
//	           保证第一次就能用；运行 45 秒后自动收敛，见 learn.go）
//	routes  —— 全部境外补集（上一版行为，整机境外都加速）
//	full    —— 抢默认路由（最早的行为，只作回退）
//
// 返回值只用于日志；实际目标集写进 Core.routeCur。
func (c *Core) prepareGameRoute(gameID int64) {
	if !platformGameRoutes() {
		return
	}
	f, err := c.gameRouteTable(gameID)
	if err != nil {
		c.setRouteSet(nil, "", "取不到游戏路由表（"+err.Error()+"），改用全境外补集")
		log.Printf("[route] game_id=%d 取不到路由表：%v（回退全境外补集）", gameID, err)
		return
	}
	st := cleanGameRoutes(f.Raw)
	if len(st.List) == 0 {
		c.setRouteSet(nil, "", "游戏路由表清洗后为空，改用全境外补集")
		log.Printf("[route] game_id=%d 表清洗后为空（原始 %d 条），回退全境外补集", gameID, st.Raw)
		return
	}

	/* 平台伴随：steam:// 启动的游戏，把 Steam 平台自己的域名交给 DNS 层
	   强制跟进（不依赖"邻域外推"—— 平台 CDN 和游戏服务器通常不在同一 /16）。
	   没命中启动器表时清空，避免上一次加速的平台域名残留到这一次。 */
	if ld := launcherFor(f.Startup); ld != nil {
		c.setPlatformSuffixes(ld.suffix, ld.display)
		log.Printf("[route] 平台伴随：%s（%s），其域名解析结果将一并进隧道",
			ld.display, f.Startup)
	} else {
		c.setPlatformSuffixes(nil, "")
	}

	learned := c.loadLearnedRoutes(gameID)
	base := unionPrefixes(st.List, learned)

	note := fmt.Sprintf("%s：游戏目标 %d 段", f.GameName, len(st.List))
	if len(learned) > 0 {
		note += fmt.Sprintf(" + 学习集 %d 段", len(learned))
	}
	/* 不再「首次加速就并上全境外兜底」。
	   兜底那一版会在第一次启动时铺 11180 条，等于整机境外流量都绕一圈，
	   和"按游戏收敛"自相矛盾；而它要解决的问题（表里没有实际 CDN 段）已经
	   由 cleanGameRoutes 的 /16 提升解决了 —— Steam 商店从 967 条 0 命中
	   变成 83 条且命中 store。真的还有漏，用 AKD_DIVERT=routes 兜底。 */
	c.setRouteSet(base, "game", note)
	log.Printf("[route] game_id=%d %s，目标集 %d 段", gameID, note, len(base))
}

// routeStatus：给 /api/status 的目标集摘要（前端/排障看这四项就够）：
// 来源（游戏表 / 游戏表+兜底）、当前段数、运行期学到的目标数、是否已收敛。
func (c *Core) routeStatus() map[string]any {
	list, src, note := c.routeSet()
	learnMu.Lock()
	learned := len(learnHits)
	learnMu.Unlock()
	if src == "" {
		return map[string]any{"source": "", "note": "当前平台不走游戏路由表（设备级引流）"}
	}
	return map[string]any{
		"source":   src,
		"note":     note,
		"prefixes": len(list),
		"learned":  learned,
		"drained":  src == "game",
	}
}

// setRouteSet：写当前目标集（并发安全）。
func (c *Core) setRouteSet(list []netip.Prefix, src, note string) {
	c.routeMu.Lock()
	c.routeCur = list
	c.routeSrc = src
	c.routeNote = note
	c.routeMu.Unlock()
}

// routeSet：读当前目标集。
func (c *Core) routeSet() ([]netip.Prefix, string, string) {
	c.routeMu.Lock()
	defer c.routeMu.Unlock()
	return c.routeCur, c.routeSrc, c.routeNote
}

// unionPrefixes：并集 → 合并区间 → 重新拆 CIDR（去重、去掉被包含的小段）。
func unionPrefixes(lists ...[]netip.Prefix) []netip.Prefix {
	var rs []ipRange
	for _, l := range lists {
		for _, p := range l {
			if r, ok := prefixToRange(p); ok {
				rs = append(rs, r)
			}
		}
	}
	if len(rs) == 0 {
		return nil
	}
	return rangesToPrefixes(mergeRanges(rs))
}

// prefixesCover：ip 是否落在任一前缀里（学习集去重用；条数千级，线性够快）。
func prefixesCover(list []netip.Prefix, ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	for _, p := range list {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// sortedPrefixStrings：日志/接口里按字典序输出，便于对比两次下发是否一致。
func sortedPrefixStrings(list []netip.Prefix) []string {
	out := make([]string, 0, len(list))
	for _, p := range list {
		out = append(out, p.String())
	}
	sort.Strings(out)
	return out
}
