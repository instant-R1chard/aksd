/*
 * launcher.go - 「这个游戏由谁拉起」→「那个平台自己的域名」
 *
 * 为什么需要这一层（2026-11-04 实测）：
 *
 *	加速《猛兽派对》时，route_table_new 给的是 47 段**游戏服务器**网段
 *	（AWS GameLift 那一套）。Steam 商店/社区/下载一条都没有，于是：
 *	  - 商店照旧走物理网卡 → 出口中国 → 判区 CN、货币 CNY；
 *	  - 下载地区不变；
 *	  - 国区下架的游戏搜不到。
 *	而接口返回里明写着 tips="已同时加速Steam平台"。
 *
 *	原端做得到，是因为它按进程抓 Steam.exe —— 只要 Steam 客户端在跑，它
 *	所有的连接（商店、社区、下载、游戏）都在隧道里。我们没有进程维度，
 *	所以把"平台"这件事翻译成"平台自己的域名"：加速一个 steam:// 启动的
 *	游戏时，Steam 平台域名解析出的 IP 也一并收进目标集。
 *
 * 为什么这不是"只做 Steam"：
 *
 *	这是一张**启动器表**，不是 if-else。任何平台只要在表里加一行，
 *	它的游戏就自动带上它的平台域名。表和游戏无关，和"哪家公司"也无关。
 */
package main

import "strings"

// launcherDomain：一个启动器对应的平台域名后缀（不带前导点）。
type launcherDomain struct {
	scheme  string   // 启动 URI 前缀
	suffix  []string // 该平台自己的域名后缀
	display string   // 日志/状态里给人看的名字
}

/*
launcherTable：启动器 → 平台域名。

只放**平台自身**的域名（商店、社区、登录、下载 CDN），不放游戏内容域名：
游戏内容由 route_table_new 负责，这里补的是"平台在正常工作时必须连的那几个站"。
*/
var launcherTable = []launcherDomain{
	{
		scheme: "steam://",
		suffix: []string{
			"steampowered.com",   // store / api / help / login
			"steamcommunity.com", // 社区、创意工坊
			"steamstatic.com",    // 静态资源
			"steamcontent.com",   // 下载 CDN
			"steamserver.net",    // 连接管理
			"steam-chat.com",     // 聊天
		},
		display: "Steam 平台",
	},
	{
		scheme: "com.epicgames.launcher://",
		suffix: []string{"epicgames.com", "epiconlineservices.com", "unrealengine.com"},
		display: "Epic 平台",
	},
	{
		scheme: "uplay://",
		suffix: []string{"ubisoft.com", "ubisoftconnect.com"},
		display: "Ubisoft Connect",
	},
	{
		scheme: "battlenet://",
		suffix: []string{"blizzard.com", "battle.net"},
		display: "战网",
	},
	{
		scheme: "origin://",
		suffix: []string{"ea.com", "origin.com"},
		display: "EA App",
	},
}

// launcherFor：按启动 URI 找启动器（前缀匹配，忽略大小写）。
func launcherFor(startup string) *launcherDomain {
	s := strings.ToLower(strings.TrimSpace(startup))
	if s == "" {
		return nil
	}
	for i := range launcherTable {
		if strings.HasPrefix(s, launcherTable[i].scheme) {
			return &launcherTable[i]
		}
	}
	return nil
}

// hostMatchesSuffix：host 是否属于 suffix（自身或子域）。
func hostMatchesSuffix(host string, suffix []string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" {
		return false
	}
	for _, s := range suffix {
		if h == s || strings.HasSuffix(h, "."+s) {
			return true
		}
	}
	return false
}

/* ------------------------------------------------------------ Core 上的暂存 */

// setPlatformSuffixes：本次加速要额外跟进的平台域名（空表示没有）。
func (c *Core) setPlatformSuffixes(list []string, display string) {
	c.platformMu.Lock()
	c.platformSuffix = list
	c.platformName = display
	c.platformMu.Unlock()
}

// platformSuffixes：读当前平台域名后缀。
func (c *Core) platformSuffixes() ([]string, string) {
	c.platformMu.Lock()
	defer c.platformMu.Unlock()
	return c.platformSuffix, c.platformName
}

// platformStatus：给 /api/status 的平台伴随摘要。
func (c *Core) platformStatus() map[string]any {
	list, name := c.platformSuffixes()
	if len(list) == 0 {
		return map[string]any{"active": false}
	}
	return map[string]any{"active": true, "name": name, "domains": len(list)}
}
