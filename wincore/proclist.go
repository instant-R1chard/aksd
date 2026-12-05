/*
 * proclist.go - verify 下发的进程白名单（原端 WFP 就是按它挑流量的）
 *
 * 响应里的 `process_name` 长这样：
 *   "GameBar.exe,RuntimeBroker.exe,...,*.*,Rubber Bandits.exe,RubberBandits.exe,
 *    steamwebhelper.exe,EALink.exe"
 *
 * 用途：在状态里原样透出这份名单。它是判断"某条 UDP 流该不该被加速"的唯一
 * 权威依据，也是以后做按进程导流（贴近原端 WFP）的入口。
 *
 * 注意别指望它能区分游戏和噪声：`*.*` 表示"任何进程"，而 XboxApp.exe /
 * GameBar.exe 这些也**确实**在名单里——服务端就是这么定义的。所以状态里
 * 只报"这条流属于哪个 exe"（udpowner_windows.go），不下"是不是游戏"的结论。
 */
package main

import (
	"strings"
	"sync"
)

var (
	gameProcMu  sync.RWMutex
	gameProcs   []string // 具名项：归一化小写、去路径
	gameProcAny bool     // 名单里有 *.* / *
)

// setGameProcs：解析并记下 verify 的 process_name
func setGameProcs(s string) {
	var names []string
	any := false
	seen := map[string]struct{}{}
	for _, part := range strings.Split(s, ",") {
		p := strings.ToLower(strings.TrimSpace(part))
		if p == "" {
			continue
		}
		p = strings.ReplaceAll(p, `\`, `/`)
		if i := strings.LastIndex(p, "/"); i >= 0 {
			p = p[i+1:]
		}
		if p == "*.*" || p == "*" {
			any = true
			continue
		}
		if _, dup := seen[p]; dup {
			continue
		}
		seen[p] = struct{}{}
		names = append(names, p)
	}
	gameProcMu.Lock()
	gameProcs, gameProcAny = names, any
	gameProcMu.Unlock()
}

// gameProcSnapshot：当前名单（副本）与"是否任意进程"
func gameProcSnapshot() ([]string, bool) {
	gameProcMu.RLock()
	defer gameProcMu.RUnlock()
	out := make([]string, len(gameProcs))
	copy(out, gameProcs)
	return out, gameProcAny
}

/*
isGameProc：这个名字是不是「游戏侧进程」，用来给按进程锚定（peerwatch.go）
挑流量。

**带 `*.*` 时不放行"任意进程"。** 这一条是刻意与字面语义相反的：

	服务端的意思是"原端把这台机器上所有进程都重定向"，因为原端有 WFP 驱动、
	能按进程精确挑流；我们只有路由层，真按"任意进程"去补路由，等于把这台
	机器上每个程序连过的对端都拉进隧道——那就是本项目一直在躲的"整机境外
	加速"（bing 403、境内服务变慢都由此而来）。

	所以这里只认具名项。名单里没有具名项时 gameProcKnown 为 false，
	peerwatch 直接不工作，宁可不动也不误伤。
*/
func isGameProc(name string) bool {
	if name == "" {
		return false
	}
	n := strings.ToLower(strings.TrimSpace(name))
	gameProcMu.RLock()
	defer gameProcMu.RUnlock()
	for _, p := range gameProcs {
		if p == n {
			return true
		}
	}
	return false
}

// gameProcKnown：名单里有没有具名进程（没有就别下任何结论）
func gameProcKnown() bool {
	gameProcMu.RLock()
	defer gameProcMu.RUnlock()
	return len(gameProcs) > 0
}
