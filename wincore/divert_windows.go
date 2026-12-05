//go:build windows

/*
 * divert_windows.go - Windows 单机引流后端
 *
 * 只有一条路：wintun 虚拟网卡 + 内嵌 gVisor 协议栈 + 内嵌 tun2socks。
 * 之所以不给 Windows 编 REDIRECT：那套依赖 nft/redsocks，Windows 上没有，
 * 而且单机形态本来就不需要「按源设备分流」——接管本机全部流量即可。
 *
 * UDP 门禁是 gateSoft：节点不支持 UDP 时照常启用，只是 UDP 不走隧道。
 * 拒绝启用等于完全没有数据面（Windows 没有回落选项），比"UDP 不加速"差得多。
 */
package main

func buildDivertList() []divertBackend { return []divertBackend{wintunBackend{}} }

type wintunBackend struct{}

func (wintunBackend) Name() string { return "wintun" }

func (wintunBackend) Caps() (bool, string) { return winTunCaps() }

func (wintunBackend) Gate() udpGate { return gateSoft }

func (wintunBackend) Selected() string { return "" } // 单机形态无需额外解释

func (wintunBackend) Apply(c *Core, info divertInfo, devIP, nodeIP string) divertInfo {
	return c.applyWinTun(info, devIP, nodeIP)
}

func (wintunBackend) Clear(c *Core) {
	/* 先摘掉收敛入口再拆网卡：会话已结束，收敛协程不能再动路由表
	   （routelearn.go 的 goroutine 有 gen 保护，这里是第二道闸）。 */
	c.routeMu.Lock()
	c.routePrune = nil
	c.routeMu.Unlock()
	winTunStop()
}
