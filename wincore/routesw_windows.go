//go:build windows

/*
 * routesw_windows.go - Windows 是否按「游戏目标集」下发路由
 *
 * 只有 Windows 的 wintun 明细路由需要这份目标集：Linux/OpenWrt 由 nft 按
 * 设备抓流量（整台设备就是一个加速对象），没有「哪个游戏」的概念。
 *
 * 放在单独文件里，是为了让 routetable.go / routelearn.go 保持平台无关：
 * 共享代码只问「要不要准备目标集」，不关心底层是 wintun 还是 nft。
 */
package main

func platformGameRoutes() bool {
	return winTunRouteMode() == "game"
}
