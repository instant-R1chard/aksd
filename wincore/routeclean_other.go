//go:build !windows

/*
 * routeclean_other.go - 非 Windows 平台的残留清理桩
 *
 * Linux/OpenWrt 没有 wintun 适配器，引流规则挂在 nft 表里、随进程退出由
 * 自身清理；不存在「进程被强杀后留下一堆指向 TUN 的死路由」这个问题，
 * 所以 -clean 在非 Windows 平台是个空操作，只为了让 main.go 能跨平台编译。
 */

package main

func cleanStaleRoutes() (int, error) {
	return 0, nil
}
