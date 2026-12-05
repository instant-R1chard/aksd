//go:build !windows

/*
 * routesw_other.go - 非 Windows 平台不使用「游戏目标集」
 *
 * OpenWrt 上 nft 按 ip saddr 抓绑定设备的全部流量，加速对象是设备而不是游戏，
 * 不存在按游戏收敛的问题；这里返回 false，让 prepareGameRoute 直接返回，
 * 省掉一次没有意义的 yb_new_detail 请求。
 */
package main

func platformGameRoutes() bool { return false }
