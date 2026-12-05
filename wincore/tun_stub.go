//go:build !windows

/*
 * tun_stub.go - 非 Windows 平台的 Windows-TUN 桩实现。
 *
 * forward.go 的分派逻辑在所有平台共享；Windows 原生 TUN（tun_windows.go）
 * 只在 GOOS=windows 编译，这里给 linux/OpenWrt 构建提供同名桩，
 * 行为是"永远 planned"（OpenWrt 端有它自己的 tun.go TUN 数据面）。
 */

package main

// winTunCaps：非 Windows 平台永远不可用
func winTunCaps() (bool, string) {
	return false, "Windows 原生 TUN 仅在 windows 构建中提供"
}

// applyWinTun：非 Windows 平台不执行
func (c *Core) applyWinTun(info divertInfo, devIP, nodeIP string) divertInfo {
	info.Mode, info.Note = "planned", "Windows 原生 TUN 仅在 windows 构建中提供"
	return info
}

// winTunStop：非 Windows 平台无操作
func winTunStop() {}

// tunActiveAny：非 Windows 平台沿用 tun.go 的外部进程判定
func tunActiveAny() bool { return tunRunning() }
