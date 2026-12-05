//go:build !windows

/*
 * peerwatch_other.go - 非 Windows 平台没有「进程 → 对端」的连接表接口
 *
 * 这里返回空，收敛协程就只是不补段，不影响原有逻辑。
 * Linux/OpenWrt 侧本来走 nft 按设备抓流量，不需要按进程锚定。
 */

package main

// scanGamePeers：非 Windows 平台不做按进程发现。
func (c *Core) scanGamePeers() peerScan { return peerScan{} }
