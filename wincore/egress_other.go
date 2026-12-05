//go:build !windows

/*
 * egress_other.go - 直连出口绑定：非 Windows 平台的空实现
 *
 * OpenWrt / Linux 端不需要这一层：那边是 nft 打标 + 策略路由，只有被标记的
 * 设备流量才进 tun，akd 自己的拨号本来就走 WAN。
 */

package main

func setEgressIfIndex(int) {}

func physicalIfIndex() int { return 0 }
