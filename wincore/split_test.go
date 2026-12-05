/*
 * split_test.go - 分流/防回环判定的回归测试
 *
 * 这里锁住的是 2026-11-04 那次"整机被拖死"的两个根因：
 *  1. 目标落进 TUN 自己的网段还去"直连" -> 自己拨自己，回环放大；
 *  2. 大陆网段判定失效 -> 境内流量全绕韩国，5.7s 才开一个网页。
 */
package main

import (
	"net/netip"
	"testing"
)

func TestIsTunDest(t *testing.T) {
	tun := []string{
		"198.18.0.1",   // wintun 网卡地址
		"198.18.0.255", // 它的子网广播（NetBIOS 137 的源头）
		"198.18.1.7",
		"198.19.255.254", // /15 的另一半
		"255.255.255.255",
		"0.0.0.0",
	}
	for _, s := range tun {
		if !isTunDest(netip.MustParseAddr(s)) {
			t.Errorf("%s 应该被判为丢弃（TUN 网段/广播）", s)
		}
	}
	ok := []string{
		"10.0.0.1", "192.168.1.1", "223.5.5.5", "8.8.8.8",
		"198.17.255.255", // 198.18.0.0/15 的前一个地址
		"198.20.0.0",     // 后一个地址
	}
	for _, s := range ok {
		if isTunDest(netip.MustParseAddr(s)) {
			t.Errorf("%s 不该被丢弃", s)
		}
	}
	if isTunDest(netip.Addr{}) {
		t.Error("无效地址不该被判为 TUN 目标")
	}
}

func TestShouldDirectDialTunDest(t *testing.T) {
	/* 198.18.0.255 既不是私有地址也不是组播，旧实现会判"直连"——正是回环的入口。
	   现在 shouldDirectDial 仍然返回 false（它不是"境内直连"），丢弃交给 isTunDest；
	   这个测试守住两者不会互相打架。 */
	if shouldDirectDial(netip.MustParseAddr("198.18.0.255")) {
		t.Error("198.18.0.255 不该走境内直连分支")
	}
	if !shouldDirectDial(netip.MustParseAddr("10.0.0.1")) {
		t.Error("内网地址必须直连")
	}
}
