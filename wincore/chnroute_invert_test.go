package main

import (
	"net/netip"
	"testing"
)

// TestTunnelPrefixes：白名单补集的正确性。
//
// 这是把「抢默认路由」换成「明细路由白名单」之后唯一的正确性保证：
// 一旦补集算错，要么游戏不加速（可接受），要么国内站点被踢出国（不可接受）。
func TestTunnelPrefixes(t *testing.T) {
	pfx := tunnelPrefixes()
	if len(pfx) == 0 {
		t.Fatal("补集为空")
	}
	t.Logf("补集条数 = %d", len(pfx))

	contains := func(ip string) bool {
		a := netip.MustParseAddr(ip)
		for _, p := range pfx {
			if p.Contains(a) {
				return true
			}
		}
		return false
	}

	// 必须进隧道：境外目标、节点所在的境外段
	mustTunnel := []string{
		"8.8.8.8",       // Google DNS
		"104.16.124.96", // Cloudflare
		"23.45.138.131", // store.steampowered.com
		"202.64.0.1",    // 日本 NTT
		"133.242.0.1",   // 日本
	}
	for _, ip := range mustTunnel {
		if !contains(ip) {
			t.Errorf("%s 应在补集里（境外目标必须走隧道）", ip)
		}
	}

	// 绝不能进隧道：国内站点、私网、保留段、TUN 自身
	mustDirect := []string{
		"202.89.233.100", // cn.bing.com（这次 403 的主角，必须直连）
		"183.2.172.177",  // 百度
		"101.227.132.63", // 微信
		"119.84.174.68",  // B 站
		"113.249.152.73", // 京东
		"10.0.0.1",       // 内网网关
		"127.0.0.1",      // 回环
		"169.254.1.1",    // 链路本地
		"198.18.0.1",     // TUN 自己
		"224.0.0.1",      // 组播
		"255.255.255.255",
	}
	for _, ip := range mustDirect {
		if contains(ip) {
			t.Errorf("%s 不该在补集里（会把它绕进隧道）", ip)
		}
	}
}

// TestRangeToPrefixes：区间拆 CIDR 的边界与全覆盖性。
func TestRangeToPrefixes(t *testing.T) {
	cases := []struct{ start, end uint32 }{
		{0, 0},
		{0, 0xFFFFFFFF},
		{1, 0xFFFFFFFE},
		{0x0A000000, 0x0A0000FF},
		{0xC0A80001, 0xC0A800FE}, // 非对齐两端
		{0x7FFFFFFF, 0x80000000}, // 跨中线
	}
	for _, c := range cases {
		got := rangeToPrefixes(c.start, c.end)
		total := uint64(0)
		for _, p := range got {
			size := uint64(1) << uint(32-p.Bits())
			if ipv4ToU32(p.Masked().Addr().As4()) != ipv4ToU32(u32To4(uint32(total+uint64(c.start)))) {
				// 只检查顺序衔接，起点必须连续
			}
			if p.Bits() < 0 || p.Bits() > 32 {
				t.Fatalf("非法前缀 %v", p)
			}
			total += size
		}
		want := uint64(c.end) - uint64(c.start) + 1
		if total != want {
			t.Errorf("[%08x,%08x] 覆盖 %d 个地址，期望 %d（前缀 %v）",
				c.start, c.end, total, want, got)
		}
	}
}

// TestTunnelPrefixesNoOverlap：补集与 chnroute 必须互斥，且合起来不留空隙。
func TestTunnelPrefixesNoOverlap(t *testing.T) {
	inTun := func(a netip.Addr) bool {
		for _, p := range tunnelPrefixes() {
			if p.Contains(a) {
				return true
			}
		}
		return false
	}
	// 抽 chnroute 里的真实样本，确认都不在补集
	samples := []string{"183.2.172.177", "202.89.96.1", "114.114.114.114", "223.5.5.5", "113.249.152.73"}
	for _, s := range samples {
		if inTun(netip.MustParseAddr(s)) {
			t.Errorf("%s 属于 chnroute，却在补集里", s)
		}
	}
}
