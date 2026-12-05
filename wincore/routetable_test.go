/*
 * routetable_test.go - 游戏路由表的解析与清洗
 *
 * 这些断言都对应真实数据里的坑：
 *   - 游戏表里有 /4 这种跨度包含私网的段（不能整条下发，也不能整条丢弃）；
 *   - 有大陆段（游戏有国服/CDN），下发前必须扣掉；
 *   - 表尾可能带空条目、混入 IPv6。
 */
package main

import (
	"encoding/json"
	"net/netip"
	"os"
	"testing"
)

func mustPrefix(t *testing.T, s string) netip.Prefix {
	t.Helper()
	p, err := netip.ParsePrefix(s)
	if err != nil {
		t.Fatalf("解析 %s 失败：%v", s, err)
	}
	return p
}

func TestParseRouteTable(t *testing.T) {
	raw := " 23.45.138.0/24, 23.2.11.0/24 ,, 2001:db8::/32 ,not-a-cidr,"
	rs, bad := parseRouteTable(raw)
	if len(rs) != 2 {
		t.Fatalf("区间数 = %d，期望 2", len(rs))
	}
	// IPv6 与非法条目都应计入 bad
	if bad != 2 {
		t.Fatalf("bad = %d，期望 2（IPv6 + 非法）", bad)
	}
}

func TestSubtractRanges(t *testing.T) {
	// [0, 255] - [64, 127] = [0,63] + [128,255]
	a := []ipRange{{0, 255}}
	b := []ipRange{{64, 127}}
	got := subtractRanges(a, b)
	if len(got) != 2 || got[0] != (ipRange{0, 63}) || got[1] != (ipRange{128, 255}) {
		t.Fatalf("中间挖洞结果不对：%+v", got)
	}

	// 尾部边界：被 0xFFFFFFFF 覆盖时必须整段消失（uint32 溢出的经典坑）
	got = subtractRanges([]ipRange{{100, ^uint32(0)}}, []ipRange{{50, ^uint32(0)}})
	if len(got) != 0 {
		t.Fatalf("整段被覆盖后应为空，实际 %+v", got)
	}

	// 完全不重叠
	got = subtractRanges([]ipRange{{100, 200}}, []ipRange{{300, 400}})
	if len(got) != 1 || got[0] != (ipRange{100, 200}) {
		t.Fatalf("无交集应原样保留：%+v", got)
	}
}

func TestCleanGameRoutesDropsReservedAndChina(t *testing.T) {
	// 23.45.138.0/24：境外（Steam 商店 CDN），应保留
	// 202.89.232.0/21：大陆（bing 所在段，chnroute 已含），应剔除
	// 10.0.0.0/8：私网，应剔除
	// 0.0.0.0/4：跨私网的大段，应「部分保留」——这正是不能整条丢/整条留的地方
	raw := "23.45.138.0/24,202.89.232.0/21,10.0.0.0/8,0.0.0.0/4"
	st := cleanGameRoutes(raw)
	if len(st.List) == 0 {
		t.Fatal("清洗后不该为空")
	}

	has := func(ip string) bool {
		a, err := netip.ParseAddr(ip)
		if err != nil {
			t.Fatalf("解析 %s 失败：%v", ip, err)
		}
		return prefixesCover(st.List, a)
	}
	if !has("23.45.138.131") {
		t.Error("境外目标 23.45.138.131 被误删")
	}
	if has("202.89.233.100") {
		t.Error("大陆目标 202.89.233.100 应被剔除（否则 bing 会绕出国）")
	}
	if has("10.1.2.3") {
		t.Error("私网 10.1.2.3 应被剔除")
	}
	// 0.0.0.0/4 里 1.0.1.0 是境外（Cloudflare），应保留
	if !has("1.0.1.0") {
		t.Error("0.0.0.0/4 的境外部分应保留（说明做了区间减法而不是整条丢弃）")
	}
}

func TestUnionPrefixesMerges(t *testing.T) {
	a := []netip.Prefix{mustPrefix(t, "23.45.138.0/25"), mustPrefix(t, "23.45.138.128/25")}
	b := []netip.Prefix{mustPrefix(t, "23.45.139.0/24")}
	got := unionPrefixes(a, b)
	// 两个 /25 合成 /24；再与相邻 /24 合成 /23
	if len(got) != 1 || got[0].String() != "23.45.138.0/23" {
		t.Fatalf("合并结果 = %v，期望 23.45.138.0/23", got)
	}
	// 子集不应让结果变大
	got = unionPrefixes([]netip.Prefix{mustPrefix(t, "23.45.0.0/16")}, []netip.Prefix{mustPrefix(t, "23.45.138.0/24")})
	if len(got) != 1 || got[0].String() != "23.45.0.0/16" {
		t.Fatalf("子集并集 = %v，期望 23.45.0.0/16", got)
	}
}

/*
TestSteamStoreCoveredByRealTable：用真实缓存（data/routetable/22.json）回归
"商店必须被覆盖"这件事。

这条测试锁住的是 2026-11-04 04:00 那次定位：Steam 商店表 1006 条里没有
store 实际使用的 23.45.138.0/24，纯按表下发 → 连接走 Ethernet0 → 出口中国
→ 商店判区 CN、货币 CNY。修法是清洗时把采样段提升到 /16（promoteTo16）。

任何人删掉 promoteTo16、或把 chnroute 表换成过度收窄的版本，这条会立刻红。
没有缓存文件时跳过（CI/新机器上没有历史数据）。
*/
func TestSteamStoreCoveredByRealTable(t *testing.T) {
	b, err := os.ReadFile("data/routetable/22.json")
	if err != nil {
		t.Skip("没有 Steam 商店的真实缓存（data/routetable/22.json），跳过")
	}
	var f gameRouteFile
	if json.Unmarshal(b, &f) != nil || f.Raw == "" {
		t.Skip("缓存内容不可用（空表或格式变化），跳过")
	}
	st := cleanGameRoutes(f.Raw)
	if len(st.List) == 0 {
		t.Fatal("清洗后目标集为空")
	}
	if !prefixesCover(st.List, netip.MustParseAddr("23.45.138.131")) {
		t.Fatal("store.steampowered.com 的 CDN 段 23.45.138.131 没进目标集：" +
			"promoteTo16 被去掉、或 chnroute 把它排除了，商店会直连判区 CN")
	}
	if prefixesCover(st.List, netip.MustParseAddr("202.89.233.100")) {
		t.Fatal("cn.bing.com 的 202.89.233.100 不该进目标集（会 403）")
	}
	t.Logf("Steam 商店：原始 %d 条 → 目标 %d 段（约 %.1f 万地址）",
		st.Raw, st.Prefixes, float64(st.Addrs)/10000)
}
