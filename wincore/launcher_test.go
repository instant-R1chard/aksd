/*
 * launcher_test.go - 启动器表与域名后缀匹配
 *
 * 这两条规则决定"加速一个游戏时，平台自身的流量跟不跟进来"：
 *   - 启动 URI 必须严格前缀匹配，不能把 "notsteam://" 认成 Steam；
 *   - 域名后缀必须按标签边界匹配，否则 evilsteampowered.com 会被当成
 *     Steam 平台域名拖进隧道（这是最容易写错的一行）。
 */
package main

import (
	"net/netip"
	"testing"
)

func TestLauncherFor(t *testing.T) {
	cases := []struct {
		startup string
		want    string
	}{
		{"steam://rungameid/1260320", "Steam 平台"},
		{"STEAM://rungameid/1", "Steam 平台"},
		{"com.epicgames.launcher://apps/Foo", "Epic 平台"},
		{"uplay://launch/123/0", "Ubisoft Connect"},
		{"", ""},
		{"notsteam://x", ""},        // 前缀必须对齐，不能子串匹配
		{"https://example.com", ""}, // 普通网址不是启动器
	}
	for _, c := range cases {
		ld := launcherFor(c.startup)
		got := ""
		if ld != nil {
			got = ld.display
		}
		if got != c.want {
			t.Errorf("launcherFor(%q) = %q，期望 %q", c.startup, got, c.want)
		}
	}
}

func TestHostMatchesSuffix(t *testing.T) {
	steam := []string{"steampowered.com", "steamcommunity.com"}
	cases := []struct {
		host string
		want bool
	}{
		{"store.steampowered.com", true},
		{"steampowered.com", true},
		{"api.steampowered.com.", true}, // 尾点应被容忍
		{"STORE.STEAMPOWERED.COM", true},
		{"steamcommunity.com", true},
		{"evilsteampowered.com", false}, // 关键：不能在标签中间匹配
		{"steampowered.com.evil.net", false},
		{"", false},
		{"example.com", false},
	}
	for _, c := range cases {
		if got := hostMatchesSuffix(c.host, steam); got != c.want {
			t.Errorf("hostMatchesSuffix(%q) = %v，期望 %v", c.host, got, c.want)
		}
	}
}

/*
TestPlatformCompanionCoversStore：这是 2026-11-04 那次"加速猛兽派对，Steam
商店还是国区"的最小复现。

前提：猛兽派对（game 305）的表只有 AWS GameLift 的段（18.x / 3.x / 34.x…），
Steam 商店的 23.45.x 一条都没有 —— 所以"邻域外推"在这个场景下必然失效。
结论：必须靠平台伴随，按域名后缀把 store 收进来。少任何一环，商店就直连判区 CN。
*/
func TestPlatformCompanionCoversStore(t *testing.T) {
	// 用真实表里的两个代表段构造目标集
	cur := []ipRange{
		{start: ipv4ToU32([4]byte{18, 136, 0, 0}), end: ipv4ToU32([4]byte{18, 136, 255, 255})},
		{start: ipv4ToU32([4]byte{3, 82, 0, 0}), end: ipv4ToU32([4]byte{3, 82, 255, 255})},
	}
	storeIP := netipMustAddr(t, "23.45.138.131")

	if sameFamily(cur, storeIP) {
		t.Fatal("前提不成立：AWS 段和 23.45.x 不该共享 /16")
	}

	ld := launcherFor("steam://rungameid/1260320")
	if ld == nil {
		t.Fatal("steam:// 启动的游戏没有匹配到启动器")
	}
	for _, h := range []string{
		"store.steampowered.com",
		"api.steampowered.com",
		"steamcommunity.com",
		"cdn.akamai.steamstatic.com",
		"dl.steamcontent.com",
	} {
		if !hostMatchesSuffix(h, ld.suffix) {
			t.Errorf("%s 没有被平台伴随覆盖 —— 加速游戏时它会直连", h)
		}
	}
	if hostMatchesSuffix("www.baidu.com", ld.suffix) ||
		hostMatchesSuffix("store.steampowered.com.cn", ld.suffix) {
		t.Error("平台伴随误伤：不该匹配无关域名")
	}
}

func netipMustAddr(t *testing.T, s string) netip.Addr {
	t.Helper()
	a, err := netip.ParseAddr(s)
	if err != nil {
		t.Fatalf("解析 %s 失败：%v", s, err)
	}
	return a
}
