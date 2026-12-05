package main

import (
	"net/netip"
	"testing"
)

// 目标集已覆盖的段不该被重复补；没覆盖的必须补出来。
func TestPrefixesNotCovered(t *testing.T) {
	cur := []netip.Prefix{
		netip.MustParsePrefix("23.45.138.0/24"),
		netip.MustParsePrefix("52.119.160.0/20"), // 覆盖 52.119.160.0 ~ 52.119.175.255
	}
	want := []netip.Prefix{
		netip.MustParsePrefix("23.45.138.0/24"),  // 已有
		netip.MustParsePrefix("52.119.161.0/24"), // 被 /20 覆盖
		netip.MustParsePrefix("52.192.126.0/24"), // 缺
		netip.MustParsePrefix("18.138.38.0/24"),  // 缺
	}
	got := prefixesNotCovered(cur, want)
	if len(got) != 2 {
		t.Fatalf("应只补 2 段，实际 %d 段：%v", len(got), got)
	}
	set := map[string]bool{}
	for _, p := range got {
		set[p.String()] = true
	}
	for _, need := range []string{"52.192.126.0/24", "18.138.38.0/24"} {
		if !set[need] {
			t.Errorf("漏补 %s（实际 %v）", need, got)
		}
	}
}

// 空目标集时，want 全部要补。
func TestPrefixesNotCoveredEmptyCurrent(t *testing.T) {
	got := prefixesNotCovered(nil, []netip.Prefix{
		netip.MustParsePrefix("52.192.126.0/24"),
	})
	if len(got) != 1 {
		t.Fatalf("空目标集时应全补，实际 %v", got)
	}
}

/*
white list 语义：只认具名项，`*.*` 不放行任意进程。

这条测试锁的是一个刻意的"违反字面语义"的决定 —— 见 proclist.go isGameProc
注释：真按任意进程补路由就退回整机境外加速了。
*/
func TestIsGameProcNamedOnly(t *testing.T) {
	setGameProcs("partyanimals.exe,steamwebhelper.exe,EALink.exe")
	t.Cleanup(func() { setGameProcs("") })

	if !isGameProc("PartyAnimals.exe") {
		t.Error("大小写不同也应该命中")
	}
	if !isGameProc("steamwebhelper.exe") {
		t.Error("具名项应该命中")
	}
	if isGameProc("chrome.exe") {
		t.Error("名单外进程不该命中")
	}
	if !gameProcKnown() {
		t.Error("有具名项时 gameProcKnown 应为 true")
	}

	// 带 *.* 时依然只认具名项
	setGameProcs("*.*,partyanimals.exe")
	if isGameProc("chrome.exe") {
		t.Error("带 *.* 时也不该把任意进程当游戏")
	}
	if !isGameProc("partyanimals.exe") {
		t.Error("带 *.* 时具名项仍应命中")
	}

	// 只有 *.* 时：peerwatch 不工作（宁可不动也不误伤）
	setGameProcs("*.*")
	if gameProcKnown() {
		t.Error("只有 *.* 时 gameProcKnown 应为 false")
	}
	if isGameProc("any.exe") {
		t.Error("只有 *.* 时不应放行任意进程")
	}
}

// 扫描本身不能崩（真实表随机器变化，断言只看"不 panic、结果自洽"）。
func TestScanGamePeersDoesNotPanic(t *testing.T) {
	setGameProcs("definitely-not-running-xyz.exe")
	t.Cleanup(func() { setGameProcs("") })
	sc := (&Core{}).scanGamePeers()
	if len(sc.Prefixes) != 0 {
		t.Logf("意外命中 %v", sc.Prefixes)
	}
}

// 哪些对端可以被拉进隧道。每一条排除项都有对应的事故场景，见 peerRoutable 注释。
func TestPeerRoutable(t *testing.T) {
	node := netip.MustParseAddr("101.36.69.45")
	cases := []struct {
		ip   string
		want bool
		why  string
	}{
		{"52.192.126.159", true, "AWS 东京，猛兽派对后端，正是要加速的"},
		{"18.138.38.140", true, "AWS 新加坡"},
		{"101.36.69.45", false, "节点自己：拉进隧道等于中继绕回 TUN，死锁"},
		{"113.125.209.1", false, "境内：加速器只该加速跨境流量"},
		{"10.0.0.209", false, "内网"},
		{"127.0.0.1", false, "回环"},
		{"198.18.0.1", false, "TUN 自己的地址空间"},
		{"0.0.0.0", false, "未指定"},
	}
	for _, c := range cases {
		got := peerRoutable(netip.MustParseAddr(c.ip), node)
		if got != c.want {
			t.Errorf("%s（%s）：want %v got %v", c.ip, c.why, c.want, got)
		}
	}
}
