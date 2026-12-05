/*
 * device_test.go - 设备标记与"按设备精准加速"的单元测试
 *
 * 覆盖三件容易回归的事：
 *  1. 设备 key 归一（MAC 优先，DHCP 换 IP 也不换 key）；
 *  2. 手动标记优先于自动猜测，且能清除；
 *  3. 隧道来源白名单（绑定设备后只放行它 + 回环）。
 */
package main

import "testing"

func TestDeviceKeyPrefersMAC(t *testing.T) {
	if got := deviceKey("3C:7C:3F:81:0A:2B", "10.0.0.107"); got != "3c:7c:3f:81:0a:2b" {
		t.Fatalf("有 MAC 时应以小写 MAC 为 key，got %q", got)
	}
	if got := deviceKey("", "10.0.0.107"); got != "ip:10.0.0.107" {
		t.Fatalf("无 MAC 时应回落到 ip:，got %q", got)
	}
	if got := deviceKey("00:00:00:00:00:00", "10.0.0.107"); got != "ip:10.0.0.107" {
		t.Fatalf("全零 MAC 视为无效，got %q", got)
	}
}

func TestDeviceMarkOverridesGuess(t *testing.T) {
	devSetMarks(nil)
	d := deviceUpsert("10.0.0.107", "3c:7c:3f:81:0a:2b", "DESKTOP-ABC", "")
	if d.Manual {
		t.Fatalf("未标记时不应是 manual")
	}
	before := d.Kind // 自动猜测（这台 OUI 不在简表里，通常 unknown 或 pc）

	// 手动标成 Switch：类型必须盖过自动猜测
	devSetMarks(map[string]DeviceMark{"3c:7c:3f:81:0a:2b": {Name: "客厅 Switch", Kind: "switch"}})
	d = deviceUpsert("10.0.0.107", "3c:7c:3f:81:0a:2b", "DESKTOP-ABC", "")
	if d.Kind != "switch" || d.Name != "客厅 Switch" || !d.Manual {
		t.Fatalf("手动标记未生效：kind=%q name=%q manual=%v（原自动=%q）", d.Kind, d.Name, d.Manual, before)
	}

	// 清除标记：回到自动识别
	devSetMarks(nil)
	d = deviceUpsert("10.0.0.107", "3c:7c:3f:81:0a:2b", "DESKTOP-ABC", "")
	if d.Manual || d.Name != "" || d.Kind == "switch" {
		t.Fatalf("清除标记后应回到自动识别：kind=%q name=%q manual=%v", d.Kind, d.Name, d.Manual)
	}

	// 只标类型、不填名字，也算手动标记
	devSetMarks(map[string]DeviceMark{"3c:7c:3f:81:0a:2b": {Kind: "ps"}})
	d = deviceUpsert("10.0.0.107", "3c:7c:3f:81:0a:2b", "", "")
	if d.Kind != "ps" || !d.Manual {
		t.Fatalf("只标记类型也应生效：kind=%q manual=%v", d.Kind, d.Manual)
	}
	devSetMarks(nil)
}

func TestNormalizeKind(t *testing.T) {
	cases := map[string]string{
		"ps": "ps", "xbox": "xbox", "switch": "switch", "console": "console",
		"pc": "pc", "phone": "phone", "tv": "tv", "unknown": "unknown",
		"": "unknown", "hack": "unknown",
	}
	for in, want := range cases {
		if got := normalizeKind(in); got != want {
			t.Fatalf("normalizeKind(%q)=%q，期望 %q", in, got, want)
		}
	}
	if validKind("hack") || !validKind("ps") {
		t.Fatalf("validKind 判定错误")
	}
}

// 精准加速的核心：绑定设备后，隧道只放行这台设备与本机回环
func TestAllowSourceRestrictsToDevice(t *testing.T) {
	if !allowSource("10.0.0.107", "") {
		t.Fatalf("未绑定设备时不应限制来源")
	}
	if !allowSource("10.0.0.107", "10.0.0.107") {
		t.Fatalf("绑定的设备本身必须放行")
	}
	if allowSource("10.0.0.108", "10.0.0.107") {
		t.Fatalf("同网段其它设备必须被拒绝（否则就是全局代理，不是精准加速）")
	}
	if !allowSource("127.0.0.1", "10.0.0.107") {
		t.Fatalf("本机回环始终放行（路由器自身/本地调试）")
	}
	if !allowSource("::1", "10.0.0.107") {
		t.Fatalf("IPv6 回环也应放行")
	}
}
