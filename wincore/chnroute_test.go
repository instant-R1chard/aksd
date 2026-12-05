package main

import (
	"net/netip"
	"testing"
)

// TestChinaIPCoverage：分流表的覆盖度与误判检查（数据源变了会立刻发现）
func TestChinaIPCoverage(t *testing.T) {
	cases := []struct {
		ip   string
		want bool
		why  string
	}{
		{"114.114.114.114", true, "南京信风公共 DNS"},
		{"223.5.5.5", true, "阿里公共 DNS"},
		{"119.29.29.29", true, "腾讯公共 DNS"},
		{"202.96.134.133", true, "深圳电信 DNS"},
		{"113.250.0.208", true, "加速节点（重庆电信）"},
		{"180.101.49.12", true, "百度"},
		{"8.8.8.8", false, "Google DNS"},
		{"1.1.1.1", false, "Cloudflare"},
		{"43.131.232.53", false, "韩国出口（腾讯云首尔）"},
		{"104.16.0.1", false, "Cloudflare CDN"},
		{"23.45.0.1", false, "Akamai"},
		{"10.0.0.209", false, "私有地址不在 chnroute 里（由 shouldDirectDial 处理）"},
	}
	for _, c := range cases {
		ip := netip.MustParseAddr(c.ip)
		if got := isChinaIP(ip); got != c.want {
			t.Errorf("isChinaIP(%s)=%v want %v (%s)", c.ip, got, c.want, c.why)
		}
	}
}

// TestShouldDirectDial：内网/国内直连，境外走隧道
func TestShouldDirectDial(t *testing.T) {
	direct := []string{"127.0.0.1", "10.0.0.1", "192.168.1.1", "172.16.0.1", "169.254.1.1", "114.114.114.114", "223.5.5.5"}
	for _, s := range direct {
		if !shouldDirectDial(netip.MustParseAddr(s)) {
			t.Errorf("shouldDirectDial(%s)=false want true", s)
		}
	}
	tunnel := []string{"8.8.8.8", "43.131.232.53", "104.16.0.1", "2001:4860:4860::8888"}
	for _, s := range tunnel {
		if shouldDirectDial(netip.MustParseAddr(s)) {
			t.Errorf("shouldDirectDial(%s)=true want false", s)
		}
	}
}

// TestChnRangesLoaded：映射表必须真的加载出区间（防止 embed 失效静默变空）
func TestChnRangesLoaded(t *testing.T) {
	rs := loadChnRanges()
	if len(rs) < 500 {
		t.Fatalf("chnroute 区间数=%d，明显过少（embed 或解析失败？）", len(rs))
	}
	t.Logf("chnroute 合并后区间数=%d", len(rs))
}
