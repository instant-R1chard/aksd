//go:build windows

package main

import (
	"net"
	"net/netip"
	"os"
	"testing"
)

// TestPushRoutesDiagnose：路由下发 API 的参数/结构体自检。
//
// 非管理员运行时预期拿到 0x80070005（拒绝访问）——这说明行结构通过了内核的
// 参数校验，只是权限不够。若拿到 0x80070057（参数无效）或 0x80070490（找不到），
// 那才是我们要担心的情况：MibIpForwardRow2 的布局/字段填错了。
//
// 默认跳过，因为它在管理员下会真的往路由表写一条（TEST-NET-3，无害）。
func TestPushRoutesDiagnose(t *testing.T) {
	if os.Getenv("AKD_ROUTE_DIAG") != "1" {
		t.Skip("设置 AKD_ROUTE_DIAG=1 才运行")
	}
	if err := loadIphlpapi(); err != nil {
		t.Fatalf("加载 iphlpapi 失败：%v", err)
	}
	idx := uint32(1)
	if ifc, err := net.InterfaceByName("akd0"); err == nil && ifc != nil {
		idx = uint32(ifc.Index)
	}
	// 203.0.113.0/24 = TEST-NET-3，专供文档/测试，不会与真实流量冲突
	pfx := []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}
	n, err := pushRoutes(idx, pfx, netip.MustParseAddr("198.18.0.1"), 1)
	t.Logf("接口索引=%d 成功=%d err=%v", idx, n, err)
	if err != nil {
		t.Logf("判读：0x80070005=拒绝访问(正常，非管理员)；0x80070057=参数无效(结构体布局有问题)")
	}
	if n > 0 {
		deleted := deleteRoutes(idx, pfx, netip.MustParseAddr("198.18.0.1"), 1)
		t.Logf("已清理测试路由 %d 条", deleted)
	}
}
