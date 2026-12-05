package main

import (
	"fmt"
	"testing"
)

// TestLookupIPs: 用真实节点 IP 验证 ip2region 归属（入口 IP vs 出口 IP 的国家差异）
func TestLookupIPs(t *testing.T) {
	initNodeNamer("data")
	if nodeNamer == nil {
		t.Fatal("ip2region.xdb 未加载")
	}
	ips := []string{
		"180.163.31.105", // 节点1 入口
		"140.207.177.12", // 节点1 第2个IP
		"120.204.3.90",   // 节点1 第3个IP
		"117.68.17.176",  // 节点2 入口
		"112.132.39.90",  // 节点2 第2个IP
		"39.145.24.218",  // 节点2 第3个IP
		"183.36.34.78",   // 节点3 入口
		"211.95.155.10",  // 节点3 第2个IP
		"120.241.234.46", // 节点3 第3个IP
		"211.100.11.152", // 美服节点（jxdl211.100.11.179 同段）
		"101.36.69.37",   // 欧服节点同段
		"140.248.73.175", // 欧服节点同段
		"183.47.96.238",  // 欧服节点（web 截图）
	}
	for _, ip := range ips {
		place, isp := lookupISP(ip)
		fmt.Printf("%-16s -> 地区=%q 运营商=%q\n", ip, place, isp)
	}
}
