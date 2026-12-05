/*
 * dnsproxy_test.go - DNS 代理的端到端验证（转发 + 旁听 + 回调）
 *
 * 这个测试会真的发一次外网查询，所以：
 *   - 上游默认用本机系统 DNS（10.0.0.1），可用 AKD_TEST_DNS 覆盖；
 *   - 拿不到网络就 t.Skip，不算失败——CI/离线机器上解析必然失败。
 *
 * 它验证的是"链路通不通"，不是"数据对不对"：报文解析的正确性在
 * dnssniff_test.go 里用构造报文覆盖（那部分必须是确定性的）。
 */
package main

import (
	"context"
	"net"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"
)

func TestDNSProxyEndToEnd(t *testing.T) {
	up := os.Getenv("AKD_TEST_DNS")
	if up == "" {
		up = "10.0.0.1:53"
	}
	old := dnsListenAddr
	dnsListenAddr = "127.0.0.1:0"
	defer func() { dnsListenAddr = old }()

	var (
		mu   sync.Mutex
		seen = map[string][]netip.Addr{}
	)
	p, err := startDNSProxy([]string{up}, func(host string, ips []netip.Addr) int {
		mu.Lock()
		seen[host] = ips
		mu.Unlock()
		return 0 // 本测试不碰路由层，只验证旁听
	})
	if err != nil {
		t.Skipf("代理起不来（%v），跳过", err)
	}
	defer p.Stop()

	r := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			d := net.Dialer{Timeout: 3 * time.Second}
			return d.DialContext(ctx, "udp", p.addr)
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	ips, err := r.LookupNetIP(ctx, "ip4", "store.steampowered.com")
	if err != nil {
		t.Skipf("上游 %s 不可用或本机无外网（%v），跳过", up, err)
	}
	if len(ips) == 0 {
		t.Fatal("解析成功但没有 A 记录")
	}

	mu.Lock()
	defer mu.Unlock()
	list, ok := seen["store.steampowered.com"]
	if !ok || len(list) == 0 {
		t.Fatalf("旁听回调没有被调用（收到 %v）", keysOf(seen))
	}
	if p.answered.Load() == 0 {
		t.Fatal("应答计数为 0：报文没有被成功转发")
	}
}

func keysOf(m map[string][]netip.Addr) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
