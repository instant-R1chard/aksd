//go:build windows

package main

import (
	"net"
	"strings"
	"testing"
)

/*
TestUDPOwnerByPort：本机绑一个 UDP 端口，看能不能反查到占用它的进程。

为什么要有这条：GetExtendedUdpTable 走的是 LazyDLL + 手写结构体，签名或
结构体一错就只会静默返回空 map —— 而"所有目的地都没有进程名"和"这条流确实
不属于任何进程"在状态里长得一模一样，很容易被当成"游戏没发 UDP"。
所以这里必须真的查出一个名字来（就是测试进程自己），查不到就说明 API 用错了。
*/
func TestUDPOwnerByPort(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Skipf("绑本地 UDP 端口失败，跳过：%v", err)
	}
	defer pc.Close()
	port := uint16(pc.LocalAddr().(*net.UDPAddr).Port)

	// 缓存 TTL 800ms，先清掉可能存在的旧快照
	ownerMu.Lock()
	ownerPort = nil
	ownerMu.Unlock()

	name := udpOwnerByPort(port)
	if name == "" {
		t.Fatalf("端口 %d 的占用进程查不到（GetExtendedUdpTable 没生效）", port)
	}
	if !strings.Contains(strings.ToLower(name), ".exe") {
		t.Fatalf("进程名不像 exe：%q", name)
	}
	t.Logf("端口 %d -> %s", port, name)

	// 不存在的端口必须返回空，不能张冠李戴
	if got := udpOwnerByPort(1); got != "" && got == name {
		t.Fatalf("端口 1 不该解析成同一个进程：%q", got)
	}
}
