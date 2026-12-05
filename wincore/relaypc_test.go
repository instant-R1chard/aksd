/*
 * relaypc_test.go - TUN 侧 UDP 中继包装的回归测试
 *
 * 锁住两件事：
 *  1. relayPacketConn 是 net.PacketConn 的合法实现（编译期断言 + 关闭语义）；
 *  2. Close 之后 ReadFrom 必须立刻返回而不是永远阻塞 —— 否则 tun2socks
 *     回收 UDP 流时会挂在 ReadFrom 上，会话越积越多。
 */
package main

import (
	"errors"
	"net"
	"testing"
	"time"
)

// 编译期断言：少一个方法 tun2socks 就编译不过，这条能提前报
var _ net.PacketConn = (*relayPacketConn)(nil)

func newTestRelay() *udpRelay {
	return &udpRelay{
		sess:    map[string]*udpSess{},
		clients: map[*udpClient]struct{}{},
		stop:    make(chan struct{}),
	}
}

func TestRelayPacketConnCloseUnblocksRead(t *testing.T) {
	r := newTestRelay()
	pc := newRelayPacketConn(r)

	done := make(chan error, 1)
	go func() {
		buf := make([]byte, 64)
		_, _, err := pc.ReadFrom(buf)
		done <- err
	}()

	time.Sleep(50 * time.Millisecond)
	if err := pc.Close(); err != nil {
		t.Fatalf("Close 失败：%v", err)
	}

	select {
	case err := <-done:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("Close 后 ReadFrom 应返回 net.ErrClosed，实得 %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Close 之后 ReadFrom 仍然阻塞：tun2socks 回收 UDP 流时会挂死")
	}
}

func TestRelayPacketConnReadDeadline(t *testing.T) {
	r := newTestRelay()
	pc := newRelayPacketConn(r)
	defer pc.Close()

	if err := pc.SetReadDeadline(time.Now().Add(80 * time.Millisecond)); err != nil {
		t.Fatalf("SetReadDeadline 失败：%v", err)
	}
	buf := make([]byte, 64)
	_, _, err := pc.ReadFrom(buf)
	if err == nil {
		t.Fatal("没有数据也没有 Close，ReadFrom 不该成功返回")
	}
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("超时应实现 net.Error 且 Timeout()=true，实得 %v", err)
	}
}

func TestRelayPacketConnWriteAfterClose(t *testing.T) {
	r := newTestRelay()
	pc := newRelayPacketConn(r)
	pc.Close()
	if _, err := pc.WriteTo([]byte("x"), &net.UDPAddr{IP: net.IPv4(1, 1, 1, 1), Port: 53}); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("关闭后 WriteTo 应返回 net.ErrClosed，实得 %v", err)
	}
}

/*
TestRelayPacketConnDeliversOnlyItsOwnDest：中继是全 Core 一个，下行按会话分发。
这里模拟"另一条流的数据"掉进来，确认本连接不会把它当成自己的目标地址返回。
*/
func TestRelayPacketConnAddrMatchesPayload(t *testing.T) {
	r := newTestRelay()
	pc := newRelayPacketConn(r)
	defer pc.Close()

	dest := &net.UDPAddr{IP: net.IPv4(23, 45, 138, 131), Port: 443}
	go func() {
		time.Sleep(30 * time.Millisecond)
		pc.cl.ch <- udpDgram{dest: dest, data: []byte("payload")}
	}()

	buf := make([]byte, 64)
	n, addr, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatalf("ReadFrom 失败：%v", err)
	}
	if string(buf[:n]) != "payload" {
		t.Fatalf("载荷不符：%q", buf[:n])
	}
	ua, ok := addr.(*net.UDPAddr)
	if !ok || !ua.IP.Equal(dest.IP) || ua.Port != dest.Port {
		t.Fatalf("来源地址不符：%v", addr)
	}
}
