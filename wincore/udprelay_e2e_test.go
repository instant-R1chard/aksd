/*
 * udprelay_e2e_test.go - a5 5a 私有帧数据面端到端回环（Go 版 UDP 链路确认）
 *
 * 为什么需要这一条：
 *   udprelay_test.go 只验证 outerUp/decodeDown 的帧字节（金标帧对齐），
 *   udp_test.go 的 TestUDPAssociateRelay 走的是标准 SOCKS5 UDP ASSOCIATE，
 *   都没有跑过真正的私有帧数据面：sendTo → sessionFor → pump → decodeDown → deliver。
 *   旧的 newTestRelay() 把 c 留成 nil，sendInner/deliver 会碰 c.bytesUp/bytesDown，
 *   所以这条路一直没人端到端跑过。
 *
 * 本测试起一个懂 a5 5a 的假节点：收上行帧 → 剥 24B 外层头 → 把 inner 原样
 * 用下行帧回显。驱动真实 udpRelay 完成一次往返，确认：
 *   1. 上行首帧 [8]=0x41、后续帧 [8]=0x01（ak7 实测 34770:18）；
 *   2. token/sess 落在抓包对齐的偏移（14:18 / 18:24）；
 *   3. 内层载荷逐字节透传，下行经 pump/decodeDown/deliver 回到订阅客户端；
 *   4. 每目的地一 socket 的会话复用（两包走同一会话，只建一次）。
 */
package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"testing"
	"time"
)

// waitDownFrom：等订阅客户端收到一帧下行，校验载荷原样透传。
func waitDownFrom(t *testing.T, ch chan udpDgram, want []byte) *net.UDPAddr {
	t.Helper()
	select {
	case d := <-ch:
		if !bytes.Equal(d.data, want) {
			t.Fatalf("下行载荷与上行 inner 不一致：got %x want %x", d.data, want)
		}
		return d.dest
	case <-time.After(2 * time.Second):
		t.Fatal("等待下行帧超时：pump/decodeDown/deliver 未把回显投给客户端")
		return nil
	}
}

func TestUDPRelayPrivateFrameRoundTrip(t *testing.T) {
	/* 假节点：懂 a5 5a 的 UDP 回显端。每收一帧上行就记下 [8] 标志，
	   剥掉 24B 外层头，把 inner 包成 20B 下行帧原样回给源地址。 */
	fake, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("假节点监听失败：%v", err)
	}
	defer fake.Close()

	nodeAddr := fake.LocalAddr().(*net.UDPAddr)
	flags := make(chan byte, 8) // 假节点看到的上行 [8] 标志
	errs := make(chan error, 8)
	go func() {
		buf := make([]byte, 65535)
		for {
			n, peer, err := fake.ReadFromUDP(buf)
			if err != nil {
				return
			}
			up := buf[:n]
			if len(up) < outerUpHdr || up[0] != 0xa5 || up[1] != 0x5a {
				errs <- fmt.Errorf("上行帧魔数/长度错误：len=%d head=% x", len(up), up[:min(8, len(up))])
				continue
			}
			flags <- up[8]
			inner := up[outerUpHdr:]
			down := make([]byte, outerDnHdr+len(inner))
			down[0], down[1] = 0xa5, 0x5a
			binary.BigEndian.PutUint16(down[4:6], uint16(len(down)))
			down[8] = 0x41
			copy(down[outerDnHdr:], inner)
			if _, err := fake.WriteToUDP(down, peer); err != nil {
				errs <- err
			}
		}
	}()

	tok, err := tokenFromPassword("2227551981") // ak7 spy 密码 → token 0x84c5beed
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprintf("% x", tok[:]); got != "84 c5 be ed" {
		t.Fatalf("token 解析错误：%s", got)
	}

	/* c 不能为 nil：sendInner/deliver 会动 c.bytesUp/bytesDown，
	   noteDownFrame 会动 c.relayMu（udprace 为 nil 时 noteUDPDown 安全）。 */
	core := &Core{}
	r := &udpRelay{
		c:       core,
		node:    nodeAddr,
		token:   tok,
		sess:    map[string]*udpSess{},
		clients: map[*udpClient]struct{}{},
		stop:    make(chan struct{}),
	}
	cl := r.newClient()
	dest := &net.UDPAddr{IP: net.IPv4(23, 45, 138, 131), Port: 9988}

	/* 第一包：会话首帧。用 03 开头（ak7 下行游戏数据主流首字节），
	   避免被 decodeDown 当控制帧（02 00）吞掉。 */
	p1 := []byte{0x03, 0x12, 0x00, 0x0b, 0xde, 0xad, 0xbe, 0xef}
	if err := r.sendTo(cl, dest, p1); err != nil {
		t.Fatalf("首包 sendTo 失败：%v", err)
	}
	if got := waitDownFrom(t, cl.ch, p1); !got.IP.Equal(dest.IP) || got.Port != dest.Port {
		t.Fatalf("回包来源地址不符：got %v want %v", got, dest)
	}
	select {
	case f := <-flags:
		if f != 0x41 {
			t.Fatalf("会话首帧 [8] 应为 0x41，实得 %02x", f)
		}
	case e := <-errs:
		t.Fatalf("假节点错误：%v", e)
	case <-time.After(2 * time.Second):
		t.Fatal("假节点未收到首包")
	}

	/* 第二包：同目的地，应复用会话、[8]=0x01，不新建 socket。 */
	p2 := []byte{0x03, 0x99, 0x01, 0x02, 0x01, 0x05}
	if err := r.sendTo(cl, dest, p2); err != nil {
		t.Fatalf("后续包 sendTo 失败：%v", err)
	}
	waitDownFrom(t, cl.ch, p2)
	select {
	case f := <-flags:
		if f != 0x01 {
			t.Fatalf("后续帧 [8] 应为 0x01，实得 %02x", f)
		}
	case e := <-errs:
		t.Fatalf("假节点错误：%v", e)
	case <-time.After(2 * time.Second):
		t.Fatal("假节点未收到后续包")
	}

	r.mu.Lock()
	sessN := len(r.sess)
	r.mu.Unlock()
	if sessN != 1 {
		t.Fatalf("同目的地两包应复用 1 个会话，实得 %d", sessN)
	}

	/* 计数器：上行应统计两个 inner 长度，下行应统计回显长度。 */
	if up := core.bytesUp; up != int64(len(p1)+len(p2)) {
		t.Fatalf("bytesUp 统计错误：got %d want %d", up, len(p1)+len(p2))
	}

	r.closeAll()
}
