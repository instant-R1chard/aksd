package main

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

/*
udp_test.go - UDP ASSOCIATE 端到端验证

用一个假节点（RFC1929 认证 + UDP ASSOCIATE + UDP 回显）把整条链路跑通：

	客户端 --ASSOCIATE--> 本地 SOCKS5 --ASSOCIATE--> 假节点
	客户端 --UDP 报文-->  本地 UDP 中继 --UDP 报文--> 假节点 --回显--> 一路返回

这条链是主机加速的核心（PS/Xbox/Switch 联机全是 UDP），
不能只靠"代码看着对"。
*/

// fakeNode：最小可用的 SOCKS5 加速节点
type fakeNode struct {
	ln        net.Listener
	udp       *net.UDPConn
	rejectUDP bool
}

func startFakeNode(t *testing.T, rejectUDP bool) *fakeNode {
	t.Helper()
	uc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("起 UDP 回显端失败：%v", err)
	}
	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, rerr := uc.ReadFromUDP(buf)
			if rerr != nil {
				return
			}
			uc.WriteToUDP(buf[:n], addr)
		}
	}()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("起节点 TCP 失败：%v", err)
	}
	f := &fakeNode{ln: ln, udp: uc, rejectUDP: rejectUDP}
	go f.serve()
	return f
}

func (f *fakeNode) port() int { return f.ln.Addr().(*net.TCPAddr).Port }

func (f *fakeNode) close() {
	f.ln.Close()
	f.udp.Close()
}

func (f *fakeNode) serve() {
	for {
		c, err := f.ln.Accept()
		if err != nil {
			return
		}
		go f.handle(c)
	}
}

func (f *fakeNode) handle(c net.Conn) {
	defer c.Close()
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(c, hdr); err != nil {
		return
	}
	if hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, int(hdr[1]))
	io.ReadFull(c, methods)
	c.Write([]byte{0x05, 0x02}) // 强制用户名密码认证，和真节点一致

	one := make([]byte, 1)
	if _, err := io.ReadFull(c, one); err != nil { // 认证版本
		return
	}
	if _, err := io.ReadFull(c, one); err != nil {
		return
	}
	io.ReadFull(c, make([]byte, int(one[0]))) // 用户名
	if _, err := io.ReadFull(c, one); err != nil {
		return
	}
	io.ReadFull(c, make([]byte, int(one[0]))) // 密码
	c.Write([]byte{0x01, 0x00})

	req := make([]byte, 4)
	if _, err := io.ReadFull(c, req); err != nil {
		return
	}
	cmd, atyp := req[1], req[3]
	if !skipSocksAddr(c, atyp) {
		return
	}
	if cmd != 0x03 {
		c.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	if f.rejectUDP {
		c.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	p := f.udp.LocalAddr().(*net.UDPAddr).Port
	c.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, byte(p >> 8), byte(p)})
	io.Copy(io.Discard, c) // 关联随控制连接结束
}

func skipSocksAddr(c net.Conn, atyp byte) bool {
	switch atyp {
	case 0x01:
		_, err := io.ReadFull(c, make([]byte, 6)) // 4 地址 + 2 端口
		return err == nil
	case 0x04:
		_, err := io.ReadFull(c, make([]byte, 18))
		return err == nil
	case 0x03:
		b := make([]byte, 1)
		if _, err := io.ReadFull(c, b); err != nil {
			return false
		}
		_, err := io.ReadFull(c, make([]byte, int(b[0])+2))
		return err == nil
	}
	return false
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("找空闲端口失败：%v", err)
	}
	p := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return p
}

// associate：走一遍 greeting + UDP ASSOCIATE，返回客户端控制连接与中继地址
func associate(t *testing.T, socksPort int) (net.Conn, string, int) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(socksPort), 3*time.Second)
	if err != nil {
		t.Fatalf("连本地 SOCKS 失败：%v", err)
	}
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	conn.Write([]byte{0x05, 0x01, 0x00})
	h := make([]byte, 2)
	if _, err := io.ReadFull(conn, h); err != nil || h[0] != 0x05 || h[1] != 0x00 {
		t.Fatalf("greeting 失败：%v %v", h, err)
	}
	conn.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	r := make([]byte, 4)
	if _, err := io.ReadFull(conn, r); err != nil {
		t.Fatalf("读 ASSOCIATE 响应失败：%v", err)
	}
	if r[1] != 0x00 {
		t.Fatalf("ASSOCIATE 被拒 rep=%d", r[1])
	}
	var host string
	switch r[3] {
	case 0x01:
		b := make([]byte, 4)
		io.ReadFull(conn, b)
		host = net.IP(b).String()
	case 0x04:
		b := make([]byte, 16)
		io.ReadFull(conn, b)
		host = net.IP(b).String()
	default:
		t.Fatalf("不支持的 BND 类型 %d", r[3])
	}
	pb := make([]byte, 2)
	io.ReadFull(conn, pb)
	conn.SetDeadline(time.Time{})
	return conn, host, int(binary.BigEndian.Uint16(pb))
}

// newTestCore：带一个已"在加速"状态的 Core（不绑设备 = 不限制来源，便于本地测试）
func newTestCore(t *testing.T, nodePort int) *Core {
	t.Helper()
	c := &Core{}
	c.cfg.SocksPort = freePort(t)
	c.state.Accel = Accel{
		Running: true, NodeIP: "127.0.0.1", TCPPort: int64(nodePort),
		SocksUser: "user", SocksPass: "pass",
	}
	if err := c.socksStart(); err != nil {
		t.Fatalf("本地 SOCKS 启动失败：%v", err)
	}
	c.publishSnap() // 快照架构（ro()）：不发布快照，CONNECT/ASSOCIATE 读到 emptyState 会按"未在加速"拒绝
	return c
}

func TestUDPAssociateRelay(t *testing.T) {
	node := startFakeNode(t, false)
	defer node.close()
	c := newTestCore(t, node.port())
	defer c.socksStop()

	ctrl, host, port := associate(t, c.cfg.SocksPort)
	defer ctrl.Close()

	relay, err := net.Dial("udp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		t.Fatalf("连本地 UDP 中继失败：%v", err)
	}
	defer relay.Close()

	payload := []byte("akd-udp-ping")
	pkt := []byte{0x00, 0x00, 0x00, 0x01, 1, 2, 3, 4, 0x30, 0x39} // 目标 1.2.3.4:12345
	pkt = append(pkt, payload...)

	relay.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := relay.Write(pkt); err != nil {
		t.Fatalf("发 UDP 失败：%v", err)
	}
	buf := make([]byte, 2048)
	n, err := relay.Read(buf)
	if err != nil {
		t.Fatalf("等回包失败（链路没通）：%v", err)
	}
	if !bytes.Contains(buf[:n], payload) {
		t.Fatalf("回包内容不对：% x", buf[:n])
	}
	if got := atomic.LoadInt64(&c.bytesUp); got <= 0 {
		t.Fatalf("上行流量没计数：%d", got)
	}
	if got := atomic.LoadInt64(&c.bytesDown); got <= 0 {
		t.Fatalf("下行流量没计数：%d", got)
	}
}

// TestUDPAssociateNodeReject：节点不支持 UDP 时必须回 0x07（命令不支持），
// 而不是 0x01（一般失败）——tun2socks 靠这个区分"节点能力不足"。
func TestUDPAssociateNodeReject(t *testing.T) {
	node := startFakeNode(t, true)
	defer node.close()
	c := newTestCore(t, node.port())
	defer c.socksStop()

	conn, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(c.cfg.SocksPort), 3*time.Second)
	if err != nil {
		t.Fatalf("连本地 SOCKS 失败：%v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	conn.Write([]byte{0x05, 0x01, 0x00})
	h := make([]byte, 2)
	io.ReadFull(conn, h)
	conn.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	r := make([]byte, 2)
	if _, err := io.ReadFull(conn, r); err != nil {
		t.Fatalf("读响应失败：%v", err)
	}
	if r[1] != 0x07 {
		t.Fatalf("期望 rep=0x07，实际 0x%02x", r[1])
	}
}

// TestSocksStopClosesUDPSession：停止加速必须能立刻切断在途 UDP 关联，
// 否则 socksStop 里的 wg.Wait() 会一直等空闲超时（10 分钟）。
func TestSocksStopClosesUDPSession(t *testing.T) {
	node := startFakeNode(t, false)
	defer node.close()
	c := newTestCore(t, node.port())

	ctrl, _, _ := associate(t, c.cfg.SocksPort)

	done := make(chan struct{})
	go func() {
		c.socksStop()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("socksStop 被在途 UDP 关联卡住了")
	}
	ctrl.Close()
}
