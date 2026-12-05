package main

import (
	"io"
	"net"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

/*
 * SOCKS5 隧道协议级测试：
 *   本地 SOCKS5（wincore，无认证） -> mock 节点（SOCKS5 服务端，要求 RFC1929 用户密码认证）
 *   -> CONNECT -> 真实转发到本地 echo 服务器。
 * 覆盖：greeting、上游用户密码认证、CONNECT、双向中继、流量计数、认证失败路径。
 */

// mockNode：模拟加速节点的 SOCKS5 服务端
type mockNode struct {
	ln     net.Listener
	user   string
	pass   string
	target string // 认证+CONNECT 通过后真实转发到的地址
}

func newMockNode(t *testing.T, user, pass, target string) *mockNode {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	m := &mockNode{ln: ln, user: user, pass: pass, target: target}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go m.handle(conn)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return m
}

func (m *mockNode) handle(conn net.Conn) {
	defer conn.Close()
	buf := make([]byte, 512)
	// greeting
	if readFull(conn, buf[:3]) != nil || buf[0] != 0x05 {
		return
	}
	if buf[1] == 0 {
		conn.Write([]byte{0x05, 0x00}) // 无认证也可放行
		m.connectPhase(conn, buf)
		return
	}
	// 要求用户密码认证
	conn.Write([]byte{0x05, 0x02})
	if readFull(conn, buf[:2]) != nil || buf[0] != 0x01 {
		return
	}
	ul := int(buf[1])
	if ul == 0 || ul > 255 || readFull(conn, buf[:ul]) != nil {
		return
	}
	user := string(buf[:ul])
	if readFull(conn, buf[:1]) != nil {
		return
	}
	pl := int(buf[0])
	if pl > 255 || readFull(conn, buf[:pl]) != nil {
		return
	}
	pass := string(buf[:pl])
	if user != m.user || pass != m.pass {
		conn.Write([]byte{0x01, 0x01}) // 认证失败
		return
	}
	conn.Write([]byte{0x01, 0x00})
	m.connectPhase(conn, buf)
}

func (m *mockNode) connectPhase(conn net.Conn, buf []byte) {
	// CONNECT 请求：05 01 00 atyp ...（atyp 在第 4 字节）
	if readFull(conn, buf[:5]) != nil || buf[0] != 0x05 || buf[1] != 0x01 {
		return
	}
	switch buf[3] {
	case 0x01:
		readFull(conn, buf[:5]) // v4 剩余 3 字节 + port
	case 0x03:
		readFull(conn, buf[:1])
		readFull(conn, buf[:buf[0]+2])
	case 0x04:
		readFull(conn, buf[:18])
	default:
		return
	}
	up, err := net.Dial("tcp", m.target)
	if err != nil {
		conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer up.Close()
	conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	done := make(chan struct{}, 2)
	go func() { io.Copy(up, conn); done <- struct{}{} }()
	go func() { io.Copy(conn, up); done <- struct{}{} }()
	<-done
}

// newEcho：回显服务器，返回地址
func newEcho(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 4096)
				for {
					n, err := c.Read(buf)
					if n > 0 {
						c.Write(buf[:n])
					}
					if err != nil {
						return
					}
				}
			}(c)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return ln.Addr().String()
}

func socksClientRequest(t *testing.T, addr, target string, expectErr byte) net.Conn {
	t.Helper()
	client, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	client.SetDeadline(time.Now().Add(5 * time.Second))
	client.Write([]byte{0x05, 0x01, 0x00})
	buf := make([]byte, 2)
	if readFull(client, buf) != nil || buf[0] != 0x05 || buf[1] != 0x00 {
		t.Fatalf("本地 greeting 应答异常: %v", buf)
	}
	host, portStr, _ := net.SplitHostPort(target)
	port, _ := strconv.Atoi(portStr)
	req := []byte{0x05, 0x01, 0x00, 0x03, byte(len(host))}
	req = append(req, host...)
	req = append(req, byte(port>>8), byte(port))
	client.Write(req)
	readFull(client, buf)
	if buf[0] != 0x05 {
		t.Fatalf("CONNECT 应答非 SOCKS5: %v", buf)
	}
	if buf[1] != expectErr {
		t.Fatalf("CONNECT 应答 rep=%d，期望 %d", buf[1], expectErr)
	}
	// 消费应答剩余 rsv+atyp+bound（服务器按 RFC 回满 10 字节），保持流干净
	readFull(client, make([]byte, 8))
	return client
}

func TestSocksTunnelEcho(t *testing.T) {
	echoAddr := newEcho(t)
	node := newMockNode(t, "u1", "p1", echoAddr)
	nodePort := node.ln.Addr().(*net.TCPAddr).Port

	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	socksPort := ln.Addr().(*net.TCPAddr).Port
	ln.Close()

	c := &Core{
		cfg: Config{SocksPort: socksPort},
		state: State{Accel: Accel{
			Running:   true,
			NodeIP:    "127.0.0.1",
			TCPPort:   int64(nodePort),
			SocksUser: "u1",
			SocksPass: "p1",
		}},
	}
	if err := c.socksStart(); err != nil {
		t.Fatal(err)
	}
	c.publishSnap() // 快照架构（ro()）：不发布快照会按"未在加速"拒绝
	defer c.socksStop()

	/* 目标用 TEST-NET-3（203.0.113.0/24，永远不可达）而不是 echoAddr：
	   split.go 会让"内网/回环"目标先走本机直连，用 127.0.0.1 会绕过节点，
	   测出来的就不是隧道了。mock 节点收到 CONNECT 后固定转发到 echoAddr。 */
	client := socksClientRequest(t, "127.0.0.1:"+strconv.Itoa(socksPort), "203.0.113.7:80", 0x00)
	defer client.Close()
	client.Write([]byte("hello-socks"))
	buf := make([]byte, 11)
	if readFull(client, buf) != nil || string(buf) != "hello-socks" {
		t.Fatalf("回显失败: %q", buf)
	}
	if up := atomic.LoadInt64(&c.bytesUp); up < 11 {
		t.Errorf("bytesUp=%d，期望 >=11", up)
	}
	if dn := atomic.LoadInt64(&c.bytesDown); dn < 11 {
		t.Errorf("bytesDown=%d，期望 >=11", dn)
	}
}

func TestSocksTunnelAuthFail(t *testing.T) {
	echoAddr := newEcho(t)
	node := newMockNode(t, "u1", "correct-pass", echoAddr)
	nodePort := node.ln.Addr().(*net.TCPAddr).Port

	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	socksPort := ln.Addr().(*net.TCPAddr).Port
	ln.Close()

	c := &Core{
		cfg: Config{SocksPort: socksPort},
		state: State{Accel: Accel{
			Running:   true,
			NodeIP:    "127.0.0.1",
			TCPPort:   int64(nodePort),
			SocksUser: "u1",
			SocksPass: "wrong-pass",
		}},
	}
	if err := c.socksStart(); err != nil {
		t.Fatal(err)
	}
	c.publishSnap() // 快照架构（ro()）：不发布快照会按"未在加速"拒绝
	defer c.socksStop()

	// 上游认证失败 -> 本地应答 0x05（失败）。目标同上一例：不能用回环地址，
	// 否则会命中 split.go 的内网直连分支，根本走不到节点认证。
	socksClientRequest(t, "127.0.0.1:"+strconv.Itoa(socksPort), "203.0.113.7:80", 0x05)
}
