/*
 * relaypc.go - 把 udpRelay 包装成 net.PacketConn，供 tun2socks 的 DialUDP 使用
 *
 * 为什么需要这一层：
 *
 *	udprelay.go 早就实现了节点的 UDP 数据面（a5 5a 外层 + token/sess + 原样透传），
 *	但它只被 SOCKS5 服务端的 UDP ASSOCIATE 用到。TUN 那条路（winSplitDialer.
 *	DialUDP）一直无条件直连 —— 理由是当初 probe 用标准 SOCKS5 UDP 报文去试，
 *	节点全都不回，于是判了 no-relay。可节点根本不认标准报文，这个结论是假的：
 *	用真实封装重新探测之后，同一个节点是可以往返的。
 *
 *	这里补的就是最后一段接线：把「一包 UDP」翻译成 udpRelay 的 sendTo，
 *	把下行队列翻译回 ReadFrom。一个 PacketConn 对应一个订阅者，不新建会话
 *	（会话由 udpRelay 按目的地复用，和原端"每目的地一 socket"一致）。
 */
package main

import (
	"fmt"
	"net"
	"sync/atomic"
	"time"
)

// relayPacketConn：net.PacketConn 的最小实现，够 tun2socks 用。
type relayPacketConn struct {
	r    *udpRelay
	cl   *udpClient
	done chan struct{}
	shut atomic.Bool

	// 截止时间：tun2socks 会设，但我们的下行来自 channel 而不是 socket，
	// 没法真正施加到 Read 上。这里记下来在 ReadFrom 里用 select+After 兜住，
	// 不设就只等 channel 或 Close。
	rdl atomic.Int64 // unix nano，0 = 无限制
	wdl atomic.Int64
}

func newRelayPacketConn(r *udpRelay) *relayPacketConn {
	return &relayPacketConn{r: r, cl: r.newClient(), done: make(chan struct{})}
}

func (p *relayPacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if p.shut.Load() {
		return 0, net.ErrClosed
	}
	ua, ok := addr.(*net.UDPAddr)
	if !ok {
		return 0, fmt.Errorf("relayPacketConn 只接受 *net.UDPAddr，收到 %T", addr)
	}
	if err := p.r.sendTo(p.cl, ua, b); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (p *relayPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	if p.shut.Load() {
		return 0, nil, net.ErrClosed
	}
	var timeout <-chan time.Time
	if d := p.rdl.Load(); d > 0 {
		t := time.NewTimer(time.Until(time.Unix(0, d)))
		defer t.Stop()
		timeout = t.C
	}
	select {
	case d, ok := <-p.cl.ch:
		if !ok {
			return 0, nil, net.ErrClosed
		}
		n := copy(b, d.data)
		return n, d.dest, nil
	case <-timeout:
		return 0, nil, timeoutErr{}
	case <-p.done:
		return 0, nil, net.ErrClosed
	}
}

func (p *relayPacketConn) Close() error {
	if p.shut.CompareAndSwap(false, true) {
		p.r.removeClient(p.cl)
		close(p.done)
	}
	return nil
}

func (p *relayPacketConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4zero, Port: 0}
}

func (p *relayPacketConn) SetDeadline(t time.Time) error {
	if err := p.SetReadDeadline(t); err != nil {
		return err
	}
	return p.SetWriteDeadline(t)
}

func (p *relayPacketConn) SetReadDeadline(t time.Time) error {
	if t.IsZero() {
		p.rdl.Store(0)
	} else {
		p.rdl.Store(t.UnixNano())
	}
	return nil
}

func (p *relayPacketConn) SetWriteDeadline(t time.Time) error {
	if t.IsZero() {
		p.wdl.Store(0)
	} else {
		p.wdl.Store(t.UnixNano())
	}
	return nil
}

// timeoutErr：实现 net.Error 的 Timeout()，让上层按超时而不是致命错误处理。
type timeoutErr struct{}

func (timeoutErr) Error() string   { return "relayPacketConn 读取超时" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }
