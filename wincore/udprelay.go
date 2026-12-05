/*
 * udprelay.go - UDP 数据面：a5 5a 外层帧 + 内层原样透传
 *
 * 2026-11-04 06:40 定案（ak7/ak8 逐帧 + 时间戳修正重析，`debug/handshake.py` /
 * `debug/first_frames.py` / `debug/inner_class.py`）。此前的两版结论都被推翻，
 * 下面每条都带可复现的判据，别再凭"首帧开头像什么"下结论。
 *
 * 【定案 1】内层**没有任何封装**，游戏载荷逐字节透传。
 *   判据：0x41 首帧的 inner 在三个目的地各不相同 ——
 *     5782 `01 01 02 06 00 4e…`（含 `NPW6J5` / `wHysoSerious*` / `psess-<uuid>`）
 *     5783 `01 00 00 00 00 00 51 00 00 10 03…`
 *     8000 `28 00 00 00 c0 00 00 01…`（QUIC 长头 Initial 包）
 *   若 `01 01` 是封装前缀，QUIC 那个也必须有，它没有。而且 5782 那串是游戏自己的
 *   大厅握手：ak7 与 ak8 两次抓包 **lobby code 都是 NPW6J5、昵称都是
 *   wHysoSerious\*、只有 psess-uuid 不同** —— 这是游戏业务字段，不是我们的封装。
 *   下行里那个 `01 02 02 00 00 00` + 回显，是游戏服务器对该握手的应答（115ms
 *   真实往返，见下），不是节点 ACK。所以**不要**加任何前缀，也**不要**套 GTP。
 *
 * 【定案 2】外层 [8]：会话首帧 0x41，其余 0x01。
 *   ak7 上行 34788 帧里 0x41 只有 18 帧、ak8 上行 29412 帧里只有 12 帧，其余全是
 *   0x01。所谓"18 帧 = 3 目的地 × 6 次重发"是抓包驱动重复投递（同一帧间隔 10µs
 *   出现 6 次，往返时延不可能是 10µs），实际每目的地只有 1 帧首包。
 *
 * 【定案 3】节点会回包，往返 115ms（不是不回）。
 *   `debug/handshake.py` 用修正后的 pcapng 时间戳（EPB: ts_high@+12 / ts_low@+16，
 *   单位 µs）测得：首帧发出 1793552207922716 → 节点 183B 下行帧
 *   1793552208037873，差 115.2ms。整段抓包跨度 179.8s 也与 ak7 的会话时长吻合。
 *   下行首帧结构：20B 外层头 + 8B 地址反射（`02 00 fe 30 <公网IP>`）+ 内层。
 *
 * 外层头（上下行都逐字节对齐 ak7，见 TestOuterUpMatchesAk7Join）：
 *
 *   [0:2]  a5 5a 魔数        [2:4] 00 00
 *   [4:6]  u16BE 总长(24+载荷) [6:8] 00 00
 *   [8]    0x41=会话首帧 / 0x01=后续
 *   [9:14] 00
 *   [14:18] token = uint32(spy 认证密码) 大端（定案 1：是 password，不是公网 IP）
 *   [18:24] 会话 ID = 目的地 sockaddr（端口 BE + IPv4）
 *
 * 下行 20B 外层头：[4:6] 总长、[6:8] 毫秒计数器、[8]=0x41/0x01、[10:12] 序号、
 *   [14:20] 会话 ID；inner 从 [20] 起。首帧额外带 8B 地址反射，故按 [8]/序号定位，
 *   不要写死偏移。
 *
 * 协议来源：ak4/ak7/ak8 三次抓包 + OpenNetfilter.dll 逆向 + AccelCore.dll 静态分析
 *（fw/docs/udp-dataplane-dtls.md），无猜测字段。
 *
 * 链路（对齐原端 UdpProxyV2 + UdpNetworkUdp）：
 *
 *   游戏主机 UDP -> tun2socks -> 本地 SOCKS5(UDP ASSOCIATE)
 *     -> a5 5a 外层帧封装 -> node_ip:9999/UDP -> 节点 -> 游戏服务器
 */
package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	udpPlanePort = 9999             // 节点 UDP 数据面端口（ak4/ak7/ak8 三次实测一致）
	outerUpHdr   = 24               // 上行外层头长度
	outerDnHdr   = 20               // 下行外层头长度
	sessIdle     = 90 * time.Second // 会话空闲回收
	kaInterval   = 2 * time.Second  // housekeep 心跳（只管回收，不发 UDP 保活）
	dgramQueue   = 128              // 每客户端下行队列（满即丢，UDP 语义）
)

/* ---------------------------------------------------------------- 帧构造/解析 */

// outerUp：上行外层帧封装。first=true 时 [8]=0x41（会话首帧），否则 0x01。
func outerUp(token [4]byte, sess [6]byte, inner []byte, first bool) []byte {
	b := make([]byte, outerUpHdr+len(inner))
	b[0], b[1] = 0xa5, 0x5a
	binary.BigEndian.PutUint16(b[4:6], uint16(len(b)))
	if first {
		b[8] = 0x41
	} else {
		b[8] = 0x01
	}
	copy(b[14:18], token[:])
	copy(b[18:24], sess[:])
	copy(b[outerUpHdr:], inner)
	return b
}

/*
decodeDown：解析下行内层载荷。
返回 (游戏数据, true) / (nil, true)=控制帧（已消费） / (nil, false)=无法解析。

ak7 下行 20112 帧的 inner 首字节分布：03(15100) / 02(4252) / 01(624) / 0x28(280)。
除 `02 00 fe/fc` 地址反射帧外**一律原样透传** —— 这里曾经按 GTP v2 解析，
把绝大多数游戏数据判成"无法解析"直接丢掉，与上行加前缀是同一个误判的两面。
*/
func decodeDown(inner []byte) ([]byte, bool) {
	if len(inner) == 0 {
		return nil, false
	}
	// 地址反射 / 会话控制帧：`02 00 fe|fc` + 4B 公网 IP，不投给应用
	if len(inner) >= 2 && inner[0] == 0x02 && inner[1] == 0x00 {
		return nil, true
	}
	return inner, true
}

// tokenFromPassword：verify 下发的一次性密码（十进制字符串）→ 4B 大端 token。
func tokenFromPassword(pass string) ([4]byte, error) {
	var t [4]byte
	n, err := strconv.ParseUint(strings.TrimSpace(pass), 10, 32)
	if err != nil {
		return t, fmt.Errorf("UDP token 非法（应为十进制数字）：%q", pass)
	}
	binary.BigEndian.PutUint32(t[:], uint32(n))
	return t, nil
}

// sessID：目的地 → 6B 会话 ID（端口 BE + IPv4），与 sockaddr_in 布局一致
func sessID(dest *net.UDPAddr) ([6]byte, error) {
	var s [6]byte
	ip4 := dest.IP.To4()
	if ip4 == nil {
		return s, fmt.Errorf("UDP 数据面不支持 IPv6 目的地 %s", dest)
	}
	binary.BigEndian.PutUint16(s[0:2], uint16(dest.Port))
	copy(s[2:6], ip4)
	return s, nil
}

/* ---------------------------------------------------------------- 会话 */

type udpSess struct {
	relay *udpRelay
	dest  *net.UDPAddr
	sess  [6]byte
	pc    *net.UDPConn // 已 connect 到节点，独占源端口（对齐原端每目的地一 socket）

	mu     sync.Mutex
	joined bool // 已发过首帧（外层 [8]=0x41）
	subs   map[*udpClient]struct{}

	lastUp  atomic.Int64 // 最近上行时刻（unix nano）
	closing atomic.Bool
}

// sendInner：给本会话发一帧内层载荷（外层封装后写节点）。
// first 只影响外层 [8]：首帧 0x41、后续 0x01（ak7 实测 34770:18）。
func (s *udpSess) sendInner(inner []byte, first bool) error {
	frame := outerUp(s.relay.token, s.sess, inner, first)
	s.pc.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := s.pc.Write(frame)
	atomic.AddInt64(&s.relay.c.bytesUp, int64(len(inner)))
	return err
}

// pump：下行泵。读节点应答，剥外层头，投递给订阅的 ASSOCIATE 客户端。
func (s *udpSess) pump() {
	defer s.relay.wg.Done()
	buf := make([]byte, 65535)
	for {
		s.pc.SetReadDeadline(time.Now().Add(sessIdle))
		n, addr, err := s.pc.ReadFrom(buf)
		if err != nil {
			if !s.closing.Load() {
				log.Printf("[udp-relay] 会话 %s 下行读取结束：%v", s.dest, err)
			}
			return
		}
		ua, ok := addr.(*net.UDPAddr)
		if !ok || !ua.IP.Equal(s.relay.node.IP) {
			continue // 非节点来源，忽略（防反射攻击）
		}
		pl := buf[:n]
		if len(pl) < outerDnHdr || pl[0] != 0xa5 || pl[1] != 0x5a {
			continue
		}
		/* 收到任何 a5 5a 下行帧就说明节点在转这个会话 —— 包括 `02 00 fe` 地址
		   反射这种不投给应用的控制帧，对 udprace 判定"UDP 到底进没进隧道"是硬证据。
		   （`01 02` 不是节点 ACK，是游戏服务器对游戏 `01 01` 的应答，见文件头勘误 C。）*/
		s.relay.noteDownFrame(s.dest.String())
		data, ok := decodeDown(pl[outerDnHdr:])
		if !ok {
			if len(pl) > outerDnHdr {
				log.Printf("[udp-relay] 会话 %s 无法解析的下行帧 %dB: % x",
					s.dest, len(pl)-outerDnHdr, pl[outerDnHdr:outerDnHdr+min(24, len(pl))])
			}
			continue
		}
		if data != nil {
			s.relay.deliver(s, data)
		}
	}
}

/*
keepaliveTick：空闲回收。

原先还每 2s 发一帧 `01 05` 当保活——这是把 ak7 里出现 5712 次的**游戏数据**
（2B 包，每会话每秒几十次）误读成了协议保活。往游戏流里插这种帧只会让服务器
收到不存在的消息；ak7 在 UDP 停止（t=95s）后会话靠 TCP 侧维持，不需要 UDP 保活。
*/
func (s *udpSess) keepaliveTick() {
	if s.closing.Load() {
		return
	}
	if time.Since(time.Unix(0, s.lastUp.Load())) >= sessIdle {
		s.shutdown()
	}
}

// shutdown：关闭会话（幂等）。真正出 map 由 relay 统一做。
func (s *udpSess) shutdown() {
	if s.closing.CompareAndSwap(false, true) {
		s.pc.Close()
	}
}

/* ---------------------------------------------------------------- 中继器 */

// udpClient：一个 UDP ASSOCIATE 客户端（tun2socks）的下行收件箱
type udpClient struct {
	ch chan udpDgram
}

type udpDgram struct {
	dest *net.UDPAddr
	data []byte
}

// udpRelay：加速会话级 UDP 数据面（每 Core 一个，随加速启停/换节点重建）
type udpRelay struct {
	c     *Core
	node  *net.UDPAddr
	token [4]byte

	mu      sync.Mutex
	sess    map[string]*udpSess
	clients map[*udpClient]struct{}
	wg      sync.WaitGroup
	stop    chan struct{}

	stopped atomic.Bool
}

// noteDownFrame：上报"节点回了这个会话的下行帧"（udprace.go 据此按目的地
// 定夺 UDP 走中继还是直连）
func (r *udpRelay) noteDownFrame(dest string) {
	if r.c != nil {
		r.c.noteUDPDown(dest)
	}
}

// udpRelayEnsure：取（或按需重建）UDP 数据面。不可用时返回 nil。// token / 节点变化（重新 verify、换节点）时整体重建。
func (c *Core) udpRelayEnsure() *udpRelay {
	/* 这里由隧道 goroutine 调用，绝不能再和写操作锁（opSem）有交集，
	   否则「停止加速 → 关闭数据面 → 等 goroutine」会与「goroutine → 取状态」
	   形成环路死锁。状态走快照，句柄只用 relayMu 保护。 */
	a := c.ro().Accel
	if !a.Running || a.NodeIP == "" || a.SocksPass == "" {
		return nil
	}
	tok, err := tokenFromPassword(a.SocksPass)
	if err != nil {
		log.Printf("[udp-relay] %v", err)
		return nil
	}

	c.relayMu.Lock()
	if r := c.udprelay; r != nil {
		if r.token == tok && r.node != nil && r.node.IP.String() == a.NodeIP {
			c.relayMu.Unlock()
			return r
		}
		// 旧中继要关，但它内部有 wg.Wait()，不能拿着 relayMu 等，交给独立 goroutine
		old := c.udprelay
		c.udprelay = nil
		c.relayMu.Unlock()
		go old.closeAll()
	} else {
		c.relayMu.Unlock()
	}

	node, err := net.ResolveUDPAddr("udp", net.JoinHostPort(a.NodeIP, strconv.Itoa(udpPlanePort)))
	if err != nil {
		log.Printf("[udp-relay] 节点地址解析失败：%v", err)
		return nil
	}
	r := &udpRelay{
		c:       c,
		node:    node,
		token:   tok,
		sess:    map[string]*udpSess{},
		clients: map[*udpClient]struct{}{},
		stop:    make(chan struct{}),
	}
	c.relayMu.Lock()
	// 并发进来两个连接时只保留先建好的那个
	if cur := c.udprelay; cur != nil {
		c.relayMu.Unlock()
		if cur.token == tok {
			return cur
		}
		r.closeAll()
		return nil
	}
	c.udprelay = r
	c.relayMu.Unlock()

	r.wg.Add(1)
	go r.housekeep()
	log.Printf("[udp-relay] 数据面就绪：%s:%d token=% x", node.IP, node.Port, tok[:])
	return r
}

// udpRelayClose：停止加速 / 关停时回收
func (c *Core) udpRelayClose() {
	c.relayMu.Lock()
	r := c.udprelay
	c.udprelay = nil
	c.udprace = nil // 判定态跟着会话走，换节点/重开必须重来
	c.udpDialN.Store(0)
	c.relayMu.Unlock()
	if r != nil {
		r.closeAll()
	}
}

// udpDataplaneReady：数据面是否可用（供数据面选路门控）。
// 与节点 SOCKS5 UDP 中继能力无关——本模块自己封装帧直发节点 9999/UDP。
func (c *Core) udpDataplaneReady() bool {
	a := c.ro().Accel
	if !a.Running || a.NodeIP == "" || a.SocksPass == "" {
		return false
	}
	_, err := tokenFromPassword(a.SocksPass)
	return err == nil
}

func (r *udpRelay) newClient() *udpClient {
	cl := &udpClient{ch: make(chan udpDgram, dgramQueue)}
	r.mu.Lock()
	r.clients[cl] = struct{}{}
	r.mu.Unlock()
	return cl
}

func (r *udpRelay) removeClient(cl *udpClient) {
	r.mu.Lock()
	delete(r.clients, cl)
	for _, s := range r.sess {
		s.mu.Lock()
		delete(s.subs, cl)
		s.mu.Unlock()
	}
	r.mu.Unlock()
}

/*
sendTo：上行一包。内层**原样透传**，只有外层 [8] 区分首帧/后续。

这里曾经做两件事，都被抓包推翻（见文件头定案 1）：

	· 首包前面拼 `01 01` —— 那 2 字节是 5782 这个游戏自己的大厅握手头，
	  同一抓包里 8000(QUIC) 的首包是 `28 00 00 00`，根本没有 01 01
	· 后续帧套 GTP v2 DATA —— ak7/ak8 共 6.4 万上行帧里，符合 GTP v2 的是 0 帧

两者都会让节点转发出去的数据比游戏真实字节多几个字节，服务器解析失败即静默丢弃，
现象就是"每帧都发得出去、一帧都回不来"。
*/
func (r *udpRelay) sendTo(cl *udpClient, dest *net.UDPAddr, payload []byte) error {
	if r.stopped.Load() {
		return errors.New("UDP 数据面已关闭")
	}
	if dest.IP.To4() == nil {
		return fmt.Errorf("IPv6 目的地 %s 不支持", dest)
	}
	s := r.sessionFor(cl, dest)
	if s == nil {
		return errors.New("会话创建失败")
	}
	s.lastUp.Store(time.Now().UnixNano())

	s.mu.Lock()
	defer s.mu.Unlock()
	first := !s.joined
	if err := s.sendInner(payload, first); err != nil {
		return fmt.Errorf("发送失败：%v", err)
	}
	if first {
		s.joined = true
		/* 首帧的头部和载荷前缀都留一份：这是唯一能事后比对"我们发的和原端
		   抓包里的是不是同一个形状"的现场（ak7 金标帧见 udprelay_test.go）。
		   只记前 16 字节，不整包落盘。 */
		n := len(payload)
		if n > 16 {
			n = 16
		}
		log.Printf("[udp-relay] 会话建立 -> %s（首帧 %dB, [8]=0x41, tok=% x, sess=% x, inner=% x）",
			dest, len(payload), s.relay.token[:], s.sess[:], payload[:n])
	}
	return nil
}

// sessionFor：取（或建）目的地会话；每会话独立 socket（对齐原端，避免
// 多会话共用五元组导致节点 GTP 去重窗口串扰）
func (r *udpRelay) sessionFor(cl *udpClient, dest *net.UDPAddr) *udpSess {
	key := dest.String()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stopped.Load() {
		return nil
	}
	s := r.sess[key]
	if s == nil {
		pc, err := net.DialUDP("udp", nil, r.node)
		if err != nil {
			log.Printf("[udp-relay] 会话 socket 创建失败（%s）：%v", dest, err)
			return nil
		}
		id, err := sessID(dest)
		if err != nil {
			pc.Close()
			log.Printf("[udp-relay] %v", err)
			return nil
		}
		s = &udpSess{
			relay: r,
			dest:  dest,
			sess:  id,
			pc:    pc,
			subs:  map[*udpClient]struct{}{},
		}
		r.sess[key] = s
		r.wg.Add(1)
		go s.pump()
	}
	s.subs[cl] = struct{}{}
	return s
}

// deliver：下行投递给订阅该会话的客户端（队列满即丢，UDP 语义）
func (r *udpRelay) deliver(s *udpSess, data []byte) {
	r.mu.Lock()
	subs := make([]*udpClient, 0, len(s.subs))
	for cl := range s.subs {
		subs = append(subs, cl)
	}
	r.mu.Unlock()
	for _, cl := range subs {
		d := udpDgram{dest: s.dest, data: append([]byte(nil), data...)}
		select {
		case cl.ch <- d:
		default:
		}
	}
	atomic.AddInt64(&r.c.bytesDown, int64(len(data)))
}

// housekeep：保活 + 回收空闲会话
func (r *udpRelay) housekeep() {
	defer r.wg.Done()
	t := time.NewTicker(kaInterval)
	defer t.Stop()
	for {
		select {
		case <-r.stop:
			return
		case <-t.C:
			r.mu.Lock()
			var doomed []*udpSess
			for _, s := range r.sess {
				if time.Since(time.Unix(0, s.lastUp.Load())) >= sessIdle {
					doomed = append(doomed, s)
					continue
				}
				s.keepaliveTick()
			}
			for _, s := range doomed {
				delete(r.sess, s.dest.String())
			}
			r.mu.Unlock()
			for _, s := range doomed {
				log.Printf("[udp-relay] 会话空闲回收：%s", s.dest)
				s.shutdown()
			}
		}
	}
}

// closeAll：停掉一切（加速停止 / 换节点 / 重建）
func (r *udpRelay) closeAll() {
	if r.stopped.CompareAndSwap(false, true) {
		close(r.stop)
	}
	r.mu.Lock()
	sessions := make([]*udpSess, 0, len(r.sess))
	for _, s := range r.sess {
		sessions = append(sessions, s)
	}
	r.sess = map[string]*udpSess{}
	r.clients = map[*udpClient]struct{}{}
	r.mu.Unlock()
	for _, s := range sessions {
		s.shutdown()
	}
	r.wg.Wait()
}
