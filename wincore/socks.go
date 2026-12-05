/*
 * socks.go - 本地 SOCKS5 代理（与 C 版 src/akd/src/socks5.c 对齐，并补 UDP ASSOCIATE）
 *
 * 链路：客户端 -> 本地 SOCKS5（不鉴权）-> 加速节点 node_ip:tcp_port（节点本身即 SOCKS5 服务器，
 * 用 verify 返回的账号密码做 RFC1929 用户名/密码认证）-> 目标 -> 双向中继。
 *
 * TCP：CONNECT（与 C 版一致）。
 * UDP：RFC1928 UDP ASSOCIATE —— 主机联机对战几乎全是 UDP（PS/Xbox/Switch 的
 *      房间同步、NAT 探测、语音），TUN 数据面把 UDP 包捞出来之后必须由这里
 *      转成 SOCKS5 UDP 报文送到节点，否则 tun2socks 只会拿到 rep=0x07 然后丢流。
 * 纯 Go 标准库实现。
 */
package main

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// readFull：io.ReadFull 的单返回值包装（便于在布尔表达式里用）。
func readFull(r io.Reader, p []byte) error {
	_, err := io.ReadFull(r, p)
	return err
}

type socksServer struct {
	c  *Core
	ln net.Listener
	wg sync.WaitGroup

	// 在途隧道（TCP 中继 / UDP 关联）。停止加速时一次性关掉，
	// 否则 socksStop 里的 wg.Wait() 要等到对端自己断开才返回。
	mu      sync.Mutex
	closers map[io.Closer]struct{}
}

// track：登记一个需要在停止加速时强制关闭的对象，返回注销函数
func (s *socksServer) track(c io.Closer) func() {
	s.mu.Lock()
	if s.closers == nil {
		s.closers = map[io.Closer]struct{}{}
	}
	s.closers[c] = struct{}{}
	s.mu.Unlock()
	return func() {
		s.mu.Lock()
		delete(s.closers, c)
		s.mu.Unlock()
	}
}

// closeAll：关闭所有在途隧道
func (s *socksServer) closeAll() {
	s.mu.Lock()
	list := make([]io.Closer, 0, len(s.closers))
	for c := range s.closers {
		list = append(list, c)
	}
	s.closers = map[io.Closer]struct{}{}
	s.mu.Unlock()
	for _, c := range list {
		c.Close()
	}
}

// socksStart：本地 SOCKS5 监听 0.0.0.0:socks_port（与 C 版 bind INADDR_ANY 一致）。
func (c *Core) socksStart() error {
	c.socksMu.Lock()
	defer c.socksMu.Unlock()
	if c.socks != nil {
		return nil
	}
	ln, err := net.Listen("tcp", fmt.Sprintf("0.0.0.0:%d", c.cfg.SocksPort))
	if err != nil {
		return fmt.Errorf("本地 SOCKS5 启动失败（端口 %d 被占用？）", c.cfg.SocksPort)
	}
	s := &socksServer{c: c}
	s.ln = ln
	go s.acceptLoop()
	c.socks = s
	log.Printf("[socks] 本地 SOCKS5 已监听 0.0.0.0:%d", c.cfg.SocksPort)
	return nil
}

/*
socksStop：关闭监听与所有在途隧道。

	顺序很重要：先在 socksMu 里把句柄摘掉，再在锁外关连接、等 goroutine。
	以前是在持全局写锁的情况下 wg.Wait()，而每条隧道 goroutine 又要抢那把锁，
	于是「停止加速」一按，整个 API 永久卡死。
*/
func (c *Core) socksStop() {
	c.socksMu.Lock()
	s := c.socks
	c.socks = nil
	c.socksMu.Unlock()
	if s == nil {
		return
	}
	s.ln.Close()
	s.closeAll()
	s.wg.Wait()
	log.Printf("[socks] 已停止")
}

// socksRunning：本地 SOCKS5 隧道是否在监听（幂等判断与就绪态用）
func (c *Core) socksRunning() bool {
	c.socksMu.Lock()
	defer c.socksMu.Unlock()
	return c.socks != nil
}

func (s *socksServer) acceptLoop() {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.handleClient(conn)
		}()
	}
}

// handleClient：单个客户端连接（greeting -> 请求解析 -> 上游 CONNECT/UDP ASSOCIATE -> 中继）。
func (s *socksServer) handleClient(client net.Conn) {
	defer client.Close()
	untrack := s.track(client)
	defer untrack()
	buf := make([]byte, 512)
	srcIP := clientAddrIP(client)

	/* 精准加速：隧道只服务「本次加速绑定的那台设备」。
	   源地址不是这台设备（且不是本机回环）就直接拒绝，避免同网段其它设备
	   蹭进隧道——这正是 OpenWrt 上替代 Windows 端"按进程识别"的地方。
	   设备按 MAC 绑定时，这里按 ARP 实时解析它当前的 IP。 */
	if allowIP, restricted := s.accelAllowIP(); restricted {
		if !allowSource(srcIP, allowIP) {
			client.Write([]byte{0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			s.logDeny(client, allowIP)
			return
		}
	}

	// Greeting：0x05 nmethods methods...；本地代理不做认证
	if readFull(client, buf[:2]) != nil || buf[0] != 0x05 {
		return
	}
	nm := int(buf[1])
	if nm <= 0 || readFull(client, buf[:nm]) != nil {
		return
	}
	client.Write([]byte{0x05, 0x00})

	// 请求：0x05 cmd rsv atyp
	if readFull(client, buf[:4]) != nil || buf[0] != 0x05 {
		return
	}
	cmd, atyp := buf[1], buf[3]
	var target string
	switch atyp {
	case 0x01: // IPv4
		if readFull(client, buf[:4]) != nil {
			return
		}
		target = fmt.Sprintf("%d.%d.%d.%d", buf[0], buf[1], buf[2], buf[3])
	case 0x03: // 域名
		if readFull(client, buf[:1]) != nil {
			return
		}
		l := int(buf[0])
		if l == 0 || readFull(client, buf[:l]) != nil {
			return
		}
		target = string(buf[:l])
	case 0x04: // IPv6
		if readFull(client, buf[:16]) != nil {
			return
		}
		target = net.IP(buf[:16]).String()
	default:
		return
	}
	if readFull(client, buf[:2]) != nil {
		return
	}
	port := int(binary.BigEndian.Uint16(buf[:2]))

	reply := func(rep byte) {
		client.Write([]byte{0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	}
	if cmd == 0x03 { // UDP ASSOCIATE（主机的联机流量全靠它）
		s.handleUDPAssociate(client, srcIP)
		return
	}
	if cmd != 0x01 {
		reply(0x07) // 其它命令不支持
		return
	}
	a := s.c.ro().Accel // 只读快照：隧道 goroutine 绝不能等写操作锁
	nodeIP, nodePort := a.NodeIP, a.TCPPort
	user, pass := a.SocksUser, a.SocksPass
	if nodeIP == "" || nodePort <= 0 {
		reply(0x01) // 未在加速
		return
	}

	/* 分流（split.go）：内网 / 大陆目标本地直连，境外目标才走节点。
	   没有这一层时，全机 TUN 会把浏览器、微信、系统更新全绕到首尔出口，
	   实测 baidu 直连 60ms、绕隧道 5768ms —— 这就是"接管全部流量导致阻塞"。
	   直连失败仍回落到节点，宁可慢一点也不要让用户"连不上"。 */
	if ip, ok := resolveTargetIP(target, port); ok && shouldDirectDial(ip) {
		if dc, derr := dialDirect(target, port); derr == nil {
			defer dc.Close()
			reply(0x00)
			s.relay(client, dc)
			return
		} else {
			log.Printf("[socks] 直连 %s:%d 失败（%v），改走节点", target, port, derr)
		}
	}

	t0 := time.Now()
	upstream, err := s.upstreamConnect(nodeIP, int(nodePort), user, pass, target, port)
	/* 真实游戏连接在「发出 CONNECT → 节点回包」这段的耗时，就是加速详情页
	   "加速网络 Ping/Loss" 的数据来源（实测值，不是探测包） */
	connWindowAdd(time.Since(t0).Milliseconds(), err == nil)
	if err != nil {
		log.Printf("[socks] %v", err)
		reply(0x05)
		return
	}
	defer upstream.Close()
	reply(0x00)
	s.relay(client, upstream)
}

// accelAllowIP：允许经过隧道的源 IP；restricted=false 表示未绑定设备、不做限制。
//
// 注意：走 TUN 数据面时，连进来的是本机的 tun2socks（源 127.0.0.1），
// 这里必然放行——真正拦住"别的设备蹭隧道"的是内核里那条
// `nft ... ip saddr <绑定设备>` 规则。本白名单主要给 REDIRECT / 直连调试用。
func (s *socksServer) accelAllowIP() (string, bool) {
	a := s.c.ro().Accel // 只读快照，不等锁
	if !a.Running {
		return "", false
	}
	ip := deviceTargetIP(a)
	return ip, ip != ""
}

// allowSource：这个来源能否使用隧道。
// allowIP 为空 = 未绑定设备，不限制；绑定后只放行该设备与本机回环
// （回环放行是为了路由器自身与本地调试，主机流量永远来自 LAN 地址）。
func allowSource(src, allowIP string) bool {
	if allowIP == "" {
		return true
	}
	return src == allowIP || src == "127.0.0.1" || src == "::1"
}

// clientAddrIP：取对端 IP（去掉端口）
func clientAddrIP(c net.Conn) string {
	if a, ok := c.RemoteAddr().(*net.TCPAddr); ok {
		return a.IP.String()
	}
	host, _, err := net.SplitHostPort(c.RemoteAddr().String())
	if err != nil {
		return ""
	}
	return host
}

// logDeny：拒绝日志做限速（每 10s 最多一条），避免扫描流量刷爆日志
var denyLogAt time.Time

func (s *socksServer) logDeny(client net.Conn, allowIP string) {
	if time.Since(denyLogAt) < 10*time.Second {
		return
	}
	denyLogAt = time.Now()
	log.Printf("[socks] 拒绝 %s：本次加速只服务设备 %s", client.RemoteAddr(), allowIP)
}

// dialNode：连接加速节点并完成 SOCKS5 认证（greeting + RFC1929），
// 返回握手完成的连接，供后续 CONNECT / UDP ASSOCIATE 使用。
// nodeHandshakeTimeout：连节点 + 握手（greeting/认证）的总时限。
// 跨境链路给 10s，但必须有上限——节点偶尔 TCP 连上却不吐 greeting。
const nodeHandshakeTimeout = 10 * time.Second

// dialNode：连节点并完成 SOCKS5 握手（greeting + RFC1929 认证）。
// CONNECT 与 UDP ASSOCIATE 共用，避免两份握手逻辑各写一遍。
//
// 握手阶段整段受 nodeHandshakeTimeout 约束：节点有时 TCP 能连上却不吐 greeting，
// 没有这个 deadline 就会挂在 readFull 上把调用方（探测 / 加速启动）一起拖死。
func dialNode(nodeIP string, nodePort int, user, pass string) (net.Conn, error) {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(nodeIP, strconv.Itoa(nodePort)), nodeHandshakeTimeout)
	if err != nil {
		return nil, fmt.Errorf("连接节点 %s:%d 失败: %v", nodeIP, nodePort, err)
	}
	conn.SetDeadline(time.Now().Add(nodeHandshakeTimeout))
	defer conn.SetDeadline(time.Time{}) // 握手成功即解除，后续由调用方自己控制
	hdr := make([]byte, 2)

	/* Greeting。2026-11-04 01:35 对 113.250.0.208:9999 直接探测的结论：
	     只提议 0x00（无认证）      -> 05 FF  节点拒绝
	     只提议 0x02（用户名/密码）  -> 05 02  选中用户名密码认证
	   所以有账密时必须提议 0x02；0x01 是 GSSAPI，节点不认。
	   另外留一次回落：极老的节点可能只支持 0x00，被拒后再试一把。 */
	greet := func(m byte) (byte, error) {
		if _, err := conn.Write([]byte{0x05, 0x01, m}); err != nil {
			return 0, err
		}
		if readFull(conn, hdr) != nil || hdr[0] != 0x05 {
			return 0, errors.New("节点 SOCKS greeting 失败")
		}
		return hdr[1], nil
	}
	method := byte(0x00)
	if user != "" {
		method = 0x02
	}
	picked, err := greet(method)
	if err != nil {
		conn.Close()
		return nil, err
	}
	if picked == 0xFF && method == 0x02 {
		// 节点只支持无认证（老版本）：换一种提议再试
		if picked, err = greet(0x00); err != nil {
			conn.Close()
			return nil, err
		}
	}
	if picked == 0x02 {
		if user == "" {
			conn.Close()
			return nil, errors.New("节点要求用户名/密码认证，但本次会话没有账密（verify 未拿到凭据）")
		}
		auth := []byte{0x01, byte(len(user))}
		auth = append(auth, user...)
		auth = append(auth, byte(len(pass)))
		auth = append(auth, pass...)
		conn.Write(auth)
		if readFull(conn, hdr) != nil || hdr[1] != 0x00 {
			conn.Close()
			return nil, errors.New("节点用户密码认证失败")
		}
	} else if picked != 0x00 {
		conn.Close()
		if user == "" {
			return nil, errors.New("节点认证方式协商失败（节点回 0xFF：本次会话账密为空）")
		}
		return nil, fmt.Errorf("节点认证方式协商失败（节点回 0x%02X）", picked)
	}
	return conn, nil
}

// ---------------------------------------------------------------- 9997 spy 数据面
/*
 * 来源：fw/docs/spy-protocol-final.md（ak3.pcapng 实测破解，2026-11-01）。
 *
 * 9997 是官方真正的 TCP 数据面，每目标一条连接，全程逐字节混淆：
 *
 *   obf(x) = (248 - x) & 0xFF        // 自逆：编解码同一个函数
 *
 *   C→S  obf(0f 01 02)              greeting：VER=0x0f（不是 0x05）
 *   S→C  obf(05 02)                 选用户名密码
 *   C→S  obf(01 ulen user plen pass) RFC1929，账密 = verify 下发的 user/password
 *   S→C  obf(01 00)                 认证成功
 *   C→S  obf(06 01 00 01 ip4 port)  CONNECT：VER=0x06（不是 0x05）
 *   S→C  obf(06 00 00 01 bnd4 bp)   成功，BND = 节点看到的客户端公网出口
 *   之后双向裸中继，数据本身仍要过 obf
 *
 * 为什么必须走这里：master 9999 是心跳通道，拿它当数据通道转发，
 * 同一目标（百度首页）延迟 5.8s 甚至超时；9997 实测 627ms。
 */

const (
	spyPort    = 9997
	spyVersion = 0x0f // greeting 的私有版本号
	spyConnect = 0x06 // CONNECT 命令的私有版本号
)

var (
	spyHits      int64
	spyFailMu    sync.Mutex
	spyFailAt    time.Time
	spyFailCount int64
)

// spyFailGate：回落日志限频（15s 一次），避免节点不支持时刷屏。
func spyFailGate() bool {
	spyFailMu.Lock()
	defer spyFailMu.Unlock()
	if time.Since(spyFailAt) < 15*time.Second {
		return false
	}
	spyFailAt = time.Now()
	spyFailCount++
	return true
}

func obfByte(b byte) byte { return 248 - b }

// obfConn：把 obf 变换做成 net.Conn 包装，握手与热路径共用一份实现。
// 对调用方完全透明——读写拿到的都是明文。
type obfConn struct{ net.Conn }

func (c obfConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	for i := 0; i < n; i++ {
		p[i] = obfByte(p[i])
	}
	return n, err
}

func (c obfConn) Write(p []byte) (int, error) {
	buf := make([]byte, len(p))
	for i := range p {
		buf[i] = obfByte(p[i])
	}
	n, err := c.Conn.Write(buf)
	if n > len(p) {
		n = len(p) // 报给调用方的永远是明文字节数
	}
	return n, err
}

// (obfConn.Close / LocalAddr / RemoteAddr / SetDeadline 等由内嵌 net.Conn 提供)

// dialSpy：经 9997 建立一条数据面连接并完成 CONNECT。
// 返回的 conn 已解混淆，调用方直接读写明文。
func dialSpy(nodeIP, user, pass string, target net.IP, port int) (net.Conn, error) {
	raw, err := net.DialTimeout("tcp", net.JoinHostPort(nodeIP, strconv.Itoa(spyPort)), nodeHandshakeTimeout)
	if err != nil {
		return nil, fmt.Errorf("连 spy %s:%d 失败: %v", nodeIP, spyPort, err)
	}
	raw.SetDeadline(time.Now().Add(nodeHandshakeTimeout))
	c := obfConn{raw}
	hdr := make([]byte, 2)

	if _, err := c.Write([]byte{spyVersion, 0x01, 0x02}); err != nil {
		raw.Close()
		return nil, fmt.Errorf("spy greeting 发送失败: %v", err)
	}
	if readFull(c, hdr) != nil || hdr[0] != 0x05 || hdr[1] != 0x02 {
		raw.Close()
		return nil, fmt.Errorf("spy greeting 应答异常 (% x)", hdr)
	}

	auth := []byte{0x01, byte(len(user))}
	auth = append(auth, user...)
	auth = append(auth, byte(len(pass)))
	auth = append(auth, pass...)
	if _, err := c.Write(auth); err != nil {
		raw.Close()
		return nil, fmt.Errorf("spy 认证发送失败: %v", err)
	}
	if readFull(c, hdr) != nil || hdr[0] != 0x01 || hdr[1] != 0x00 {
		raw.Close()
		return nil, fmt.Errorf("spy 认证失败 (% x)", hdr)
	}

	req := []byte{spyConnect, 0x01, 0x00, 0x01}
	req = append(req, target.To4()...)
	req = append(req, byte(port>>8), byte(port))
	if _, err := c.Write(req); err != nil {
		raw.Close()
		return nil, fmt.Errorf("spy CONNECT 发送失败: %v", err)
	}
	if readFull(c, hdr) != nil || hdr[1] != 0x00 {
		raw.Close()
		return nil, fmt.Errorf("spy CONNECT 被拒绝 (rep=%d)", hdr[1])
	}
	// BND：06 00 00 01 + 4B 地址 + 2B 端口。给短超时，短格式（只回 2B）也不卡住。
	raw.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	io.ReadFull(c, make([]byte, 8)) // 10B 标准格式；短格式读不到就忽略
	raw.SetDeadline(time.Time{})
	return c, nil
}

// upstreamConnect：与加速节点建立 TCP 隧道（认证 + CONNECT，对齐 C 版上游协商）。
//
// 承载选择（2026-11-02 实测定案）：
//
//	· 9997 spy  = 官方 TCP 数据面，混淆 SOCKS5 变体，百度首页 627ms
//	· 9999 master = 心跳通道，同一目标 5.8s 甚至超时
//
// 所以优先 spy，失败才回落 master（保证节点版本差异下仍可用）。
func (s *socksServer) upstreamConnect(nodeIP string, nodePort int, user, pass, target string, port int) (net.Conn, error) {
	// 域名必须先在本地解析成 IPv4：节点不解析域名。
	// 实测（2026-11-02，香港节点 113.240.73.63）同一个目标 ipinfo.io：
	//   走 IP 34.117.59.81 -> spy 9997，0.35s 拿到 200（出口 101.32.211.108 香港）
	//   走域名 ipinfo.io     -> master 9999，隧道"建立成功"但永远没有数据（节点丢弃 ATYP=03）
	// 国服游戏多用 IP 直连所以一直没暴露；国际服/浏览器流量大量用域名，必须在本地解析。
	// UDP 侧 parseSocksUdpHdr 早已是同样的做法（net.ResolveIPAddr("ip4", host)）。
	if net.ParseIP(target) == nil {
		if ip, err := net.ResolveIPAddr("ip4", target); err == nil {
			target = ip.IP.String()
		} else {
			log.Printf("[socks] 域名解析失败 %s：%v（仍按域名透传，节点大概率丢弃）", target, err)
		}
	}
	// spy 只认 IPv4 字面量（CONNECT ATYP=01）
	if ip := net.ParseIP(target); ip != nil && ip.To4() != nil {
		if conn, err := dialSpy(nodeIP, user, pass, ip.To4(), port); err == nil {
			atomic.AddInt64(&spyHits, 1)
			log.Printf("[socks] spy 9997 隧道已建立 -> %s:%d", target, port)
			return conn, nil
		} else if spyFailGate() {
			log.Printf("[socks] spy 9997 不可用，回落 master 9999：%v", err)
		}
	}
	conn, err := dialNode(nodeIP, nodePort, user, pass)
	if err != nil {
		return nil, err
	}
	hdr := make([]byte, 2)

	// CONNECT 目标地址（IPv4/IPv6/域名）
	msg := []byte{0x05, 0x01, 0x00}
	if ip := net.ParseIP(target); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			msg = append(msg, 0x01)
			msg = append(msg, v4...)
		} else {
			msg = append(msg, 0x04)
			msg = append(msg, ip.To16()...)
		}
	} else {
		msg = append(msg, 0x03, byte(len(target)))
		msg = append(msg, target...)
	}
	msg = append(msg, byte(port>>8), byte(port))
	conn.Write(msg)

	// 响应：0x05 rep rsv atyp [bound]
	if readFull(conn, hdr) != nil || hdr[1] != 0x00 {
		conn.Close()
		return nil, fmt.Errorf("节点 CONNECT 被拒绝 (rep=%d)", hdr[1])
	}
	// 节点回非标准短格式（仅 05 00，无 rsv/atyp/bound，实验定案）；
	// 标准格式则继续消费 bound 字段，用短超时探测区分两种形态
	conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	n, _ := conn.Read(hdr)
	conn.SetReadDeadline(time.Time{})
	if n == 2 {
		switch hdr[1] {
		case 0x01:
			readFull(conn, make([]byte, 6)) // bound v4 + port
		case 0x03:
			var lb [1]byte
			readFull(conn, lb[:])
			readFull(conn, make([]byte, int(lb[0])+2))
		case 0x04:
			readFull(conn, make([]byte, 18)) // bound v6 + port
		}
	}
	log.Printf("[socks] 节点隧道已建立 -> %s:%d", target, port)
	return conn, nil
}

/* ---------------------------------------------------------------- UDP ASSOCIATE */

/*
主机联机对战（PS / Switch / Xbox）的流量几乎全是 UDP：房间同步、NAT 探测、
语音、状态广播。TUN 数据面把它们从 tun0 捞出来之后，tun2socks 会向本地
SOCKS5 发起 UDP ASSOCIATE；这里再向节点发起一次 ASSOCIATE，拿到节点的
UDP 中继端点，然后做无状态的双向转发：

	tun2socks --(SOCKS5 UDP 报文)--> 本地 UDP 口 --> 节点中继端点 --> 游戏服务器

客户端发来的报文本身已经是 SOCKS5 UDP 请求格式（RSV RSV FRAG ATYP ADDR PORT DATA），
与发给节点中继端点的格式完全一致，所以上行可以直接透传，不需要重新封装。
*/

// udpIdle：关联空闲多久后回收（主机待机时可能长时间没有包）
const udpIdle = 10 * time.Minute

// udpRTTGap：静默超过这个间隔后的第一包才当作一次往返采样
const udpRTTGap = 500 * time.Millisecond

// handleUDPAssociate：RFC1928 UDP ASSOCIATE 的完整中继。
func (s *socksServer) handleUDPAssociate(client net.Conn, srcIP string) {
	a := s.c.ro().Accel
	nodeIP, nodePort := a.NodeIP, a.TCPPort
	user, pass := a.SocksUser, a.SocksPass
	if nodeIP == "" || nodePort <= 0 {
		replyAssoc(client, 0x01) // 未在加速
		return
	}

	ctrl, relayHost, relayPort, err := s.upstreamAssociate(nodeIP, int(nodePort), user, pass)
	if err != nil {
		/* 节点不支持 SOCKS5 UDP 中继（实测几乎所有节点都回 05 00 无 BND）。
		   回落到 a5 5a 数据面（udprelay.go，内层原样透传，ak4~ak8 抓包定案）：
		   自己封装帧直发节点 9999/UDP，不再依赖节点中继端点。 */
		if rl := s.c.udpRelayEnsure(); rl != nil {
			s.handleUDPDataplane(client, srcIP, rl)
			return
		}
		/* 数据面也不可用时回 0x07（命令不支持）：tun2socks 会明确知道
		   是"节点不支持"而不是"本地出错"，主机联机的 UDP 流才会被丢弃而不是黑洞。 */
		log.Printf("[socks-udp] %v", err)
		replyAssoc(client, 0x07)
		return
	}
	defer ctrl.Close()
	untrackCtrl := s.track(ctrl)
	defer untrackCtrl()

	pc, err := net.ListenPacket("udp", ":0")
	if err != nil {
		log.Printf("[socks-udp] 本地 UDP 端口创建失败：%v", err)
		replyAssoc(client, 0x01)
		return
	}
	defer pc.Close()
	untrackPC := s.track(pc)
	defer untrackPC()

	/* 回给客户端的 BND 地址必须是它够得着的地址：取它对端连接的本地地址，
	   也就是客户端连进来的那块网卡的 IP（tun2socks 连 127.0.0.1 时就是回环）。 */
	localIP := "127.0.0.1"
	if a, ok := client.LocalAddr().(*net.TCPAddr); ok && a.IP != nil {
		localIP = a.IP.String()
	}
	lp := pc.LocalAddr().(*net.UDPAddr).Port
	replyAssocAddr(client, localIP, lp)
	log.Printf("[socks-udp] UDP 中继已建立：%s:%d -> 节点 %s:%d", localIP, lp, relayHost, relayPort)

	up, err := net.Dial("udp", net.JoinHostPort(relayHost, strconv.Itoa(relayPort)))
	if err != nil {
		log.Printf("[socks-udp] 连节点中继端点失败：%v", err)
		return
	}
	defer up.Close()

	done := make(chan struct{})
	var once sync.Once
	stop := func() {
		once.Do(func() {
			close(done)
			pc.Close()
			up.Close()
		})
	}
	defer stop()

	// 控制连接一断，UDP 关联立即结束（RFC 1928）
	go func() {
		io.Copy(io.Discard, client)
		stop()
	}()

	var peerMu sync.Mutex
	var peer *net.UDPAddr
	/* UDP 没有握手，但"客户端发一包 → 节点回一包"就是一次真实往返。
	   只在一段静默之后的第一包上采样（否则量到的是发包间隔，不是 RTT），
	   样本进同一个 connWindow，给详情页的「加速网络 Ping」当数据源。 */
	var pendingAt, lastReply time.Time

	// 上行：客户端 -> 节点中继端点
	go func() {
		defer stop()
		buf := make([]byte, 65535)
		for {
			pc.SetReadDeadline(time.Now().Add(udpIdle))
			n, addr, rerr := pc.ReadFrom(buf)
			if rerr != nil {
				return
			}
			// 最短 10 字节（RSV2+FRAG1+ATYP1+IPv4 4+PORT 2）；分片暂不支持
			if n < 10 || buf[2] != 0 {
				continue
			}
			ua, ok := addr.(*net.UDPAddr)
			if !ok || !s.udpSourceOK(ua, srcIP) {
				continue
			}
			peerMu.Lock()
			peer = ua
			if pendingAt.IsZero() && time.Since(lastReply) > udpRTTGap {
				pendingAt = time.Now()
			}
			peerMu.Unlock()
			up.SetWriteDeadline(time.Now().Add(5 * time.Second))
			if _, werr := up.Write(buf[:n]); werr != nil {
				return
			}
			atomic.AddInt64(&s.c.bytesUp, int64(n))
		}
	}()

	// 下行：节点中继端点 -> 客户端
	buf := make([]byte, 65535)
	for {
		select {
		case <-done:
			return
		default:
		}
		up.SetReadDeadline(time.Now().Add(udpIdle))
		n, rerr := up.Read(buf)
		if rerr != nil {
			return
		}
		peerMu.Lock()
		if !pendingAt.IsZero() {
			connWindowAdd(time.Since(pendingAt).Milliseconds(), true)
			pendingAt = time.Time{}
			lastReply = time.Now()
		}
		p := peer
		peerMu.Unlock()
		if p == nil {
			continue
		}
		pc.WriteTo(buf[:n], p)
		atomic.AddInt64(&s.c.bytesDown, int64(n))
	}
}

/* ---------------------------------------------------------------- UDP 数据面回落 */

/*
节点普遍没有 SOCKS5 UDP 中继（ASSOCIATE 回 05 00 且无 BND），但节点的
UDP 数据面（9999/UDP，a5 5a 外层 + 游戏载荷原样透传）一直在服务——原 Windows 端
的游戏 UDP 走的就是它（ak4/ak7/ak8 抓包定案）。这里把 tun2socks 发来的
SOCKS5 UDP 报文拆出目的地与载荷，交给 udpRelay 封帧上行；下行反向组装。
*/

// parseSocksUdpHdr：解析客户端 SOCKS5 UDP 请求头（RSV RSV FRAG ATYP ADDR PORT）。
// 返回目的地与载荷。FRAG!=0（分片）不支持。
func parseSocksUdpHdr(p []byte) (*net.UDPAddr, []byte, error) {
	if len(p) < 10 || p[2] != 0 {
		return nil, nil, errors.New("SOCKS5 UDP 报文过短或不支持分片")
	}
	atyp := p[3]
	switch atyp {
	case 0x01:
		if len(p) < 10 {
			return nil, nil, errors.New("IPv4 UDP 报文截断")
		}
		dest := &net.UDPAddr{IP: net.IP(p[4:8]), Port: int(binary.BigEndian.Uint16(p[8:10]))}
		return dest, p[10:], nil
	case 0x03:
		l := int(p[4])
		if len(p) < 5+l+2 {
			return nil, nil, errors.New("域名 UDP 报文截断")
		}
		host := string(p[5 : 5+l])
		port := int(binary.BigEndian.Uint16(p[5+l : 7+l]))
		ip, err := net.ResolveIPAddr("ip4", host)
		if err != nil {
			return nil, nil, fmt.Errorf("域名解析失败 %s: %v", host, err)
		}
		return &net.UDPAddr{IP: ip.IP, Port: port}, p[7+l:], nil
	case 0x04:
		if len(p) < 22 {
			return nil, nil, errors.New("IPv6 UDP 报文截断")
		}
		dest := &net.UDPAddr{IP: net.IP(p[4:20]), Port: int(binary.BigEndian.Uint16(p[20:22]))}
		return dest, p[22:], nil
	}
	return nil, nil, fmt.Errorf("未知 ATYP 0x%02x", atyp)
}

// buildSocksUdpHdr：组下行 SOCKS5 UDP 报文（ATYP=1，IPv4）
func buildSocksUdpHdr(dest *net.UDPAddr, payload []byte) []byte {
	b := make([]byte, 10+len(payload))
	b[3] = 0x01
	copy(b[4:8], dest.IP.To4())
	binary.BigEndian.PutUint16(b[8:10], uint16(dest.Port))
	copy(b[10:], payload)
	return b
}

// handleUDPDataplane：UDP ASSOCIATE 的数据面回落中继。
//
//	tun2socks --(SOCKS5 UDP 报文)--> 本地 UDP 口
//	  -> parseSocksUdpHdr -> udpRelay(a5 5a 外层) -> 节点 9999/UDP -> 游戏服务器
func (s *socksServer) handleUDPDataplane(client net.Conn, srcIP string, rl *udpRelay) {
	pc, err := net.ListenPacket("udp", ":0")
	if err != nil {
		log.Printf("[socks-udp] 本地 UDP 端口创建失败：%v", err)
		replyAssoc(client, 0x01)
		return
	}
	defer pc.Close()
	untrackPC := s.track(pc)
	defer untrackPC()

	localIP := "127.0.0.1"
	if a, ok := client.LocalAddr().(*net.TCPAddr); ok && a.IP != nil {
		localIP = a.IP.String()
	}
	lp := pc.LocalAddr().(*net.UDPAddr).Port
	replyAssocAddr(client, localIP, lp)
	log.Printf("[socks-udp] UDP 数据面中继已建立：%s:%d -> 节点 %s（a5 5a 透传）", localIP, lp, rl.node)

	cl := rl.newClient()
	defer rl.removeClient(cl)

	done := make(chan struct{})
	var once sync.Once
	stop := func() {
		once.Do(func() {
			close(done)
			pc.Close()
		})
	}
	defer stop()

	// 控制连接一断，UDP 关联立即结束（RFC 1928）
	go func() {
		io.Copy(io.Discard, client)
		stop()
	}()

	var peerMu sync.Mutex
	var peer *net.UDPAddr
	var pendingAt, lastReply time.Time

	// 上行：客户端 -> 数据面
	go func() {
		defer stop()
		buf := make([]byte, 65535)
		for {
			pc.SetReadDeadline(time.Now().Add(udpIdle))
			n, addr, rerr := pc.ReadFrom(buf)
			if rerr != nil {
				return
			}
			ua, ok := addr.(*net.UDPAddr)
			if !ok || !s.udpSourceOK(ua, srcIP) {
				continue
			}
			peerMu.Lock()
			peer = ua
			if pendingAt.IsZero() && time.Since(lastReply) > udpRTTGap {
				pendingAt = time.Now()
			}
			peerMu.Unlock()
			dest, payload, perr := parseSocksUdpHdr(buf[:n])
			if perr != nil {
				log.Printf("[socks-udp] %v", perr)
				continue
			}
			if werr := rl.sendTo(cl, dest, payload); werr != nil {
				log.Printf("[socks-udp] 数据面上行失败：%v", werr)
			}
			atomic.AddInt64(&s.c.bytesUp, int64(n))
		}
	}()

	// 下行：数据面 -> 客户端
	for {
		select {
		case <-done:
			return
		case d := <-cl.ch:
			peerMu.Lock()
			if !pendingAt.IsZero() {
				connWindowAdd(time.Since(pendingAt).Milliseconds(), true)
				pendingAt = time.Time{}
				lastReply = time.Now()
			}
			p := peer
			peerMu.Unlock()
			if p == nil {
				continue
			}
			pc.WriteTo(buildSocksUdpHdr(d.dest, d.data), p)
		}
	}
}

// upstreamAssociate：向节点发起 UDP ASSOCIATE，返回控制连接与节点的中继端点。
// 控制连接必须保持打开——RFC 1928 规定关联随它一起结束。
func (s *socksServer) upstreamAssociate(nodeIP string, nodePort int, user, pass string) (net.Conn, string, int, error) {
	conn, err := dialNode(nodeIP, nodePort, user, pass)
	if err != nil {
		return nil, "", 0, err
	}
	/* 读超时必须设：绝大多数节点对 UDP ASSOCIATE 不回任何字节（no-relay），
	   无限阻塞会把上层 tun2socks 的 ASSOCIATE 永久挂死，回落 a5 5a 数据面的
	   分支也就永远走不到（表现为主机 UDP 全黑洞、日志一条 socks-udp 都没有）。 */
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	// DST 填 0.0.0.0:0，由节点决定中继端点
	conn.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	host, port, _, rerr := readSocksBound(conn)
	if rerr != nil {
		conn.Close()
		return nil, "", 0, rerr
	}
	conn.SetDeadline(time.Time{}) // 中继阶段不设期限
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = nodeIP
	}
	return conn, host, port, nil
}

// readSocksBound：解析 SOCKS5 响应里的 BND.ADDR / BND.PORT。
//
// 节点对 CONNECT 回过"短格式"（只有 05 00，省掉 RSV/ATYP/BOUND），这里两种
// 形态都兼容：读完 ver/rep 后看下一个字节，是 0x00 就是标准格式的 RSV，
// 否则直接当 ATYP。解析不出来时把原始字节写进错误信息，方便在真机上对协议。
func readSocksBound(c net.Conn) (string, int, byte, error) {
	br := bufio.NewReader(c)
	head := make([]byte, 2)
	if _, err := io.ReadFull(br, head); err != nil {
		return "", 0, 0, fmt.Errorf("读节点响应失败: %v", err)
	}
	if head[0] != 0x05 {
		return "", 0, 0, fmt.Errorf("节点响应版本异常 (0x%02x)", head[0])
	}
	rep := head[1]
	if rep != 0x00 {
		return "", 0, rep, fmt.Errorf("节点拒绝 UDP ASSOCIATE (rep=%d)", rep)
	}
	b, err := br.ReadByte()
	if err != nil {
		return "", 0, rep, errors.New("节点未回 BND 地址（大概率不支持 UDP 中继）")
	}
	atyp := b
	if b == 0x00 { // 标准格式的 RSV，后面才是 ATYP
		atyp, err = br.ReadByte()
		if err != nil {
			return "", 0, rep, fmt.Errorf("读 ATYP 失败: %v", err)
		}
	}
	var host string
	switch atyp {
	case 0x01:
		b4 := make([]byte, 4)
		if _, err = io.ReadFull(br, b4); err != nil {
			return "", 0, rep, err
		}
		host = net.IP(b4).String()
	case 0x04:
		b16 := make([]byte, 16)
		if _, err = io.ReadFull(br, b16); err != nil {
			return "", 0, rep, err
		}
		host = net.IP(b16).String()
	case 0x03:
		l, lerr := br.ReadByte()
		if lerr != nil {
			return "", 0, rep, lerr
		}
		d := make([]byte, int(l))
		if _, err = io.ReadFull(br, d); err != nil {
			return "", 0, rep, err
		}
		host = string(d)
	default:
		return "", 0, rep, fmt.Errorf("BND 地址类型异常 (atyp=0x%02x)", atyp)
	}
	p := make([]byte, 2)
	if _, err = io.ReadFull(br, p); err != nil {
		return "", 0, rep, err
	}
	port := int(binary.BigEndian.Uint16(p))
	if port == 0 {
		return "", 0, rep, errors.New("节点 BND 端口为 0（不支持 UDP 中继）")
	}
	return host, port, rep, nil
}

// replyAssoc：UDP ASSOCIATE 的拒绝响应（不带可用地址）
func replyAssoc(client net.Conn, rep byte) {
	client.Write([]byte{0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
}

// replyAssocAddr：UDP ASSOCIATE 的成功响应，告诉客户端往哪儿发 UDP
func replyAssocAddr(client net.Conn, host string, port int) {
	ip := net.ParseIP(host)
	msg := []byte{0x05, 0x00, 0x00}
	if v4 := ip.To4(); v4 != nil {
		msg = append(msg, 0x01)
		msg = append(msg, v4...)
	} else if v6 := ip.To16(); v6 != nil {
		msg = append(msg, 0x04)
		msg = append(msg, v6...)
	} else {
		// 兜底：当域名塞进去（节点/客户端都按 ATYP=3 解析）
		msg = append(msg, 0x03, byte(len(host)))
		msg = append(msg, host...)
	}
	msg = append(msg, byte(port>>8), byte(port))
	client.Write(msg)
}

// udpSourceOK：数据报来源校验。
// 只接受控制连接的对端 IP，或本机地址——tun2socks 的关联走回环，
// 但它发数据报用的是回给它的 BND 地址（可能是 LAN 地址）而非回环。
func (s *socksServer) udpSourceOK(addr *net.UDPAddr, srcIP string) bool {
	if addr == nil {
		return false
	}
	if addr.IP.String() == srcIP {
		return true
	}
	return isHostIP(addr.IP)
}

var (
	hostIPOnce sync.Once
	hostIPSet  map[string]bool
)

// isHostIP：这个 IP 是不是本机某个网卡上的地址（含回环）
func isHostIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() {
		return true
	}
	hostIPOnce.Do(func() {
		hostIPSet = map[string]bool{}
		if addrs, err := net.InterfaceAddrs(); err == nil {
			for _, a := range addrs {
				if n, ok := a.(*net.IPNet); ok && n.IP != nil {
					hostIPSet[n.IP.String()] = true
				}
			}
		}
	})
	return hostIPSet[ip.String()]
}

// relay：双向中继并累计流量（对齐 C 版 poll 中继；任一侧断开即结束隧道）。
func (s *socksServer) relay(a, b net.Conn) {
	buf := make([]byte, 8192)
	pipe := func(src, dst net.Conn, up bool) {
		for {
			n, err := src.Read(buf)
			if n > 0 {
				if up {
					atomic.AddInt64(&s.c.bytesUp, int64(n))
				} else {
					atomic.AddInt64(&s.c.bytesDown, int64(n))
				}
				if _, werr := dst.Write(buf[:n]); werr != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); pipe(a, b, true); b.Close() }()
	go func() { defer wg.Done(); pipe(b, a, false); a.Close() }()
	wg.Wait()
}

func boolByte(b bool) byte {
	if b {
		return 1
	}
	return 0
}

/* ---------------------------------------------------------------- 加速网络实测窗口 */

/*
加速网络一段（节点→游戏服务器）只能靠真实游戏连接度量：

	节点只放行该游戏的特征流量，自造探测包会被 rep=1 拒绝。
	这里滚动保留最近 32 次连接的结果，Ping 取成功样本平均、Loss 取失败占比。
*/
const connWinSize = 32

type connSample struct {
	ms int64
	ok bool
}

var (
	connMu  sync.Mutex
	connWin = make([]connSample, 0, connWinSize)
)

func connWindowAdd(ms int64, ok bool) {
	connMu.Lock()
	connWin = append(connWin, connSample{ms: ms, ok: ok})
	if len(connWin) > connWinSize {
		connWin = connWin[len(connWin)-connWinSize:]
	}
	connMu.Unlock()
}

func connWindowStat() probeStat {
	connMu.Lock()
	defer connMu.Unlock()
	if len(connWin) == 0 {
		return noStat
	}
	var sum int64
	ok := 0
	for _, s := range connWin {
		if s.ok {
			ok++
			sum += s.ms
		}
	}
	if ok == 0 {
		return probeStat{-1, 100}
	}
	return probeStat{sum / int64(ok), int64((len(connWin) - ok) * 100 / len(connWin))}
}

func connWindowReset() {
	connMu.Lock()
	connWin = connWin[:0]
	connMu.Unlock()
}
