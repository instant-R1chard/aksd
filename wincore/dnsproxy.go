/*
 * dnsproxy.go - 本地 DNS 代理：把「域名」变成「路由」的那一环
 *
 * 要解决的问题（一句话）：TUN 白名单模式漏一个 CDN 段，商店就直连；而直连
 * 就学不到；学不到下次还漏。自锁。
 *
 * 破局点在时序上，不在抓包上：
 *
 *	应用要连 store.steampowered.com，**必然先解析域名，再 connect**。
 *	解析走的是系统 DNS。如果我们把系统 DNS 指向本机，就能在应答交还给
 *	应用之前，拿到 (域名 → IP)，把该 IP 的路由先下发到 wintun——
 *	应用 connect 时路由已经在那儿了，一次都不会漏。
 *
 * 这是原端 WFP 之外另一条等价路径：它靠"进程"圈定流量，我们靠"域名解析"
 * 圈定流量。区别是 WFP 要签名内核驱动，DNS 层只要一个用户态 UDP socket，
 * 而且是跨平台的（OpenWrt 上就是 dnsmasq 的 ipset/nftset，同一套语义）。
 *
 * 三条铁律：
 *
 *  1. **旁路，不接管**。报文原样转发给系统原 DNS，只旁听应答。不做递归、
 *     不做缓存、不改写。解析失败只影响"这次学没学到"，绝不影响上网。
 *  2. **不做域名白名单**。哪些域名该加速，由 noteDomainResolved 用"邻域
 *     外推"判断（IP 与已下发的游戏目标段同 /16 才收），不靠硬编码
 *     steampowered.com 之类的后缀——加速器不是 Steam 专用工具。
 *  3. **失败必须可回退**。端口被占、上游全挂、管理员权限丢失，都直接返回
 *     error，由调用方保持原样（DNS 还指原服务器），加速照常但会漏段。
 */
package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// dnsListenAddr 是变量而不是常量：端到端测试要绑随机端口（127.0.0.1:0），
// 否则一台机器上只能跑一个实例、且要求 53 端口空闲。
var dnsListenAddr = "127.0.0.1:53"

const (
	dnsUpTimeout = 2500 * time.Millisecond
	dnsClientTTL = 10 * time.Second // 客户端连接空闲上限
)

// dnsProxy：本地 53 端口的转发器。
type dnsProxy struct {
	upstream []string // "1.2.3.4:53"
	onA      func(host string, ips []netip.Addr) int

	udp  *net.UDPConn
	tcp  net.Listener
	addr string // 实际监听地址（端口可能被系统改写为别的值）

	closing  atomic.Bool
	wg       sync.WaitGroup
	queries  atomic.Uint64
	answered atomic.Uint64
	failed   atomic.Uint64
	learned  atomic.Uint64 // onA 真正收下的 IP 数

	errMu   sync.Mutex
	lastErr string
}

/*
startDNSProxy：起本地 DNS 代理。

upstream 必须是**改系统 DNS 之前**抓到的快照：一旦系统 DNS 指向 127.0.0.1，
再查 Get-DnsClientServerAddress 拿到的就是自己，转发会绕回本进程死循环。
*/
func startDNSProxy(upstream []string, onA func(string, []netip.Addr) int) (*dnsProxy, error) {
	/* 上游必须是「主机:端口」形式。系统 DNS 列表里拿到的是裸 IP（10.0.0.1），
	   直接交给 net.Dial 会报 "missing port in address" —— 2026-11-04 04:38
	   实测就是这个：status 里 queries=11 / failed=11，nslookup 127.0.0.1 全
	   返回 SERVFAIL，而 nslookup 10.0.0.1 正常。统一在这里补 :53。 */
	ups := make([]string, 0, len(upstream))
	for _, u := range upstream {
		u = strings.TrimSpace(u)
		if u == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(u); err != nil {
			u = net.JoinHostPort(u, "53")
		}
		ups = append(ups, u)
	}
	if len(ups) == 0 {
		return nil, errors.New("没有可用的上游 DNS（系统未配置 IPv4 DNS）")
	}

	la, err := net.ResolveUDPAddr("udp4", dnsListenAddr)
	if err != nil {
		return nil, err
	}
	uc, err := net.ListenUDP("udp4", la)
	if err != nil {
		return nil, fmt.Errorf("绑定 %s 失败（可能被其它 DNS 服务占用）：%w", dnsListenAddr, err)
	}
	/* TCP 绑「UDP 实际拿到的地址」，而不是再解析一次 dnsListenAddr：
	   端口写 0 时两次解析会分配两个不同的随机端口，测试里就连不上。 */
	bound := uc.LocalAddr().String()
	ln, err := net.Listen("tcp4", bound)
	if err != nil {
		// TCP 只在大响应/截断重试时用到，缺了不影响主流路径
		log.Printf("[dns] TCP %s 不可用（%v），仅提供 UDP", bound, err)
		ln = nil
	}
	p := &dnsProxy{upstream: ups, onA: onA, udp: uc, tcp: ln, addr: bound}
	p.wg.Add(1)
	go p.serveUDP()
	if ln != nil {
		p.wg.Add(1)
		go p.serveTCP()
	}
	log.Printf("[dns] 本地 DNS 代理已启动 %s，上游 %v", bound, ups)
	return p, nil
}

/*
Stop：关闭监听，立刻返回。

**不等 serve 协程退出**，这不是偷懒：Stop 是在 winTunStopLocked 里、持着
winTunMu 被调用的；而一条正在处理的查询会走 resolve → onA → pushRoutes →
routePrune，同样要拿 winTunMu。等下去就是死锁，只能靠超时解开——每次停止
加速白等 2 秒，正是上一版 winTunStop 卡死的老毛病。

关闭 socket 之后 serve 协程会在下一次 Read/Write 上立刻返回；正在等上游的
那条最多再活 2.5 秒，且它的回调会看到 winTunActive=false 而直接放弃。
*/
func (p *dnsProxy) Stop() {
	if p == nil || !p.closing.CompareAndSwap(false, true) {
		return
	}
	if p.udp != nil {
		p.udp.Close()
	}
	if p.tcp != nil {
		p.tcp.Close()
	}
	log.Printf("[dns] 代理已停止（查询 %d / 应答 %d / 失败 %d / 补段 %d）",
		p.queries.Load(), p.answered.Load(), p.failed.Load(), p.learned.Load())
}

func (p *dnsProxy) noteErr(err error) {
	p.errMu.Lock()
	p.lastErr = err.Error()
	p.errMu.Unlock()
}

func (p *dnsProxy) serveUDP() {
	defer p.wg.Done()
	buf := make([]byte, 4096)
	for {
		n, addr, err := p.udp.ReadFromUDP(buf)
		if err != nil {
			if p.closing.Load() {
				return
			}
			// 单个客户端的 ICMP 不可达会让 ReadFromUDP 报错，不能因此退出
			continue
		}
		if n < dnsHdrLen {
			continue
		}
		req := make([]byte, n)
		copy(req, buf[:n])
		p.queries.Add(1)
		p.wg.Add(1)
		go func(q []byte, to *net.UDPAddr) {
			defer p.wg.Done()
			resp := p.resolve(q, false)
			if resp == nil {
				p.failed.Add(1)
				resp = dnsFailReply(q)
			}
			if resp == nil {
				return
			}
			if p.closing.Load() {
				return
			}
			p.udp.WriteToUDP(resp, to)
		}(req, addr)
	}
}

func (p *dnsProxy) serveTCP() {
	defer p.wg.Done()
	for {
		conn, err := p.tcp.Accept()
		if err != nil {
			if p.closing.Load() {
				return
			}
			continue
		}
		p.wg.Add(1)
		go func(c net.Conn) {
			defer p.wg.Done()
			defer c.Close()
			c.SetDeadline(time.Now().Add(dnsClientTTL))
			for {
				req, err := readDNSFrame(c)
				if err != nil {
					return
				}
				p.queries.Add(1)
				resp := p.resolve(req, true)
				if resp == nil {
					p.failed.Add(1)
					resp = dnsFailReply(req)
				}
				if resp == nil {
					return
				}
				if err := writeDNSFrame(c, resp); err != nil {
					return
				}
			}
		}(conn)
	}
}

/*
resolve：转发 + 旁听 + 学习。返回 nil 表示"这次彻底失败"。

学习必须在**返回应答之前**完成：调用方拿到 resp 就会立刻回给应用，
应用可能在同一毫秒发起 connect。路由晚一毫秒，这一条连接就直连了。
*/
func (p *dnsProxy) resolve(req []byte, tcp bool) []byte {
	resp, err := p.exchange(req, tcp)
	if err != nil {
		p.noteErr(err)
		return nil
	}
	p.answered.Add(1)
	if p.onA != nil {
		if host, ips, ok := dnsAnswerA(resp); ok && len(ips) > 0 && host != "" {
			// 返回值 = 这次真正补进目标集的段数（0 表示"这条域名不需要加速"）
			if n := p.onA(host, ips); n > 0 {
				p.learned.Add(uint64(n))
			}
		}
	}
	return resp
}

// exchange：依次尝试上游，第一个成功的就用。全失败返回最后一个错误。
func (p *dnsProxy) exchange(req []byte, tcp bool) ([]byte, error) {
	var lastErr error
	for _, up := range p.upstream {
		resp, err := p.exchangeOne(up, req, tcp)
		if err == nil {
			return resp, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("没有上游 DNS 可尝试")
	}
	return nil, lastErr
}

func (p *dnsProxy) exchangeOne(up string, req []byte, tcp bool) ([]byte, error) {
	if tcp {
		d := net.Dialer{Timeout: dnsUpTimeout, Control: directControl}
		conn, err := d.Dial("tcp4", up)
		if err != nil {
			return nil, err
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(dnsUpTimeout))
		if err := writeDNSFrame(conn, req); err != nil {
			return nil, err
		}
		return readDNSFrame(conn)
	}

	/* 出口必须钉在物理网卡上（directControl）：TUN 起来之后，普通 UDP 拨号
	   会按默认路由回到 wintun，再被判成"境外"送进隧道，而节点不转发到
	   DNS 服务器的查询 —— 结果是"改完 DNS 整机解析全挂"。 */
	d := net.Dialer{Timeout: dnsUpTimeout, Control: directControl}
	conn, err := d.Dial("udp4", up)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(dnsUpTimeout))
	if _, err := conn.Write(req); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	if n < dnsHdrLen {
		return nil, errors.New("上游应答过短")
	}
	if binary.BigEndian.Uint16(buf[:2]) != binary.BigEndian.Uint16(req[:2]) {
		return nil, errors.New("上游应答 ID 不匹配")
	}
	out := make([]byte, n)
	copy(out, buf[:n])
	return out, nil
}

/* ---------------------------------------------------------- 帧与失败应答 */

func readDNSFrame(r net.Conn) ([]byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	if n < dnsHdrLen {
		return nil, errors.New("DNS over TCP 帧长度非法")
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func writeDNSFrame(w net.Conn, msg []byte) error {
	if len(msg) > 65535 {
		return errors.New("DNS 报文超过 65535 字节")
	}
	buf := make([]byte, 2+len(msg))
	binary.BigEndian.PutUint16(buf, uint16(len(msg)))
	copy(buf[2:], msg)
	_, err := w.Write(buf)
	return err
}

/*
dnsFailReply：上游全挂时给客户端一个 SERVFAIL。

为什么必须回包而不是干等：系统 DNS 客户端的默认超时是 1s×2 次尝试，一台机器
同时有几条解析在等，就是"打开网页要卡十来秒"。立刻 SERVFAIL 会让应用马上
换下一个解析结果或报错，比黑屏等待好得多。
*/
func dnsFailReply(req []byte) []byte {
	if len(req) < dnsHdrLen {
		return nil
	}
	out := make([]byte, dnsHdrLen)
	copy(out, req[:dnsHdrLen])

	// QR=1 / 保留 Opcode / RD 原样 / RA=1 / RCODE=SERVFAIL
	flags := binary.BigEndian.Uint16(req[2:4])
	flags |= 0x8000 // QR：这是应答
	flags |= 0x0080 // RA：本代理可递归（虽然这次失败了）
	flags &^= 0x000F
	flags |= 0x0002 // SERVFAIL
	binary.BigEndian.PutUint16(out[2:4], flags)

	// 只带一个问题段，三个计数按实际内容重写
	binary.BigEndian.PutUint16(out[4:6], 0)
	binary.BigEndian.PutUint16(out[6:8], 0)
	binary.BigEndian.PutUint16(out[8:10], 0)
	binary.BigEndian.PutUint16(out[10:12], 0)
	if binary.BigEndian.Uint16(req[4:6]) == 0 {
		return out
	}
	if _, off, ok := dnsReadName(req, dnsHdrLen); ok && off+4 <= len(req) {
		out = append(out, req[dnsHdrLen:off+4]...)
		binary.BigEndian.PutUint16(out[4:6], 1)
	}
	return out
}
