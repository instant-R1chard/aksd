/*
 * udprace.go - TUN 的 UDP 到底走隧道还是直连：拿真实首包去问，一次定局
 *
 * 为什么不能靠 probe 判定（这是 2026-11-04 那轮 "capable 还是 false" 的根因）：
 *
 *	probe 的目标是 DNS（223.5.5.5:53 / 119.29.29.29:53 / 8.8.8.8:53）。而节点对
 *	UDP 目的地做的是**游戏流量白名单**——非游戏目标直接丢，不回包也不 RST。
 *	换句话说：**用 DNS 去探游戏 UDP，永远探不出来**，标准封装不行，
 *	私密封装一样不行——不是协议不对，是目标不合法。
 *
 *	把这件事报成 capable=false 是把"没测出来"说成了"不支持"，然后下游据此把
 *	UDP 全部直连，用户看到的就是"加速了但 ping 一点没变"。
 *
 * 正确的判据只能来自真实流量：游戏自己发的第一个 UDP 包。
 *
 *	1. 新目的地首包 → 先按数据面封装发中继，等这个会话的第一帧下行
 *	   （ak7 实测 115ms；内层是原样透传，见 udprelay.go 定案）；
 *	2. 回了 → 这个目的地走中继，之后不再等；
 *	3. 没回 → 这一包补发直连；连续 2 个目的地都这样 → 判定"这个节点不转这类
 *	   目标"，之后新流**不再阻塞等待**，但仍会先发一帧中继、600ms 没回再降级直连。
 *
 * 为什么"判死"只管等不等、不管试不试（2026-11-04 06:50 改，07:1x 再改）：
 *
 *	akd 是按路由导流的，进隧道的 UDP 里混着大量非游戏流量（Xbox Game Bar 的
 *	TURN/DTLS、Steam SDR、浏览器 QUIC）。它们本来就会被节点按白名单丢掉，
 *	于是两个这种流就能把 dead 置位，游戏真正的对局 UDP 一整个冷却周期都进不了隧道。
 *
 *	现在分三种情况，各自的目的不同：
 *	  · 进程明确不是游戏 → 直接直连，连中继帧都不发（udpowner_windows.go 认出 exe）
 *	  · 判死冷却中       → 这一包立刻走直连，另起一条 goroutine 丢一帧探活
 *	                       （每个目的地只丢一次）。旧写法是先发中继再等 600ms，
 *	                       等于给每条新流开一个 600ms 的黑洞
 *	  · 已确认在转       → 先中继 + 600ms 异步降级
 *
 *	"等 600ms"只留给最前面 udpRaceMiss 条游戏流——那是唯一能拿到"节点到底转不转"
 *	这个答案的时刻，之后不该再有任何数据包为它停留。
 *
 * 判定是**按目的地**的，不是一次定全局：节点放行整个游戏，不代表放行这个游戏
 * 用到的每一条 UDP 流（语音、遥测常常是另一批 IP）。已经确认能转之后，新目的地
 * 走"先中继 + 600ms 异步降级"——好的情况零延迟，坏的情况只丢首包、不拖慢后续。
 *
 * 每条流的归属进程（udpowner_windows.go）会写进状态，check 里直接显示是
 * `Rubber Bandits.exe` 还是 `XboxApp.exe` —— 别再把别人的 TURN 流量当成
 * "UDP 加速失败"来排查。
 *
 * 为什么不并发双发（relay + direct 同时发）：
 *
 *	中继和直连的**源端口不同**（中继的出口端口在节点上），同一个首包发两路，
 *	游戏服务器会看成两个独立会话——比不加速更糟。所以只在超时之后补发。
 */
package main

import (
	"errors"
	"log"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	udpRaceMiss  = 2 // 连续多少个目的地没 ACK 就判死
	udpRaceDGram = 65535

	destUnknown int8 = 0
	destRelay   int8 = 1
	destDirect  int8 = 2
)

// udpRaceWait 是变量而不是常量：测试要把它压到几十毫秒，否则每条用例要等 0.6s。
var udpRaceWait = 600 * time.Millisecond // 首包等节点 ACK 的上限

// raceDest：单个目的地的判定态
type raceDest struct {
	down  chan struct{}
	once  sync.Once
	state int8 // destUnknown / destRelay / destDirect
	armed bool // 是否已挂上异步降级

	pkts   int64     // 这个目的地发了多少包
	t0     time.Time // 首包时刻（算 ACK 往返）
	ackMs  int64     // 首帧下行比首包晚了多少毫秒（-1 = 还没回）
	proc   string    // 这条流的本地 socket 属于哪个 exe（udpowner_windows.go）
	probed bool      // 判死之后是否已经丢过一帧探活（每个目的地只丢一次）
}

// udpRace：一次加速会话内的 UDP 走法判定（随加速启停重建）
type udpRace struct {
	core *Core

	mu    sync.Mutex
	dests map[string]*raceDest
	missN int

	alive   atomic.Bool  // 至少有一个目的地被节点确认在转
	dead    atomic.Bool  // 连续 miss 够数：暂时判定"这次不转"
	deadAt  atomic.Int64 // 判死时刻（unix 毫秒），到 cooldown 后自动解除
	acks    atomic.Int64
	relayed atomic.Int64 // 确认走中继（收到过该目的地下行帧）的包数
	relayTx atomic.Int64 // 实际发给中继的包数（含没等到回包的）
	directd atomic.Int64 // 走直连的包数

	ackCh   chan struct{} // 首个下行帧到达时关闭
	ackOnce sync.Once
}

/*
udpRaceDeadCool：判死后的冷却时间。

"判死"现在的含义是**不再为未知目的地阻塞 600ms**，而不是"不再试中继"（见文件头）。
之所以还要有冷却：冷却期内连阻塞都不做——真不转的节点不该每条新流都白等 600ms；
冷却到期后重新给一次阻塞探路的机会，真转的节点就不会被别人的流量长期误伤。

2026-11-04 06:50 之前这条更强硬：dead 期间连中继帧都不发，直接走直连。实测下来
那是错的 —— 进隧道的 UDP 里混着 Xbox Game Bar 的 TURN/DTLS 和 Steam SDR，它们
本来就会被节点按白名单丢掉，两个就能置位 dead，然后游戏真正的对局 UDP 一整个
冷却周期都进不了隧道。现在 dead 只影响"等不等"。
*/
const udpRaceDeadCoolDef = 20 * time.Second

// 变量而不是常量：测试要把它压到几十毫秒，否则一条用例得等 20 秒。
var udpRaceDeadCool = udpRaceDeadCoolDef

func newUDPRace(c *Core) *udpRace {
	r := &udpRace{core: c, dests: map[string]*raceDest{}, ackCh: make(chan struct{})}
	/* 手动挡（排障/A-B 用）：
	   AKD_UDP=direct  → 完全不试中继，UDP 全直连
	   AKD_UDP=relay   → 直接当中继可用（拿真实对局验证节点转不转）
	 不设就是自动判定（首包探路）。 */
	switch strings.ToLower(strings.TrimSpace(os.Getenv("AKD_UDP"))) {
	case "direct":
		r.dead.Store(true)
		r.deadAt.Store(time.Now().Add(10 * 365 * 24 * time.Hour).UnixMilli())
		log.Printf("[udp] AKD_UDP=direct：UDP 一律直连（手动指定）")
	case "relay", "tunnel":
		r.alive.Store(true)
		log.Printf("[udp] AKD_UDP=relay：UDP 一律走中继（手动指定，可能不通）")
	}
	return r
}

/*
isDead：当前是否处于"判定不转"的冷却期。

带冷却的原因见 udpRaceDeadCool 的注释。冷却到期后顺手把状态复位，
让下一次首包重新走"中继 + 等 ACK"这条路。
*/
func (r *udpRace) isDead() bool {
	if !r.dead.Load() {
		return false
	}
	at := r.deadAt.Load()
	if at == 0 || time.Now().UnixMilli()-at < udpRaceDeadCool.Milliseconds() {
		return true
	}
	if r.dead.CompareAndSwap(true, false) {
		r.mu.Lock()
		r.missN = 0
		r.mu.Unlock()
		r.deadAt.Store(0)
		log.Printf("[udp] 判死冷却结束（%v），下一条新流重新试中继", udpRaceDeadCool)
	}
	return false
}

// dest：取（或建）某个目的地的判定态
func (r *udpRace) dest(key string) *raceDest {
	r.mu.Lock()
	defer r.mu.Unlock()
	d := r.dests[key]
	if d == nil {
		d = &raceDest{down: make(chan struct{}), ackMs: -1, t0: time.Now()}
		r.dests[key] = d
	}
	return d
}

// setProc：登记这条流属于哪个进程（由 winSplitDialer.DialUDP 在拨号时喂进来）。
// 只用于状态展示与"这条到底是不是游戏流量"的判断，不影响走法。
func (r *udpRace) setProc(key, proc string) {
	if proc == "" {
		return
	}
	d := r.dest(key)
	r.mu.Lock()
	if d.proc == "" {
		d.proc = proc
	}
	r.mu.Unlock()
}

// destState：读状态（持锁，避免与异步降级竞争）
func (r *udpRace) destState(d *raceDest) int8 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return d.state
}

// noteDown：收到节点的下行帧 —— 这是"节点在转这个会话"的硬证据。
// key 为目的地（ip:port）；空表示只知道"有节点在转"，不落到具体流。
func (r *udpRace) noteDown(key string) {
	r.acks.Add(1)
	r.ackOnce.Do(func() { close(r.ackCh) })
	/* 有回包就说明节点在转，把"判死"撤掉：冷却是给"没回包"的场景兜底的，
	   已经证明能转的时候还留着判死，会让后面的流白白直连。 */
	r.dead.Store(false)
	r.deadAt.Store(0)
	r.mu.Lock()
	r.missN = 0
	r.mu.Unlock()
	if r.alive.CompareAndSwap(false, true) {
		log.Printf("[udp] 节点回了下行帧 → 联机流量确认走隧道（与 TCP 同一节点）")
	}
	if key == "" {
		return
	}
	d := r.dest(key)
	r.mu.Lock()
	if d.state == destUnknown {
		d.state = destRelay
	}
	if d.ackMs < 0 && !d.t0.IsZero() {
		d.ackMs = time.Since(d.t0).Milliseconds()
	}
	r.mu.Unlock()
	d.once.Do(func() { close(d.down) })
}

// noteMiss：这个目的地等 ACK 超时。连续够数就判死（冷却期内其余流直连）。
func (r *udpRace) noteMiss(d *raceDest) {
	select {
	case <-d.down:
		r.mu.Lock()
		if d.state == destUnknown {
			d.state = destRelay
		}
		r.mu.Unlock()
		return // 期间其实回过（并发路径先到）
	default:
	}
	r.mu.Lock()
	if d.state == destUnknown {
		d.state = destDirect
	}
	r.missN++
	n := r.missN
	r.mu.Unlock()
	if n >= udpRaceMiss && !r.alive.Load() && !r.dead.Load() {
		r.deadAt.Store(time.Now().UnixMilli())
		if r.dead.CompareAndSwap(false, true) {
			log.Printf("[udp] %d 个目的地首包都没等到节点回包 → %v 内新流不再阻塞等待（仍会先试一帧中继，"+
				"没回再补发直连）；TCP 仍走节点。有任一帧下行就立刻恢复。", n, udpRaceDeadCool)
		}
	}
}

// armFallback：已确认节点能转的前提下，新目的地走中继 + 异步降级。
// 好的情况（节点转这条流）零延迟；坏的情况只丢首包，600ms 后这条流改直连。
func (r *udpRace) armFallback(key string, d *raceDest) {
	r.mu.Lock()
	if d.armed || d.state != destUnknown {
		r.mu.Unlock()
		return
	}
	d.armed = true
	r.mu.Unlock()
	go func() {
		select {
		case <-d.down:
		case <-time.After(udpRaceWait):
			r.mu.Lock()
			changed := d.state == destUnknown
			if changed {
				d.state = destDirect
			}
			r.mu.Unlock()
			if changed {
				log.Printf("[udp] %s 在 %v 内没有节点下行帧 → 这条流改直连（其它流不受影响）",
					key, udpRaceWait)
			}
		}
	}()
}

// mode：给状态接口用的人话
func (r *udpRace) mode() string {
	r.mu.Lock()
	n := len(r.dests)
	r.mu.Unlock()
	switch {
	case r.alive.Load():
		return "tunnel" // 至少一条流确认在隧道里
	case r.isDead():
		return "direct" // 判定不转，冷却期内直连
	case n == 0 && r.relayTx.Load() == 0 && r.directd.Load() == 0:
		return "idle" // 这一轮加速还没有任何 UDP 进隧道（游戏没发/不在目标集）
	default:
		return "racing" // 还没定局（等第一条真实 UDP 流）
	}
}

/*
relayFirstPacketConn：给 tun2socks 的 PacketConn。

它同时持有两套腿：
  - relay：a5 5a 私有封装（udprelay.go），走节点
  - direct：本机物理出口（xjasonlyu 的 proxy.Dialer，IP_UNICAST_IF 钉在物理网卡）

读：两条腿都读，谁先到算谁；读到中继的下行就说明节点在转。
写：见 WriteTo。
*/
type relayFirstPacketConn struct {
	r      *udpRace
	direct net.PacketConn
	relay  net.PacketConn // *relayPacketConn（测试里换成假的）

	in   chan raceDGram
	done chan struct{}
	once sync.Once
	rdl  atomic.Int64
}

type raceDGram struct {
	data  []byte
	addr  net.Addr
	relay bool
}

func newRelayFirstPacketConn(r *udpRace, direct, relay net.PacketConn) *relayFirstPacketConn {
	p := &relayFirstPacketConn{
		r:      r,
		direct: direct,
		relay:  relay,
		in:     make(chan raceDGram, 64),
		done:   make(chan struct{}),
	}
	if direct != nil {
		go p.pump(direct, false)
	}
	go p.pump(relay, true)
	return p
}

// pump：把一条腿的读循环接到同一个出口。错误一律吞掉重试——
// tun2socks 会给我们设截止时间，超时不是"这条腿死了"。
func (p *relayFirstPacketConn) pump(pc net.PacketConn, isRelay bool) {
	buf := make([]byte, udpRaceDGram)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			select {
			case <-p.done:
				return
			default:
			}
			if errors.Is(err, net.ErrClosed) {
				return
			}
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			return
		}
		if isRelay {
			key := ""
			if addr != nil {
				key = addr.String()
			}
			p.r.noteDown(key)
		}
		d := make([]byte, n)
		copy(d, buf[:n])
		select {
		case p.in <- raceDGram{data: d, addr: addr, relay: isRelay}:
		case <-p.done:
			return
		}
	}
}

func (p *relayFirstPacketConn) writeDirect(b []byte, addr net.Addr) (int, error) {
	n, err := p.direct.WriteTo(b, addr)
	if err == nil {
		p.r.directd.Add(1)
	}
	return n, err
}

func (p *relayFirstPacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	ua, ok := addr.(*net.UDPAddr)
	if !ok {
		return 0, errors.New("relayFirstPacketConn 只接受 *net.UDPAddr")
	}
	// 物理出口建不出来时只能纯中继，至少别把这条流丢了
	if p.direct == nil {
		if n, err := p.relay.WriteTo(b, ua); err == nil {
			p.r.relayed.Add(1)
			p.r.relayTx.Add(1)
			return n, nil
		}
		return 0, errors.New("中继写入失败")
	}

	key := ua.String()
	d := p.r.dest(key)
	p.r.mu.Lock()
	if d.pkts == 0 {
		d.t0 = time.Now()
	}
	d.pkts++
	proc := d.proc
	p.r.mu.Unlock()

	/* 非游戏进程的 UDP 一律直连，连中继帧都不发。
	   这不是保守估计，是有代价的取舍：进隧道的 UDP 大头是 Steam SDR
	   （27015-27050）、Xbox TURN（3478/5349）、浏览器 QUIC，它们本来就会被
	   节点按游戏白名单丢掉。放它们进中继有两笔账——首包白等 600ms，以及把
	   missN 顶到阈值、把 dead 置位，而 dead 一置位游戏真正的 UDP 也跟着下水。 */
	if proc != "" && !isGameProc(proc) {
		return p.writeDirect(b, ua)
	}

	switch p.r.destState(d) {
	case destDirect:
		return p.writeDirect(b, ua)
	case destRelay:
		if n, err := p.relay.WriteTo(b, ua); err == nil {
			p.r.relayed.Add(1)
			p.r.relayTx.Add(1)
			return n, nil
		}
		return p.writeDirect(b, ua)
	}

	// 已确认节点在转：先中继，600ms 没回只把这条流降级（不阻塞调用方）
	if p.r.alive.Load() {
		if n, err := p.relay.WriteTo(b, ua); err == nil {
			p.r.relayed.Add(1)
			p.r.relayTx.Add(1)
			p.r.armFallback(key, d)
			return n, nil
		}
		return p.writeDirect(b, ua)
	}

	/* 判死冷却中：这一包立刻走直连——旧写法是先发中继再等 600ms，等于给每条
	   新流开一个 600ms 的黑洞，游戏的首包全砸在里面。探活改成异步、每个目的地
	   只丢一帧：节点要真在转，那一帧的下行会把 dead 撤掉（noteDown）。 */
	if p.r.isDead() {
		p.r.mu.Lock()
		fire := !d.probed
		d.probed = true
		p.r.mu.Unlock()
		if fire {
			data := append([]byte(nil), b...)
			dst := *ua
			go func() {
				if _, err := p.relay.WriteTo(data, &dst); err == nil {
					p.r.relayTx.Add(1)
				}
			}()
		}
		return p.writeDirect(b, ua)
	}

	// 还没定局：这个目的地的首包值得等一个 ACK（最多前 udpRaceMiss 条流走到这）
	if _, err := p.relay.WriteTo(b, ua); err == nil {
		p.r.relayTx.Add(1)
		select {
		case <-d.down:
			p.r.relayed.Add(1)
			return len(b), nil
		case <-time.After(udpRaceWait):
			p.r.noteMiss(d)
		case <-p.done:
			return 0, net.ErrClosed
		}
	}
	// 中继没 ACK（或写失败）：补发直连，别让游戏的首包丢掉
	return p.writeDirect(b, ua)
}

func (p *relayFirstPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	var timeout <-chan time.Time
	if d := p.rdl.Load(); d > 0 {
		t := time.NewTimer(time.Until(time.Unix(0, d)))
		defer t.Stop()
		timeout = t.C
	}
	select {
	case d := <-p.in:
		n := copy(b, d.data)
		return n, d.addr, nil
	case <-timeout:
		return 0, nil, timeoutErr{}
	case <-p.done:
		return 0, nil, net.ErrClosed
	}
}

func (p *relayFirstPacketConn) Close() error {
	p.once.Do(func() {
		close(p.done)
		if p.relay != nil {
			p.relay.Close()
		}
		if p.direct != nil {
			p.direct.Close()
		}
	})
	return nil
}

func (p *relayFirstPacketConn) LocalAddr() net.Addr {
	if p.direct != nil {
		return p.direct.LocalAddr()
	}
	return &net.UDPAddr{IP: net.IPv4zero, Port: 0}
}

func (p *relayFirstPacketConn) SetDeadline(t time.Time) error {
	return p.SetReadDeadline(t)
}

func (p *relayFirstPacketConn) SetReadDeadline(t time.Time) error {
	if t.IsZero() {
		p.rdl.Store(0)
	} else {
		p.rdl.Store(t.UnixNano())
	}
	return nil
}

func (p *relayFirstPacketConn) SetWriteDeadline(t time.Time) error { return nil }

/* ---------------------------------------------------------------- Core 接线 */

// udpRaceNow：取（或建）本次加速的 UDP 判定器
func (c *Core) udpRaceNow() *udpRace {
	c.relayMu.Lock()
	defer c.relayMu.Unlock()
	if c.udprace == nil {
		c.udprace = newUDPRace(c)
	}
	return c.udprace
}

// noteUDPDown：供 udpSess.pump 上报"节点回了这个会话的下行帧"
func (c *Core) noteUDPDown(dest string) {
	c.relayMu.Lock()
	r := c.udprace
	c.relayMu.Unlock()
	if r != nil {
		r.noteDown(dest)
	}
}

// udpRaceStatus：状态接口用（模式 + 计数 + 目的地明细）
func (c *Core) udpRaceStatus() map[string]any {
	c.relayMu.Lock()
	r := c.udprace
	c.relayMu.Unlock()
	out := map[string]any{
		"mode":     "idle",
		"alive":    false,
		"dead":     false,
		"acks":     int64(0),
		"relayed":  int64(0),
		"relay_tx": int64(0),
		"direct":   int64(0),
		"wait_ms":  udpRaceWait.Milliseconds(),
		/* dials 必须在 r == nil 时也给：那个时刻恰恰是最需要它的——
		   dials=0 说明一条 UDP 都没进 TUN，dials>0 而 mode=idle 说明进了但中继
		   句柄没建出来。两个结论的处理方向完全不同。 */
		"dials": c.udpDialN.Load(),
	}
	if r == nil {
		return out
	}
	var relayDests, directDests, gameDests, otherDests int
	type destRow struct {
		Dest  string `json:"dest"`
		State string `json:"state"`
		Pkts  int64  `json:"pkts"`
		AckMs int64  `json:"ack_ms"`
		Proc  string `json:"proc,omitempty"` // 发这条流的 exe（udpowner_windows.go）
		Game  bool   `json:"game"`           // 是否白名单里的具名游戏进程
	}
	// 游戏流排前面：check 只显示前几行，别让 Steam SDR / Xbox TURN 把游戏挤掉
	rows := make([]destRow, 0, len(r.dests))
	r.mu.Lock()
	for k, d := range r.dests {
		switch d.state {
		case destRelay:
			relayDests++
		case destDirect:
			directDests++
		}
		g := isGameProc(d.proc)
		if g {
			gameDests++
		} else {
			otherDests++
		}
		st := "racing"
		switch d.state {
		case destRelay:
			st = "relay"
		case destDirect:
			st = "direct"
		default:
			if d.probed {
				st = "probe" // 判死中：数据走直连，另丢了一帧探活
			}
		}
		rows = append(rows, destRow{Dest: k, State: st, Pkts: d.pkts, AckMs: d.ackMs,
			Proc: d.proc, Game: g})
	}
	r.mu.Unlock()
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Game != rows[j].Game {
			return rows[i].Game
		}
		return rows[i].Pkts > rows[j].Pkts
	})
	if len(rows) > 16 {
		rows = rows[:16]
	}
	out["mode"] = r.mode()
	out["alive"] = r.alive.Load()
	out["dead"] = r.dead.Load()
	out["acks"] = r.acks.Load()
	out["relayed"] = r.relayed.Load()
	out["relay_tx"] = r.relayTx.Load()
	out["direct"] = r.directd.Load()
	out["dests"] = rows
	out["dests_relay"] = relayDests
	out["dests_direct"] = directDests
	out["dests_game"] = gameDests
	out["dests_other"] = otherDests
	return out
}
