/*
 * udprace_test.go - UDP 走法判定的回归测试
 *
 * 这三条锁住的是 2026-11-04 的教训：
 *
 *	probe 拿 DNS 当目标去问节点"支不支持 UDP"，节点按游戏白名单把非游戏目标
 *	直接丢了，于是结论永远是 no-relay，UDP 被永久锁在直连上——用户看到的是
 *	"加速了但 ping 没变"。判定只能来自真实首包，而且**判错的方向必须是安全
 *	的**：判不了就走直连，绝不能把游戏流量倒进黑洞。
 */
package main

import (
	"net"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakePkt struct {
	b []byte
	a net.Addr
}

// fakeUDP：可控的 PacketConn。reply=true 时 WriteTo 立刻回一个同样的包。
type fakeUDP struct {
	writes atomic.Int64
	reply  bool
	only   string // 非空时只对这一个目的地回包
	in     chan fakePkt
	done   chan struct{}
	once   sync.Once
}

func newFakeUDP(reply bool) *fakeUDP {
	return &fakeUDP{reply: reply, in: make(chan fakePkt, 16), done: make(chan struct{})}
}

func (f *fakeUDP) WriteTo(b []byte, a net.Addr) (int, error) {
	select {
	case <-f.done:
		return 0, net.ErrClosed
	default:
	}
	f.writes.Add(1)
	if f.reply && (f.only == "" || f.only == a.String()) {
		d := append([]byte(nil), b...)
		select {
		case f.in <- fakePkt{b: d, a: a}:
		default:
		}
	}
	return len(b), nil
}

func (f *fakeUDP) ReadFrom(b []byte) (int, net.Addr, error) {
	select {
	case p := <-f.in:
		return copy(b, p.b), p.a, nil
	case <-f.done:
		return 0, nil, net.ErrClosed
	}
}

func (f *fakeUDP) Close() error {
	f.once.Do(func() { close(f.done) })
	return nil
}
func (f *fakeUDP) LocalAddr() net.Addr              { return &net.UDPAddr{IP: net.IPv4zero} }
func (f *fakeUDP) SetDeadline(time.Time) error      { return nil }
func (f *fakeUDP) SetReadDeadline(time.Time) error  { return nil }
func (f *fakeUDP) SetWriteDeadline(time.Time) error { return nil }

func testDest(t *testing.T, s string) *net.UDPAddr {
	t.Helper()
	ua, err := net.ResolveUDPAddr("udp4", s)
	if err != nil {
		t.Fatalf("解析 %s 失败：%v", s, err)
	}
	return ua
}

// TestUDPRaceTunnel：节点回了帧 → 立刻定案走隧道，且不再往直连发。
func TestUDPRaceTunnel(t *testing.T) {
	old := udpRaceWait
	udpRaceWait = 80 * time.Millisecond
	defer func() { udpRaceWait = old }()

	race := newUDPRace(&Core{})
	relay := newFakeUDP(true)
	direct := newFakeUDP(false)
	p := newRelayFirstPacketConn(race, direct, relay)
	defer p.Close()

	dest := testDest(t, "18.136.1.1:30000")
	if n, err := p.WriteTo([]byte("hello"), dest); err != nil || n != 5 {
		t.Fatalf("首包写失败：n=%d err=%v", n, err)
	}
	// 等 pump 把中继回包读出来 → noteDown
	deadline := time.Now().Add(time.Second)
	for !race.alive.Load() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if !race.alive.Load() {
		t.Fatal("中继回了包，但没判定为 alive")
	}
	if race.mode() != "tunnel" {
		t.Fatalf("mode 应为 tunnel，实得 %s", race.mode())
	}
	if direct.writes.Load() != 0 {
		t.Fatalf("已确认走隧道时不该再往直连发（直连写了 %d 次）", direct.writes.Load())
	}

	// 后续包不应该再等
	t0 := time.Now()
	if _, err := p.WriteTo([]byte("next"), dest); err != nil {
		t.Fatalf("后续包写失败：%v", err)
	}
	if d := time.Since(t0); d > 40*time.Millisecond {
		t.Fatalf("定案之后的写不该再阻塞，耗时 %v", d)
	}
	if relay.writes.Load() != 2 || direct.writes.Load() != 0 {
		t.Fatalf("写路数不对：relay=%d direct=%d", relay.writes.Load(), direct.writes.Load())
	}
}

// TestUDPRaceFallbackDirect：节点不回 → 首包补发直连，两个目的地都没回就判死，
// 之后一律直连、不再等。
func TestUDPRaceFallbackDirect(t *testing.T) {
	old := udpRaceWait
	udpRaceWait = 60 * time.Millisecond
	defer func() { udpRaceWait = old }()

	race := newUDPRace(&Core{})
	relay := newFakeUDP(false) // 节点装死
	direct := newFakeUDP(false)
	p := newRelayFirstPacketConn(race, direct, relay)
	defer p.Close()

	for _, d := range []string{"18.136.1.1:30000", "3.82.2.2:30001"} {
		dest := testDest(t, d)
		t0 := time.Now()
		if _, err := p.WriteTo([]byte("x"), dest); err != nil {
			t.Fatalf("%s 写失败：%v", d, err)
		}
		el := time.Since(t0)
		if el < udpRaceWait {
			t.Fatalf("%s 首包应该等满 %v，实际 %v", d, udpRaceWait, el)
		}
	}
	if !race.dead.Load() {
		t.Fatalf("两个目的地都没回包却没判死（missN=%d）", race.missN)
	}
	if race.mode() != "direct" {
		t.Fatalf("mode 应为 direct，实得 %s", race.mode())
	}
	// 每个目的地各补发了一次直连
	if got := direct.writes.Load(); got != 2 {
		t.Fatalf("直连补发次数应为 2，实得 %d", got)
	}

	// 判死之后：不再阻塞、立刻走直连；中继只用异步探活帧试一次（每个目的地一次）
	beforeRelay, beforeDirect := relay.writes.Load(), direct.writes.Load()
	t0 := time.Now()
	if _, err := p.WriteTo([]byte("y"), testDest(t, "52.119.3.3:30002")); err != nil {
		t.Fatalf("判死后写失败：%v", err)
	}
	if d := time.Since(t0); d > 40*time.Millisecond {
		t.Fatalf("判死之后不该再阻塞等 ACK，耗时 %v", d)
	}
	if direct.writes.Load() != beforeDirect+1 {
		t.Fatalf("判死后这一包必须立刻走直连（direct %d -> %d）", beforeDirect, direct.writes.Load())
	}
	// 探活帧是异步丢的，等它落地
	deadline := time.Now().Add(400 * time.Millisecond)
	for relay.writes.Load() == beforeRelay && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if relay.writes.Load() != beforeRelay+1 {
		t.Fatalf("判死后仍应对这个目的地丢一帧探活（relay %d -> %d）", beforeRelay, relay.writes.Load())
	}
	// 同一目的地的后续包只走直连，不再探活——否则每条流每包都白丢一帧
	if _, err := p.WriteTo([]byte("y2"), testDest(t, "52.119.3.3:30002")); err != nil {
		t.Fatalf("第二包写失败：%v", err)
	}
	time.Sleep(60 * time.Millisecond)
	if relay.writes.Load() != beforeRelay+1 {
		t.Fatalf("同一目的地只该探活一次（relay %d）", relay.writes.Load())
	}
	if direct.writes.Load() != beforeDirect+2 {
		t.Fatalf("后续包应全部直连（direct %d）", direct.writes.Load())
	}
}

// TestUDPRaceCloseUnblocks：Close 必须能唤醒阻塞中的 ReadFrom，
// 否则 tun2socks 回收 UDP 流会挂死（这条以前在 relayPacketConn 上踩过）。
func TestUDPRaceCloseUnblocks(t *testing.T) {
	race := newUDPRace(&Core{})
	p := newRelayFirstPacketConn(race, newFakeUDP(false), newFakeUDP(false))

	errc := make(chan error, 1)
	go func() {
		_, _, err := p.ReadFrom(make([]byte, 16))
		errc <- err
	}()
	time.Sleep(20 * time.Millisecond)
	p.Close()
	select {
	case err := <-errc:
		if err == nil {
			t.Fatal("Close 后 ReadFrom 应返回错误")
		}
	case <-time.After(time.Second):
		t.Fatal("Close 没能唤醒 ReadFrom（会挂死 tun2socks 的回收）")
	}
}

// TestUDPRaceReadDemux：两条腿的读都要能到应用，且中继来包会置 alive。
func TestUDPRaceReadDemux(t *testing.T) {
	race := newUDPRace(&Core{})
	relay := newFakeUDP(true)
	direct := newFakeUDP(true)
	p := newRelayFirstPacketConn(race, direct, relay)
	defer p.Close()

	dest := testDest(t, "18.136.1.1:30000")
	if _, err := p.WriteTo([]byte("ping"), dest); err != nil {
		t.Fatalf("写失败：%v", err)
	}
	buf := make([]byte, 64)
	p.SetReadDeadline(time.Now().Add(time.Second))
	n, addr, err := p.ReadFrom(buf)
	if err != nil {
		t.Fatalf("读失败：%v", err)
	}
	if n != 4 || string(buf[:n]) != "ping" {
		t.Fatalf("读到 %q", buf[:n])
	}
	if addr == nil || addr.String() != dest.String() {
		t.Fatalf("来源地址不对：%v", addr)
	}
}

/*
TestUDPRacePerDestFallback：已经确认节点能转之后，新目的地先走中继，
600ms 没回就只把**这一条流**降级直连，其它流不受影响。

这条锁的是多目的地场景：游戏除了对局服务器，还会连语音/遥测，那些 IP 节点
未必放行。一刀切"确认一次就全程中继"会把它们送进黑洞。
*/
func TestUDPRacePerDestFallback(t *testing.T) {
	old := udpRaceWait
	udpRaceWait = 60 * time.Millisecond
	defer func() { udpRaceWait = old }()

	race := newUDPRace(&Core{})
	a := "18.136.1.1:30000"
	relay := newFakeUDP(true)
	relay.only = a // 只有 A 这条流有下行
	direct := newFakeUDP(false)
	p := newRelayFirstPacketConn(race, direct, relay)
	defer p.Close()

	destA := testDest(t, a)
	if _, err := p.WriteTo([]byte("a1"), destA); err != nil {
		t.Fatalf("A 写失败：%v", err)
	}
	if !race.alive.Load() {
		t.Fatal("A 回了包却没置 alive")
	}

	destB := testDest(t, "3.82.2.2:30001")
	if _, err := p.WriteTo([]byte("b1"), destB); err != nil {
		t.Fatalf("B 写失败：%v", err)
	}
	if st := race.destState(race.dest("3.82.2.2:30001")); st != destUnknown {
		t.Fatalf("B 刚发首包时不应有定论，实得 %d", st)
	}

	// 等异步降级
	time.Sleep(udpRaceWait * 3)
	if st := race.destState(race.dest("3.82.2.2:30001")); st != destDirect {
		t.Fatalf("B 超时后应降级直连，实得 %d", st)
	}
	// A 不受影响，仍在隧道里
	if st := race.destState(race.dest(a)); st != destRelay {
		t.Fatalf("A 不该被 B 带偏，实得 %d", st)
	}

	before := direct.writes.Load()
	if _, err := p.WriteTo([]byte("b2"), destB); err != nil {
		t.Fatalf("B 第二包写失败：%v", err)
	}
	if direct.writes.Load() != before+1 {
		t.Fatalf("降级后的 B 应该走直连（direct %d -> %d）", before, direct.writes.Load())
	}
}

/*
TestUDPRaceSkipsNonGameProc：进程明确不是游戏 → 一个中继帧都不发。

为什么这条重要：verify 的 process_name 里同时列着 gamebar.exe / xboxapp.exe /
steamwebhelper.exe 和游戏本体，所以"名单里没有"才等于"跟我们无关"。那些进程的
Steam SDR（27015-27050）、Xbox TURN（3478/5349）本来就会被节点按白名单丢掉，
放它们进中继只会白丢帧、并把 missN 顶到阈值让 dead 置位。
*/
func TestUDPRaceSkipsNonGameProc(t *testing.T) {
	setGameProcs("rubberbandits.exe,rubber bandits.exe")
	defer setGameProcs("")

	race := newUDPRace(&Core{})
	relay := newFakeUDP(false)
	direct := newFakeUDP(false)
	p := newRelayFirstPacketConn(race, direct, relay)
	defer p.Close()

	noise := testDest(t, "88.198.152.68:5349")
	race.setProc(noise.String(), "msedge.exe")
	t0 := time.Now()
	if _, err := p.WriteTo([]byte("q"), noise); err != nil {
		t.Fatalf("写失败：%v", err)
	}
	if d := time.Since(t0); d > 40*time.Millisecond {
		t.Fatalf("非游戏进程的 UDP 不该阻塞，耗时 %v", d)
	}
	if relay.writes.Load() != 0 {
		t.Fatalf("非游戏进程的 UDP 不该进中继（relay 写了 %d 次）", relay.writes.Load())
	}
	if direct.writes.Load() != 1 {
		t.Fatalf("应该直接走直连（direct=%d）", direct.writes.Load())
	}

	// 游戏本体照旧要试中继
	game := testDest(t, "18.136.1.1:30000")
	race.setProc(game.String(), "RubberBandits.exe")
	if _, err := p.WriteTo([]byte("g"), game); err != nil {
		t.Fatalf("游戏流写失败：%v", err)
	}
	if relay.writes.Load() != 1 {
		t.Fatalf("游戏本体的 UDP 应该试中继（relay=%d）", relay.writes.Load())
	}
}

/*
TestUDPRaceStatusShape：状态接口的字段是 check-steam.ps1 的契约，改字段名会让
脚本静默降级（$null 不打标记，看起来"全部通过"——这类假绿最坑）。这里把它锁住。
*/
func TestUDPRaceStatusShape(t *testing.T) {
	setGameProcs("rubberbandits.exe")
	defer setGameProcs("")

	c := &Core{}
	race := newUDPRace(c)
	c.udprace = race
	defer func() { c.udprace = nil }()

	game := testDest(t, "18.136.1.1:30000")
	noise := testDest(t, "88.198.152.68:5349")
	race.setProc(game.String(), "RubberBandits.exe")
	race.setProc(noise.String(), "msedge.exe")
	race.dest(game.String()).pkts = 5
	race.dest(noise.String()).pkts = 9

	st := c.udpRaceStatus()
	for _, k := range []string{"mode", "alive", "dead", "acks", "relayed", "relay_tx",
		"direct", "wait_ms", "dials", "dests", "dests_relay", "dests_direct",
		"dests_game", "dests_other"} {
		if _, ok := st[k]; !ok {
			t.Fatalf("状态缺字段 %q（check-steam.ps1 依赖它）", k)
		}
	}
	if st["dests_game"].(int) != 1 || st["dests_other"].(int) != 1 {
		t.Fatalf("游戏流/噪声流计数错了：game=%v other=%v", st["dests_game"], st["dests_other"])
	}
	// 排序：游戏流必须排在最前（check 只显示前 5 行），并且带 proc 归属
	dests := reflect.ValueOf(st["dests"])
	if dests.Len() != 2 {
		t.Fatalf("dests 行数应为 2，实得 %d", dests.Len())
	}
	first := dests.Index(0)
	if got := first.FieldByName("Dest").String(); got != game.String() {
		t.Fatalf("游戏流应排第一，实得 %s", got)
	}
	if !first.FieldByName("Game").Bool() {
		t.Fatal("游戏流应标 game=true")
	}
	if got := first.FieldByName("Proc").String(); got != "RubberBandits.exe" {
		t.Fatalf("proc 归属丢了：%q", got)
	}
}

/*
TestUDPRaceDeadCooldown：判死不能是永久的。

2026-11-04 实测：拿两个任意端口往隧道里发了两包 UDP（节点按游戏白名单不转这种
目标），连吃两个 miss，`dead=true` 就地锁死——这个加速会话后面所有新流一律直连，
包括游戏真正的对局服务器。也就是**任何第三方软件的 UDP 都能把游戏的 UDP 永久关掉**。

所以判死必须带冷却：到点自动解除，让下一条新流重新试一次中继。
这条测试锁的就是"冷却到期后，relay 又会收到包"。
*/
func TestUDPRaceDeadCooldown(t *testing.T) {
	oldW, oldC := udpRaceWait, udpRaceDeadCool
	udpRaceWait = 10 * time.Millisecond
	udpRaceDeadCool = 40 * time.Millisecond
	defer func() { udpRaceWait, udpRaceDeadCool = oldW, oldC }()

	race := newUDPRace(&Core{})
	relay := newFakeUDP(false) // 节点一条都不回
	direct := newFakeUDP(false)
	p := newRelayFirstPacketConn(race, direct, relay)
	defer p.Close()

	for _, s := range []string{"18.136.1.1:20000", "18.136.1.2:20000"} {
		if _, err := p.WriteTo([]byte("x"), testDest(t, s)); err != nil {
			t.Fatalf("写 %s 失败：%v", s, err)
		}
	}
	if !race.dead.Load() {
		t.Fatal("两个目的地都没回包，应该判死")
	}
	if race.mode() != "direct" {
		t.Fatalf("判死后 mode 应为 direct，实得 %s", race.mode())
	}

	/* 冷却期内：不阻塞、立刻直连，探活帧异步丢一帧。
	   这条是 2026-11-04 07:1x 改的核心。更早的写法是"先发中继、600ms 后再补
	   直连"，等于给每条新流开一个 600ms 黑洞——游戏的首包全砸在里面，而且
	   一个包都到不了服务器。现在的顺序反过来了：数据先走通，探活是搭车。 */
	beforeRelay := relay.writes.Load()
	beforeDirect := direct.writes.Load()
	t0 := time.Now()
	if _, err := p.WriteTo([]byte("y"), testDest(t, "18.136.1.3:20000")); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(t0); d > 40*time.Millisecond {
		t.Fatalf("冷却期内不该再阻塞等 ACK，耗时 %v", d)
	}
	if direct.writes.Load() != beforeDirect+1 {
		t.Fatalf("冷却期内这一包必须立刻走直连（direct %d）", direct.writes.Load())
	}
	deadline := time.Now().Add(400 * time.Millisecond)
	for relay.writes.Load() == beforeRelay && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if relay.writes.Load() != beforeRelay+1 {
		t.Error("冷却期内仍应丢一帧探活（节点要真在转，这一帧就能把 dead 撤掉）")
	}

	// 冷却到期：新流重新试中继
	time.Sleep(udpRaceDeadCool + 20*time.Millisecond)
	/* 解除是惰性的：下一次用到（isDead/mode/WriteTo）时才检查时间并复位，
	   没有后台定时器——加速期间不该凭空多一个 goroutine 只为翻一个 bool。 */
	if race.isDead() {
		t.Fatal("冷却到期后 isDead 应为 false")
	}
	if race.dead.Load() {
		t.Fatal("冷却到期后 dead 应该被清掉")
	}
	if _, err := p.WriteTo([]byte("z"), testDest(t, "18.136.1.4:20000")); err != nil {
		t.Fatal(err)
	}
	if relay.writes.Load() <= beforeRelay {
		t.Error("冷却结束后新流应该重新尝试中继")
	}
}

/*
TestUDPRaceAckClearsDead：已经证明节点能转之后，判死必须立刻撤销。
否则先来两条不转的流（比如浏览器 QUIC），后面游戏的真流量就永远进不去。
*/
func TestUDPRaceAckClearsDead(t *testing.T) {
	oldW := udpRaceWait
	udpRaceWait = 20 * time.Millisecond
	defer func() { udpRaceWait = oldW }()

	race := newUDPRace(&Core{})
	relay := newFakeUDP(false)
	direct := newFakeUDP(false)
	p := newRelayFirstPacketConn(race, direct, relay)
	defer p.Close()

	for _, s := range []string{"18.136.1.1:20000", "18.136.1.2:20000"} {
		_, _ = p.WriteTo([]byte("x"), testDest(t, s))
	}
	if !race.dead.Load() {
		t.Fatal("前置条件不成立：应该先判死")
	}
	// 模拟节点终于回了一帧
	race.noteDown("18.136.1.9:20000")
	if race.dead.Load() {
		t.Fatal("有下行帧之后判死必须撤销")
	}
	if race.mode() != "tunnel" {
		t.Fatalf("收到下行帧后 mode 应为 tunnel，实得 %s", race.mode())
	}
}
