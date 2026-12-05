/*
 * probe.go - 节点 UDP 能力自检（只读探测，不改任何运行状态）
 *
 * 为什么要单独做这个：TUN 数据面的成败不取决于我们自己的代码，而取决于
 * 「节点认不认 SOCKS5 UDP ASSOCIATE」。链路是
 *
 *     主机 UDP -> tun2socks -> 本地 SOCKS5 -> ASSOCIATE -> 节点中继端点 -> 目标
 *
 * 上游这一段节点不给过，前面全白搭。以前只能靠日志猜（`rep=1` 那次就是猜的），
 * 现在用当前会话的真实凭据打一次，把结论摊开：
 *
 *   1. 拿 Accel 里 verify 得到的 socks 账号密码连 node_ip:tcp_port；
 *   2. 发 UDP ASSOCIATE(0.0.0.0:0)，看 REP 码——0x07 就是"命令不支持"，到此为止；
 *   3. 若给了中继端点，再用 DNS 查询（UDP 53 上有问必答，是最干净的连通性探针）
 *      和目标列表里的真实游戏服务器各打一包，看回不回；
 *   4. 汇总成 supported / assoc-only / rejected 三档，前端照实显示。
 *
 * 注意：这里只统计"有没有回包"，绝不伪造任何数字。探测失败就写失败的原因。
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
	"time"
)

const (
	probeDialTimeout = 8 * time.Second         // 连节点（跨境链路，给宽一点）
	probeAssocWait   = 6 * time.Second         // 等 ASSOCIATE 回包
	probeDatagramTTL = 1600 * time.Millisecond // 单包等回包上限（节点 40ms，1.6s 足够）
	probeAttempts    = 2                       // 每个目标尝试次数（UDP 会丢）
)

// repText：SOCKS5 REP 码的白话解释（RFC 1928 §6）
func repText(rep byte) string {
	switch rep {
	case 0x00:
		return "succeeded"
	case 0x01:
		return "general failure（节点内部错误）"
	case 0x02:
		return "connection not allowed by ruleset（节点策略不允许）"
	case 0x03:
		return "network unreachable"
	case 0x04:
		return "host unreachable"
	case 0x05:
		return "connection refused"
	case 0x06:
		return "TTL expired"
	case 0x07:
		return "command not supported（节点不支持 UDP ASSOCIATE）"
	case 0x08:
		return "address type not supported"
	}
	return "unknown"
}

// udpProbeTarget：单个探测目标的真实结果（名字避开 latency.go 的 probeStat）
type udpProbeTarget struct {
	Target string `json:"target"`
	Note   string `json:"note,omitempty"`
	Reply  bool   `json:"reply"`
	Ms     int64  `json:"ms"`
	Bytes  int    `json:"bytes"`
	Error  string `json:"error,omitempty"`
}

// dnsQuery：构造一个最小的 DNS A 查询报文。
// 用 DNS 当探针的理由：UDP 53 是公网上唯一"几乎必有回包"的服务，
// 拿它测的是"节点到底会不会替我们转发 UDP"，而不是某个目标在不在线。
func dnsQuery(id uint16, name string) []byte {
	b := make([]byte, 12, 64)
	binary.BigEndian.PutUint16(b[0:2], id)
	b[2] = 0x01                           // RD=1
	binary.BigEndian.PutUint16(b[4:6], 1) // QDCOUNT=1
	for _, part := range strings.Split(name, ".") {
		if len(part) > 63 {
			continue
		}
		b = append(b, byte(len(part)))
		b = append(b, part...)
	}
	b = append(b, 0x00)       // 名字结束
	b = append(b, 0x00, 0x01) // QTYPE=A
	b = append(b, 0x00, 0x01) // QCLASS=IN
	return b
}

// udpReq：SOCKS5 UDP 请求头（RSV RSV FRAG ATYP ADDR PORT DATA）
func udpReq(host string, port int, payload []byte) []byte {
	b := []byte{0x00, 0x00, 0x00}
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			b = append(b, 0x01)
			b = append(b, v4...)
		} else {
			b = append(b, 0x04)
			b = append(b, ip.To16()...)
		}
	} else {
		b = append(b, 0x03, byte(len(host)))
		b = append(b, host...)
	}
	b = append(b, byte(port>>8), byte(port))
	return append(b, payload...)
}

// parseUDPResp：从节点回的 UDP 报文里取出 DATA 段
func parseUDPResp(b []byte) ([]byte, error) {
	if len(b) < 4 {
		return nil, errors.New("回包过短")
	}
	if b[0] != 0x00 || b[1] != 0x00 {
		return nil, errors.New("回包不是 SOCKS5 UDP 报文")
	}
	p := 4 // 跳过 RSV RSV FRAG
	if p >= len(b) {
		return nil, errors.New("回包缺少地址段")
	}
	switch b[p] {
	case 0x01:
		p += 1 + 4
	case 0x04:
		p += 1 + 16
	case 0x03:
		if p+1 >= len(b) {
			return nil, errors.New("域名长度越界")
		}
		p += 1 + 1 + int(b[p+1])
	default:
		return nil, fmt.Errorf("地址类型异常 (0x%02x)", b[p])
	}
	p += 2 // PORT
	if p > len(b) {
		return nil, errors.New("回包地址段越界")
	}
	return b[p:], nil
}

// outboundIP：本机到目标地址会用的出口 IP。
// 用 UDP "connect" 取，不会真的发包，也不需要 DNS。
func outboundIP(dst string) net.IP {
	c, err := net.Dial("udp", net.JoinHostPort(dst, "9"))
	if err != nil {
		return net.IPv4zero
	}
	defer c.Close()
	if a, ok := c.LocalAddr().(*net.UDPAddr); ok {
		return a.IP
	}
	return net.IPv4zero
}

// associateUDP：发一条 UDP ASSOCIATE 并读回中继端点。
// localIP/localPort 非零时按 RFC1928 告知节点"我会从这个地址发 UDP"——
// 原端是带着真实源地址去关联的（日志：驱动模式 socks5 UDP端口:9999），
// 填 0.0.0.0:0 会被部分节点当作"来源未知"，回程包直接丢弃。
func associateUDP(ctrl net.Conn, localIP net.IP, localPort int) (string, int, byte, error) {
	req := []byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0}
	if v4 := localIP.To4(); v4 != nil && localPort > 0 {
		req = []byte{0x05, 0x03, 0x00, 0x01}
		req = append(req, v4...)
		req = append(req, byte(localPort>>8), byte(localPort))
	}
	ctrl.SetDeadline(time.Now().Add(probeAssocWait))
	defer ctrl.SetDeadline(time.Time{})
	if _, err := ctrl.Write(req); err != nil {
		return "", 0, 0xff, err
	}
	return readSocksBound(ctrl)
}

// udpRoundTrip：经节点中继端点发一包、等一包
func udpRoundTrip(pc *net.UDPConn, relay *net.UDPAddr, host string, port int, payload []byte, wait time.Duration) ([]byte, time.Duration, error) {
	pkt := udpReq(host, port, payload)
	buf := make([]byte, 2048)
	var lastErr error = errors.New("超时无回包")
	for i := 0; i < probeAttempts; i++ {
		t0 := time.Now()
		if _, err := pc.WriteToUDP(pkt, relay); err != nil {
			lastErr = err
			continue
		}
		pc.SetReadDeadline(time.Now().Add(wait))
		for {
			n, from, err := pc.ReadFromUDP(buf)
			if err != nil {
				lastErr = errors.New("超时无回包")
				break
			}
			// 只认节点中继端点发回的包，别的（比如本机其它 UDP）一概忽略
			if !from.IP.Equal(relay.IP) || from.Port != relay.Port {
				continue
			}
			data, perr := parseUDPResp(buf[:n])
			if perr != nil {
				lastErr = perr
				break
			}
			return data, time.Since(t0), nil
		}
	}
	return nil, 0, lastErr
}

// defaultProbeTargets：默认探针目标（都是"只要有 UDP 出网就必有回包"的服务）
func defaultProbeTargets() []udpProbeTarget {
	return []udpProbeTarget{
		{Target: "223.5.5.5:53", Note: "阿里 DNS"},
		{Target: "119.29.29.29:53", Note: "腾讯 DNS"},
		{Target: "8.8.8.8:53", Note: "Google DNS"},
	}
}

// probeUDP：HTTP 入口版。读接口无锁——状态从快照取，探测全程不占用任何锁。
func (c *Core) probeUDP(targets []string) (map[string]any, error) {
	return c.probeWithAccel(c.ro().Accel, targets)
}

// probeUDPBG：后台版。同样只读快照——探测要发好几十个包，
// 期间必须让界面的其它请求照常返回。
func (c *Core) probeUDPBG(targets []string) (map[string]any, error) {
	return c.probeWithAccel(c.ro().Accel, targets)
}

// probeWithAccel：真正的探测实现（对 accel 快照只读，不碰任何共享状态）
func (c *Core) probeWithAccel(a Accel, targets []string) (map[string]any, error) {
	if !a.Running {
		return nil, errors.New("当前没有正在进行的加速，没有节点凭据可用来探测")
	}
	if a.NodeIP == "" || a.TCPPort <= 0 {
		return nil, errors.New("加速状态里缺少节点地址（先停止再重新加速一次）")
	}
	if a.SocksUser == "" {
		return nil, errors.New("缺少节点账号凭据（进程重启后由 resumeAccel 重新 verify，稍等几秒再试）")
	}

	node := net.JoinHostPort(a.NodeIP, strconv.Itoa(int(a.TCPPort)))
	out := map[string]any{
		"node":      node,
		"node_name": a.NodeName,
		"game":      a.GameName,
	}

	// ---- 第 1 段：握手（greeting + RFC1929 认证）----
	log.Printf("[probe] 开始探测 %s（游戏 %s）", node, a.GameName)
	t0 := time.Now()
	ctrl, err := dialNode(a.NodeIP, int(a.TCPPort), a.SocksUser, a.SocksPass)
	if err != nil {
		out["verdict"] = "error"
		out["verdict_text"] = "连不上节点或认证失败：" + err.Error()
		log.Printf("[probe] %s 握手失败：%v", node, err)
		return out, nil
	}
	defer ctrl.Close()
	handshakeMs := time.Since(t0).Milliseconds()
	out["handshake_ms"] = handshakeMs
	log.Printf("[probe] 握手成功 %dms", handshakeMs)

	// ---- 第 2 段：先开本地 UDP 套接字 ----
	// RFC1928 要求客户端在 ASSOCIATE 时说明"我会从这个地址发 UDP"。
	// 原端日志（CDriverHelp.cpp:228「驱动模式：socks5 UDP端口：9999」）说明它拿的是
	// 真实源地址去关联；我们之前填 0.0.0.0:0，节点因此不建回程白名单，包全被丢。
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		out["verdict"] = "error"
		out["verdict_text"] = "本机创建 UDP 套接字失败：" + err.Error()
		return out, nil
	}
	defer pc.Close()
	localIP := outboundIP(a.NodeIP)
	localPort := pc.LocalAddr().(*net.UDPAddr).Port

	// ---- 第 3 段：UDP ASSOCIATE（带真实源地址）----
	assoc := map[string]any{}
	out["associate"] = assoc
	assoc["local"] = net.JoinHostPort(localIP.String(), strconv.Itoa(localPort))
	t1 := time.Now()
	relayHost, relayPort, rep, aerr := associateUDP(ctrl, localIP, localPort)
	assoc["ms"] = time.Since(t1).Milliseconds()
	assoc["rep"] = int(rep)
	assoc["rep_text"] = repText(rep)

	if aerr != nil && rep != 0x00 {
		out["verdict"] = "rejected"
		out["verdict_text"] = fmt.Sprintf("节点拒绝了 UDP ASSOCIATE（rep=0x%02x %s）", rep, repText(rep))
		assoc["error"] = aerr.Error()
		log.Printf("[probe] %s 拒绝 UDP ASSOCIATE：rep=0x%02x (%s)", node, rep, aerr)
		if rep == 0x07 {
			out["hint"] = "节点明确不支持 UDP 中继：主机联机对战（UDP）无法经此节点加速。"
		} else {
			out["hint"] = "节点没有正常回中继端点，可能是策略限制或该节点不支持 UDP 转发。"
		}
		return out, nil
	}
	if aerr != nil {
		/* 回了 05 00 但没带 BND 地址：这一层可能只实现了 CONNECT，
		   也可能把中继端点藏在"和 TCP 同号"的 UDP 端口上（原端日志正是这么写的）。
		   于是按候选端口逐个实测，谁真的能往返就用谁。 */
		assoc["no_relay"] = true
		assoc["error"] = aerr.Error()
		log.Printf("[probe] %s 回了 05 00 但没给中继端点，改为逐个候选端口实测", node)
		relayHost, relayPort = "", 0
	}

	// 候选：BND 给的优先，其次按原端日志里出现过的 UDP 端口顺序试
	// （tcp_port 常被复用成 UDP 端口，2086/2087/2088 来自服务端 udp_test_speed_port）
	var cands []string
	addCand := func(host string, port int) {
		if port <= 0 {
			return
		}
		if host == "" || host == "0.0.0.0" || host == "::" {
			host = a.NodeIP
		}
		c := net.JoinHostPort(host, strconv.Itoa(port))
		for _, old := range cands {
			if old == c {
				return
			}
		}
		cands = append(cands, c)
	}
	addCand(relayHost, relayPort)
	for _, p := range []int{int(a.TCPPort), 2086, 2087, 2088, 10000} {
		addCand(a.NodeIP, p)
	}
	assoc["candidates"] = cands
	// 控制连接必须保持打开，否则关联会被节点回收（RFC 1928）
	ctrl.SetDeadline(time.Time{})

	list := defaultProbeTargets()
	for _, t := range targets {
		t = strings.TrimSpace(t)
		if t == "" {
			continue
		}
		list = append(list, udpProbeTarget{Target: t, Note: "自定目标"})
	}

	// 先用第一个目标把"到底哪个候选端口能往返"测出来，再统一按这个端口验全部目标
	relay := ""
	pickErr := errors.New("没有候选端口")
	for _, cand := range cands {
		if len(list) == 0 {
			break
		}
		host, portStr, e := net.SplitHostPort(list[0].Target)
		if e != nil {
			continue
		}
		p, _ := strconv.Atoi(portStr)
		if _, _, e2 := roundTripTo(pc, cand, host, p, dnsQuery(0x0fff, "www.qq.com")); e2 == nil {
			relay = cand
			log.Printf("[probe] 中继端口可用：%s", cand)
			break
		} else {
			pickErr = e2
			log.Printf("[probe] 候选 %s 无回包：%v", cand, e2)
		}
	}
	assoc["relay"] = relay

	/* 标准 SOCKS5 UDP 一个都没回，不等于节点不能转发 UDP。
	   节点只认 akd 自己的 a5 5a 封装（udprelay.go：外层头 + token + sess + 原样透传），
	   标准报文对它就是垃圾。所以这里换**真实数据面的封装**再试一轮 —— 这一轮才
	   回答"这个节点能不能加速联机对战"。之前正是因为少了这一轮，所有节点都被判成
	   no-relay，TUN 的 UDP 永远直连，用户看到的就是"加速了但 ping 没变"。 */
	spyTok, spyOK := [4]byte{}, false
	if relay == "" && len(list) > 0 {
		if tok, terr := tokenFromPassword(a.SocksPass); terr != nil {
			log.Printf("[probe] 私密封装探测跳过：%v", terr)
		} else if h, ps, e := net.SplitHostPort(list[0].Target); e == nil {
			p, _ := strconv.Atoi(ps)
			if _, _, e2 := spyRoundTrip(a.NodeIP, tok, h, p, dnsQuery(0x0ffe, "www.qq.com"), 3*time.Second); e2 == nil {
				spyTok, spyOK = tok, true
				relay = net.JoinHostPort(a.NodeIP, strconv.Itoa(udpPlanePort))
				assoc["relay"] = relay
				assoc["relay_kind"] = "spy"
				log.Printf("[probe] 标准 SOCKS5 UDP 不通，但私有封装可用：%s", relay)
			} else {
				log.Printf("[probe] 私有封装也不通：%v", e2)
			}
		}
	}

	if relay == "" {
		/* 别把它报成 "不支持"。节点对 UDP 目的地做的是游戏白名单：DNS 目标
		   （223.5.5.5:53 这类）它直接丢，标准封装、私有封装都一样丢——这是
		   目标不合法，不是能力缺失（udprelay.go 定案 3，ak7/ak8 两次抓包反证）。
		   真实判定改在运行时做：游戏首包进中继，600ms 内节点回任意下行帧
		   就定案（udprace.go）。这里只如实说"没测出来"。 */
		out["verdict"] = "unverified"
		out["verdict_text"] = fmt.Sprintf("探针目标是 DNS，节点对非游戏目标不回包（已知行为，不代表不支持）；候选端口 %v，最后一次错误：%v", cands, pickErr)
		out["hint"] = "UDP 走法由运行时首包判定：开打后看 status.accel.udp_relay.mode " +
			"（racing=还在问 / tunnel=已进隧道 / direct=节点不转，走直连）"
		log.Printf("[probe] %s 结论=unverified（探针目标不被节点转发；UDP 走法交给运行时首包判定）", node)
		return out, nil
	}

	stats := make([]udpProbeTarget, 0, len(list))
	okCount := 0
	for i, t := range list {
		host, portStr, err := net.SplitHostPort(t.Target)
		if err != nil {
			t.Error = "目标格式应为 ip:port"
			stats = append(stats, t)
			continue
		}
		port, _ := strconv.Atoi(portStr)
		payload := dnsQuery(uint16(0x1000+i), "www.qq.com")
		var data []byte
		var rtt time.Duration
		var derr error
		if spyOK {
			data, rtt, derr = spyRoundTrip(a.NodeIP, spyTok, host, port, payload, probeDatagramTTL)
		} else {
			data, rtt, derr = roundTripTo(pc, relay, host, port, payload)
		}
		if derr != nil {
			t.Error = derr.Error()
			stats = append(stats, t)
			log.Printf("[probe] %s 无回包：%v", t.Target, derr)
			continue
		}
		t.Reply = true
		t.Ms = rtt.Milliseconds()
		t.Bytes = len(data)
		okCount++
		stats = append(stats, t)
		log.Printf("[probe] %s 有回包 %dms %dB", t.Target, t.Ms, t.Bytes)
	}
	out["targets"] = stats

	switch {
	case okCount > 0:
		out["verdict"] = "supported"
		out["verdict_text"] = fmt.Sprintf("节点支持 UDP 中继：%d/%d 个目标有真实回包", okCount, len(stats))
		out["hint"] = "TUN 数据面可用，主机的 UDP 联机流量确实会走隧道。"
	case len(stats) == 0:
		out["verdict"] = "assoc-only"
		out["verdict_text"] = "节点接受关联，但没有可用的探测目标"
	default:
		out["verdict"] = "assoc-only"
		out["verdict_text"] = "节点接受关联并给了中继端点，但所有探测目标均无回包"
		out["hint"] = "两种可能：① 节点只转发游戏特征流量，DNS 属其它流量被丢弃；" +
			"② 关联建了但没有真正中继。用真实游戏服务器再试一次（body 传 targets），" +
			"或在主机上开一局对战，同时看日志是否出现 [socks-udp] 的收发记录。"
	}
	verdict, _ := out["verdict"].(string)
	log.Printf("[probe] %s 结论=%s（%v）", node, verdict, out["verdict_text"])
	return out, nil
}

/* ---------------------------------------------------------------- 结论缓存 */

// setUDPCap：记录"这个节点能不能过 UDP"。只有 supported 才允许 TUN——
// 没有 UDP 中继还硬走 TUN，等于把主机的对战流量倒进黑洞（比不加速更糟）。
func (c *Core) setUDPCap(nodeIP, verdict, note string) {
	c.udpMu.Lock()
	c.udpOK = verdict == "supported"
	c.udpVerdict = verdict
	c.udpNote = note
	c.udpNode = nodeIP
	c.udpAt = time.Now()
	c.udpMu.Unlock()
}

// udpCap：当前节点 UDP 能力（ok 只在实测 supported 时为真）
func (c *Core) udpCap() (ok bool, verdict, note string) {
	c.udpMu.Lock()
	defer c.udpMu.Unlock()
	return c.udpOK, c.udpVerdict, c.udpNote
}

// resetUDPCap：停止加速 / 换节点时清掉旧结论，避免拿上一个节点的能力做判断
func (c *Core) resetUDPCap() {
	c.udpMu.Lock()
	c.udpOK, c.udpVerdict, c.udpNote, c.udpNode, c.udpAt = false, "", "", "", time.Time{}
	c.udpMu.Unlock()
}

// autoProbeUDP：加速建立后后台跑一次探测，把结论落进缓存；
// 如果确认支持 UDP 而当前还停在 REDIRECT，就地升级成 TUN（用户不用重连）。
func (c *Core) autoProbeUDP() {
	a := c.ro().Accel // 快照读取
	if !a.Running || a.SocksUser == "" {
		return
	}
	res, err := c.probeWithAccel(a, nil)
	if err != nil {
		log.Printf("[probe] 后台探测跳过：%v", err)
		return
	}
	verdict, _ := res["verdict"].(string)
	text, _ := res["verdict_text"].(string)
	c.setUDPCap(a.NodeIP, verdict, text)

	if verdict != "supported" {
		/* 文案按部署形态分：单机形态只有一条数据面，拒绝启用等于完全没数据面，
		   所以是"UDP 不加速"；旁路由形态可以回落 REDIRECT，要明说联机不被加速。 */
		if plat.LocalOnly {
			log.Printf("[probe] %s 不具备 UDP 中继能力（%s）：UDP 走直连（不加速），TCP 仍走节点", a.NodeIP, verdict)
		} else {
			log.Printf("[probe] %s 不具备 UDP 中继能力（%s），数据面保持 REDIRECT：主机联机不会被加速", a.NodeIP, verdict)
		}
		return
	}
	plane, _ := c.pickPlane()
	c.divertMu.Lock()
	cur := c.divertPlane
	c.divertMu.Unlock()
	if plane == "tun" && cur != "tun" {
		log.Printf("[probe] 节点确认支持 UDP，数据面升级为 TUN")
		// 绑 MAC 时 Accel.DeviceIP 可能是空的，要按 ARP 解析出当前 IP 再下发
		c.applyDivert(deviceTargetIP(a), a.NodeIP)
	}
}

// roundTripTo：把 udpRoundTrip 的 relay 参数固定成 *net.UDPAddr 的包装
func roundTripTo(pc *net.UDPConn, relayStr, host string, port int, payload []byte) ([]byte, time.Duration, error) {
	ra, err := net.ResolveUDPAddr("udp", relayStr)
	if err != nil {
		return nil, 0, fmt.Errorf("解析中继端点失败: %v", err)
	}
	return udpRoundTrip(pc, ra, host, port, payload, probeDatagramTTL)
}

/*
spyRoundTrip：用数据面的真实封装发一个 UDP 数据报并等回包。

为什么不能用标准 SOCKS5 UDP 判定：节点对 `00 00 00 01 + addr + port` 这种报文
完全不回应（udprelay.go 里那套 a5 5a 封装才是它认的）。标准封装测出来的
"no-relay" 是假结论 —— 它把本来能用的节点判死，TUN 的 UDP 于是永远直连，
用户看到的就是"加速了但 ping 一点没变"。

封装与 udpRelay.sendTo 完全一致：外层 [8]=0x41，内层就是原始负载，不加任何前缀
（ak7/ak8 里 GTP 帧为 0，见 udprelay.go 勘误 A）。回包按 outerDnHdr 切开后原样返回。
*/
func spyRoundTrip(nodeIP string, token [4]byte, host string, port int, payload []byte, wait time.Duration) ([]byte, time.Duration, error) {
	ip := net.ParseIP(host)
	if ip == nil || ip.To4() == nil {
		return nil, 0, fmt.Errorf("私密封装只支持 IPv4 目标：%s", host)
	}
	dest := &net.UDPAddr{IP: ip.To4(), Port: port}
	sess, err := sessID(dest)
	if err != nil {
		return nil, 0, err
	}
	pc, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.ParseIP(nodeIP), Port: udpPlanePort})
	if err != nil {
		return nil, 0, err
	}
	defer pc.Close()

	t0 := time.Now()
	if _, err := pc.Write(outerUp(token, sess, payload, true)); err != nil {
		return nil, 0, err
	}

	buf := make([]byte, 65535)
	if err := pc.SetReadDeadline(time.Now().Add(wait)); err != nil {
		return nil, 0, err
	}
	for {
		n, _, err := pc.ReadFromUDP(buf)
		if err != nil {
			return nil, 0, errors.New("私密封装无回包")
		}
		pl := buf[:n]
		if len(pl) < outerDnHdr || pl[0] != 0xa5 || pl[1] != 0x5a {
			continue
		}
		data, ok := decodeDown(pl[outerDnHdr:])
		if !ok || data == nil {
			continue
		}
		return data, time.Since(t0), nil
	}
}
