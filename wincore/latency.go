/*
 * latency.go - 加速详情页的实时链路质量（全部为本机实测，不伪造数据）
 *
 * 官方详情页的链路条是「电脑 → 专线 → 服务器」三段：
 *   本地网络 = 设备到加速节点入口（电脑→专线）：对 node_ip:tcp_port 做多包
 *              TCP 握手，取平均 RTT 与失败率；官方截图里「实时延迟 32ms」
 *              与「本地网络 Ping 32」是同一个数，正是这条链路。
 *   加速网络 = 节点到游戏服务器（专线→服务器）：节点只放行该游戏的特征流量
 *              （实测 CONNECT www.baidu.com:443 直接被节点 rep=1 拒绝），
 *              所以不能自己造探测包，改为统计真实游戏连接在
 *              「发出 CONNECT → 节点回包」这段的耗时与失败率（socks.go 记录）。
 *
 * 探测放在后台协程里做并缓存快照，HTTP 处理函数只读缓存，
 * 避免节点不通时把 /api/accel/latency 拖到秒级。
 */
package main

import (
	"sync"
	"sync/atomic"
	"time"
)

// probeStat：一次多点探测的结果。-1 表示无数据（未探测/全部失败）
type probeStat struct {
	Ping int64 // 平均往返毫秒
	Loss int64 // 丢包百分比 0-100
}

var noStat = probeStat{-1, -1}

/* ------------------------------- 本地网络：主动探测 ------------------------------- */

type linkSnapshot struct {
	Local  probeStat
	Remote probeStat
	At     time.Time
	GameID int64
}

var (
	linkMu       sync.Mutex
	linkCur      = linkSnapshot{Local: noStat, Remote: noStat}
	linkSampling bool
)

// probeHost：连续 n 次 TCP 握手到 ip:port，返回平均 RTT 与丢包率
func probeHost(ip string, port, n int) probeStat {
	if ip == "" || n <= 0 {
		return noStat
	}
	if port <= 0 {
		port = 9999
	}
	var sum int64
	ok := 0
	for i := 0; i < n; i++ {
		if d := tcpPing(ip, port); d >= 0 {
			ok++
			sum += d
		}
	}
	if ok == 0 {
		return probeStat{-1, 100}
	}
	return probeStat{sum / int64(ok), int64((n - ok) * 100 / n)}
}

// sampleLink：采集一次链路快照并写缓存
func (c *Core) sampleLink() {
	a := c.ro().Accel // 后台采样，读快照即可，不等锁
	local := noStat
	remote := noStat
	if a.Running {
		/* 本地延迟优先用 2086/UDP 探测（9559 协议，与官方客户端同一条链路、
		   同一种度量——UDP 回显 RTT；heartbeat.go 后台 1Hz 常驻采样）。
		   拿不到新鲜样本（节点不支持/刚启动）再回落 TCP 握手探测。 */
		local = heartLocalStat()
		if local.Ping < 0 {
			local = probeHost(a.NodeIP, int(a.TCPPort), 3)
		}
		remote = connWindowStat()
	}
	linkMu.Lock()
	linkCur = linkSnapshot{Local: local, Remote: remote, At: time.Now(), GameID: a.GameID}
	linkSampling = false
	linkMu.Unlock()
}

// latencySnapshot：返回缓存快照；超过 1.5s 触发后台重采样，不阻塞请求
func (c *Core) latencySnapshot() map[string]any {
	a := c.ro().Accel
	out := map[string]any{
		"running":   a.Running,
		"delay":     int64(-1),
		"loss":      int64(-1),
		"local":     map[string]any{"ping": int64(-1), "loss": int64(-1)},
		"remote":    map[string]any{"ping": int64(-1), "loss": int64(-1)},
		"flow_up":   int64(0),
		"flow_down": int64(0),
	}
	if !a.Running {
		linkMu.Lock()
		linkCur = linkSnapshot{Local: noStat, Remote: noStat}
		linkMu.Unlock()
		connWindowReset()
		return out
	}

	linkMu.Lock()
	snap := linkCur
	same := snap.GameID == a.GameID && !snap.At.IsZero()
	stale := !same || time.Since(snap.At) > 1500*time.Millisecond
	if stale && !linkSampling {
		linkSampling = true
		go c.sampleLink() // 采样一律后台做：详情页首帧不等这 300ms~2s
	}
	linkMu.Unlock()

	out["flow_up"] = atomic.LoadInt64(&c.bytesUp)
	out["flow_down"] = atomic.LoadInt64(&c.bytesDown)
	if !same {
		// 还没有这个游戏的有效采样：如实返回 -1，前端显示 "—"，
		// 下一次轮询（≤1.5s 后）就有真实数据。绝不为了"好看"编一个数。
		return out
	}
	out["delay"] = snap.Local.Ping
	out["loss"] = snap.Local.Loss
	out["local"] = map[string]any{"ping": snap.Local.Ping, "loss": snap.Local.Loss}
	out["remote"] = map[string]any{"ping": snap.Remote.Ping, "loss": snap.Remote.Loss}
	return out
}
