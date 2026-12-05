/*
 * heartbeat.go - 节点 2086/UDP 心跳与探测（9559 协议）
 *
 * 2026-11-03 从官方对局抓包（match3 / ak_020145）+ probe_udp.py 三实验定案：
 * 节点在 UDP 2086 端口跑一个明文回显协议，magic 95 59，两种帧型：
 *
 *   探测帧:  95 59 00 00 <tag4> a1 01 00 00
 *            客户端 1Hz 发往全部候选节点，节点原样回显，RTT 即节点延迟
 *            （官方「节点测延迟」的数据源；对局抓包实测 60 包/60s）。
 *   会话帧:  95 59 01 00 <id4>  00 00 00 00
 *            加速期间高频发往活动节点（官方实测 8~50Hz），节点回 18B
 *            （载荷 + 6B 零）→ NAT 保活 + 节点侧会话存续。
 *
 * probe_udp.py 实测要点：
 *   · tag/id 任意（随机 4B 照样回显），无需任何认证；
 *   · 10/10 个已知节点全部回显；
 *   · 官方对局中 2086 上没有游戏数据——RubberBandits 全部流量走
 *     9997 CONNECT（TLS 透传）。a5 5a 数据面（udprelay.go）保留给
 *     有真实 UDP 的游戏（ak4/ak7/ak8 抓包定案），两者不冲突。
 */
package main

import (
	"encoding/binary"
	"log"
	"math/rand"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	heartPort    = 2086
	heartBeatHz  = 10 // 会话心跳频率（官方 8~50Hz，取中值；纯回显开销可忽略）
	heartProbeHz = 1  // 探测频率（官方对局实测 1Hz）
	heartFresh   = 5 * time.Second
)

type heartbeat struct {
	c      *Core
	nodeIP string
	id     [4]byte // 会话心跳 id（实测任意值均被接受）
	tag    [4]byte // 探测 tag

	rttMs atomic.Int64 // 最近一次探测 RTT 毫秒；-1 = 无数据
	rttAt atomic.Int64 // 最近成功时刻（unix nano）

	stop chan struct{}
	wg   sync.WaitGroup
}

var (
	heartMu   sync.Mutex
	heartCur  *heartbeat
	heartOnce sync.Once
)

func newTag() [4]byte {
	var t [4]byte
	binary.LittleEndian.PutUint32(t[:], rand.Uint32())
	return t
}

// heartStart：加速期间启动 2086 心跳（幂等；换节点自动重建）。
func heartStart(c *Core) {
	a := c.ro().Accel
	if a.NodeIP == "" {
		return
	}
	heartMu.Lock()
	defer heartMu.Unlock()
	if heartCur != nil {
		if heartCur.nodeIP == a.NodeIP {
			return
		}
		heartStopLocked()
	}
	h := &heartbeat{
		c:      c,
		nodeIP: a.NodeIP,
		id:     newTag(),
		tag:    newTag(),
		stop:   make(chan struct{}),
	}
	h.rttMs.Store(-1)
	heartCur = h
	h.wg.Add(1)
	go h.run()
	log.Printf("[heart] 2086 心跳已启动 -> %s（会话 %dHz + 探测 %dHz）", a.NodeIP, heartBeatHz, heartProbeHz)
}

// heartStop：停止心跳（加速停止时调用；幂等）
func heartStop() {
	heartMu.Lock()
	defer heartMu.Unlock()
	heartStopLocked()
}

func heartStopLocked() {
	if heartCur == nil {
		return
	}
	close(heartCur.stop)
	heartCur.wg.Wait()
	heartCur = nil
}

// heartLocalStat：最近的 2086 探测结果（5s 内新鲜；否则 noStat）
func heartLocalStat() probeStat {
	heartMu.Lock()
	h := heartCur
	heartMu.Unlock()
	if h == nil {
		return noStat
	}
	at := time.Unix(0, h.rttAt.Load())
	if ms := h.rttMs.Load(); ms >= 0 && time.Since(at) <= heartFresh {
		return probeStat{Ping: ms, Loss: 0}
	}
	return noStat
}

func (h *heartbeat) run() {
	defer h.wg.Done()

	// 会话心跳 socket（10Hz，回包只计数不处理）
	bc, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.ParseIP(h.nodeIP), Port: heartPort})
	if err != nil {
		log.Printf("[heart] 会话心跳 socket 失败：%v", err)
		return
	}
	defer bc.Close()

	// 探测 socket（1Hz，等回显量 RTT）
	pc, err := net.ListenPacket("udp", ":0")
	if err != nil {
		log.Printf("[heart] 探测 socket 失败：%v", err)
		return
	}
	defer pc.Close()
	puc := pc.(*net.UDPConn)

	beat := make([]byte, 12)
	beat[0], beat[1], beat[2], beat[3] = 0x95, 0x59, 0x01, 0x00
	copy(beat[4:8], h.id[:]) // [8:12] = 0

	probe := make([]byte, 12)
	probe[0], probe[1], probe[2], probe[3] = 0x95, 0x59, 0x00, 0x00
	copy(probe[4:8], h.tag[:])
	probe[8], probe[9], probe[10], probe[11] = 0xA1, 0x01, 0x00, 0x00

	beatTick := time.NewTicker(time.Second / heartBeatHz)
	defer beatTick.Stop()
	probeTick := time.NewTicker(time.Second / heartProbeHz)
	defer probeTick.Stop()

	node := &net.UDPAddr{IP: net.ParseIP(h.nodeIP), Port: heartPort}
	rbuf := make([]byte, 2048)

	// 下行收割：会话回包丢弃；探测回包在发送处同步等，避免 RTT 归属错乱
	drain := func() {
		puc.SetReadDeadline(time.Now().Add(time.Millisecond))
		for {
			if _, _, err := puc.ReadFrom(rbuf); err != nil {
				return
			}
		}
	}

	for {
		select {
		case <-h.stop:
			return
		case <-beatTick.C:
			bc.SetWriteDeadline(time.Now().Add(2 * time.Second))
			bc.Write(beat)
			atomic.AddInt64(&h.c.bytesUp, int64(len(beat)))
			// 会话回包读出来丢掉，防止 socket 缓冲堆积
			bc.SetReadDeadline(time.Now().Add(time.Millisecond))
			for {
				if _, err := bc.Read(rbuf); err != nil {
					break
				}
			}
		case <-probeTick.C:
			drain()
			t0 := time.Now()
			puc.SetWriteDeadline(time.Now().Add(2 * time.Second))
			if _, err := puc.WriteTo(probe, node); err != nil {
				continue
			}
			puc.SetReadDeadline(time.Now().Add(900 * time.Millisecond))
			n, addr, err := puc.ReadFrom(rbuf)
			if err != nil {
				continue // 丢一次探测，不影响下一次
			}
			ua, ok := addr.(*net.UDPAddr)
			if !ok || !ua.IP.Equal(node.IP) || n < 12 ||
				rbuf[0] != 0x95 || rbuf[1] != 0x59 {
				continue
			}
			h.rttMs.Store(time.Since(t0).Milliseconds())
			h.rttAt.Store(time.Now().UnixNano())
			atomic.AddInt64(&h.c.bytesUp, 12)
			atomic.AddInt64(&h.c.bytesDown, int64(n))
		}
	}
}
