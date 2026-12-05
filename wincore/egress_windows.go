//go:build windows

/*
 * egress_windows.go - 直连流量的出口网卡绑定（Windows 专用）
 *
 * 背景（2026-11-04 01:32 实测，整机被拖死的那次）：
 *   TUN 一下发默认路由（0.0.0.0/0 -> 198.18.0.1 metric 1），**所有**按路由表
 *   发送的连接都会进 wintun，包括 akd 自己为了"境内直连"发起的拨号。于是：
 *     dialDirect(境内目标) -> 包进 TUN -> gVisor 再判直连 -> 再拨 -> 回环
 *   日志里 198.18.0.1 -> 198.18.0.255:137（NetBIOS 广播）一秒几百条、源端口
 *   一路递增，就是这个放大循环；同时整机网页打不开、写接口排队 30s 被放弃。
 *
 * 解法：给直连套接字设 IP_UNICAST_IF，把出接口钉在原物理网卡上。这样即使
 *   默认路由指着 wintun，直连包也从物理网卡出去，不会回头。
 *
 * 失败策略是 fail-closed：钉不上就让这条连接直接失败。一次失败只是某个站点
 *   打不开，回环却会把整台机器拖死——两害相权。
 */

package main

import (
	"fmt"
	"log"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

// IP_UNICAST_IF：Winsock 的 IPv4 出接口选项（ws2ipdef.h，编号 31）。
// 按微软文档 ipproto-ip-socket-options：参数是**网络字节序**的接口索引。
const ipUnicastIf = 31

var (
	egressIfIndex atomic.Int32 // 物理网卡索引；0 = 不绑定（TUN 未启用时）
	egressErrMu   sync.Mutex
	egressErrAt   time.Time
)

func init() { directControl = bindEgress }

// setEgressIfIndex：TUN 启动时记下物理网卡索引，停止时归零。
func setEgressIfIndex(idx int) {
	if idx < 0 {
		idx = 0
	}
	egressIfIndex.Store(int32(idx))
}

// physicalIfIndex：当前生效的出口网卡索引（0 表示未绑定）。
func physicalIfIndex() int { return int(egressIfIndex.Load()) }

// bindEgress：net.Dialer.Control / net.ListenConfig.Control 的实现。
func bindEgress(network, address string, c syscall.RawConn) error {
	idx := physicalIfIndex()
	if idx <= 0 {
		return nil
	}
	switch network {
	case "tcp4", "udp4", "tcp", "udp":
	default:
		return nil // 只管 IPv4：TUN 不接管 v6
	}
	var inner error
	if err := c.Control(func(fd uintptr) {
		// 接口索引转网络字节序（整字字节交换），再交给 setsockopt
		v := int(uint32(idx&0xFF)<<24 | uint32(idx&0xFF00)<<8 |
			uint32(idx>>8)&0xFF00 | uint32(idx>>24)&0xFF)
		inner = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, ipUnicastIf, v)
	}); err != nil {
		return err
	}
	if inner != nil {
		/* 绑定失败会跟着每条连接来一次，限频打印：30s 内只留一条 */
		egressErrMu.Lock()
		quiet := time.Since(egressErrAt) < 30*time.Second
		if !quiet {
			egressErrAt = time.Now()
		}
		egressErrMu.Unlock()
		if !quiet {
			log.Printf("[wintun] 直连出口绑定失败（网卡 %d）：%v —— 该连接直接失败，绝不放回隧道", idx, inner)
		}
		return fmt.Errorf("直连出口绑定失败（网卡 %d）：%v", idx, inner)
	}
	return nil
}
