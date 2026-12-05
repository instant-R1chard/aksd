/*
 * tun.go - OpenWrt/Linux 的 TUN 数据面：外部 tun2socks 进程 + tun 设备 + 策略路由
 *
 * 归属：只由 divert_linux.go 的 tunBackend 调用。Windows 构建里这个文件也会参与
 * 编译（避免再拆一堆桩文件），但没有任何代码路径会调用它 —— Windows 的对应实现
 * 是 tun_windows.go（wintun + 内嵌 gVisor 栈）。两者语义相同，实现方式不同：
 *
 *	本文件        外部 tun2socks 二进制，OpenWrt 上靠 opkg 安装
 *	tun_windows.go 进程内嵌 tun2socks/v2 库，单文件部署
 *
 * 与 REDIRECT 的区别在「UDP」：
 *
 *	REDIRECT 只能改写 TCP 的目的端口（NAT 语义），UDP 根本进不来；
 *	TUN 把原始 IP 包整包读走，交给 tun2socks 里的用户态协议栈
 *	还原成 TCP 连接 / UDP 流，再交给本地 SOCKS5。
 *
 * 主机（PS5 / Switch / Xbox）的联机对战、NAT 探测、语音全走 UDP，
 * 所以主机加速只能用这条路。
 *
 * 链路：
 *
 *	设备 -> [nft prerouting 打标 0x1] -> [ip rule fwmark 0x1 table 100]
 *	     -> tun0 -> tun2socks -> 127.0.0.1:<socks_port> -> 节点 -> 游戏服务器
 *
 * 关键约束：
 *  1. 只对"绑定设备 + br-lan 入口"打标，路由器自身与其它设备完全不受影响；
 *  2. DNS（UDP 53）留在本地 dnsmasq —— 主机先解析出真实游戏服务器 IP，
 *     再整机进隧道。DNS 若也进隧道，节点会按"非游戏流量"拒掉；
 *  3. 到节点自身的流量要 return，否则 tun2socks 的出站可能被自己再抓一次；
 *  4. MTU 必须压到 1400：UDP 没有 MSS 钳制，MTU 不对就是丢包 + 卡顿，
 *     表现和"节点质量差"一模一样，极难排查。
 */
package main

import (
	"fmt"
	"log"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

const (
	defaultTunDev = "akd0"
	defaultTable  = 100             // 策略路由表号（passwall / mwan3 可能已占用，可用配置覆盖）
	defaultMark   = 1               // 防火墙标记
	tunSubnet     = "198.18.0.1/15" // 基准测试保留网段，不与常见内网冲突
	tunMTU        = 1400
	tunLogPath    = "/tmp/akd_tun2socks.log"
)

var (
	tunMu  sync.Mutex
	tunCmd *exec.Cmd
	tunLog *os.File
)

// tunDev：tun 设备名（可用配置覆盖，异构固件里 akd0 可能撞名）
func (c *Core) tunDev() string {
	if d := strings.TrimSpace(c.cfg.TunDev); d != "" {
		return d
	}
	return defaultTunDev
}

// tunTableNo：策略路由表号
func (c *Core) tunTableNo() int {
	if c.cfg.TunTable > 0 {
		return c.cfg.TunTable
	}
	return defaultTable
}

// tunMarkVal：防火墙标记（0 会被当成"未设置"，所以从 1 起）
func (c *Core) tunMarkVal() int {
	if c.cfg.TunMark > 0 {
		return c.cfg.TunMark
	}
	return defaultMark
}

// tunStart：拉起 tun2socks（幂等；已在运行则直接返回）。
// tun2socks 用 tun:// 前缀自己创建设备，我们随后补 IP/MTU/up。
func (c *Core) tunStart() error {
	tunMu.Lock()
	defer tunMu.Unlock()
	if tunCmd != nil && tunCmd.Process != nil {
		return nil
	}
	bin, err := exec.LookPath("tun2socks")
	if err != nil {
		return fmt.Errorf("未找到 tun2socks（opkg install tun2socks，或把二进制放到 /usr/bin）")
	}
	proxy := fmt.Sprintf("socks5://127.0.0.1:%d", c.cfg.SocksPort)
	cmd := exec.Command(bin,
		"-device", "tun://"+c.tunDev(),
		"-proxy", proxy,
		"-loglevel", "warning",
	)
	lf, ferr := os.Create(tunLogPath)
	if ferr == nil {
		cmd.Stdout, cmd.Stderr = lf, lf
	}
	if err := cmd.Start(); err != nil {
		if lf != nil {
			lf.Close()
		}
		return fmt.Errorf("启动 tun2socks 失败：%v", err)
	}
	tunCmd, tunLog = cmd, lf
	log.Printf("[tun] tun2socks 已启动（%s -> %s，日志 %s）", c.tunDev(), proxy, tunLogPath)

	// 进程退出时清掉句柄，下一次 applyDivert 能重新拉起
	go func(cc *exec.Cmd, f *os.File) {
		werr := cc.Wait()
		if f != nil {
			f.Close()
		}
		tunMu.Lock()
		if tunCmd == cc {
			tunCmd, tunLog = nil, nil
		}
		tunMu.Unlock()
		log.Printf("[tun] tun2socks 退出：%v", werr)
	}(cmd, lf)
	return nil
}

// tunStop：停掉 tun2socks
func (c *Core) tunStop() {
	tunMu.Lock()
	cc, f := tunCmd, tunLog
	tunCmd, tunLog = nil, nil
	tunMu.Unlock()
	if cc != nil && cc.Process != nil {
		cc.Process.Kill()
	}
	if f != nil {
		f.Close()
	}
}

// waitTunDev：等 tun2socks 把设备建出来（它创建设备需要一点时间）
func (c *Core) waitTunDev(d time.Duration) bool {
	dev := c.tunDev()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if out, err := exec.Command("ip", "link", "show", dev).CombinedOutput(); err == nil &&
			strings.Contains(string(out), dev) {
			return true
		}
		time.Sleep(100 * time.Millisecond)
	}
	return false
}

// configureTunDev：给 tun 设备配地址 / MTU 并拉起
func (c *Core) configureTunDev() []string {
	dev := c.tunDev()
	return []string{
		fmt.Sprintf("ip link set dev %s mtu %d", dev, tunMTU),
		fmt.Sprintf("ip addr replace %s dev %s", tunSubnet, dev),
		fmt.Sprintf("ip link set dev %s up", dev),
	}
}

// tunCommands：打标 + 策略路由（幂等，可重复下发）
func (c *Core) tunCommands(devIP, nodeIP string) []string {
	dev := c.tunDev()
	table, mark := c.tunTableNo(), c.tunMarkVal()
	cmds := []string{
		"nft delete table inet akdproxy", // 幂等：先清旧表（不存在会报错，调用方已容忍）
		"nft add table inet akdproxy",
		`nft 'add chain inet akdproxy pre { type filter hook prerouting priority mangle; policy accept; }'`,
	}
	if nodeIP != "" {
		// 到节点自身的流量必须直连，否则会绕进自己的隧道
		cmds = append(cmds, fmt.Sprintf(
			`nft add rule inet akdproxy pre iifname "br-lan" ip saddr %s ip daddr %s return`, devIP, nodeIP))
	}
	cmds = append(cmds,
		// DNS 留在本地：主机先解析出真实游戏服务器 IP，再整机走隧道
		fmt.Sprintf(`nft add rule inet akdproxy pre iifname "br-lan" ip saddr %s udp dport 53 return`, devIP),
		fmt.Sprintf(`nft add rule inet akdproxy pre iifname "br-lan" ip saddr %s meta mark set %#x`, devIP, mark),
		// 先删后加，保证重复下发不报 "File exists"
		fmt.Sprintf("ip rule del fwmark %#x table %d 2>/dev/null; ip rule add fwmark %#x table %d",
			mark, table, mark, table),
		fmt.Sprintf("ip route replace default dev %s table %d", dev, table),
	)
	return cmds
}

// clearTunRules：撤销打标与策略路由（不动 tun 设备本身）
func (c *Core) clearTunRules() {
	table, mark := c.tunTableNo(), c.tunMarkVal()
	exec.Command("/bin/sh", "-c", "nft delete table inet akdproxy 2>/dev/null").Run()
	exec.Command("/bin/sh", "-c", fmt.Sprintf(
		"while ip rule del fwmark %#x table %d 2>/dev/null; do :; done", mark, table)).Run()
	exec.Command("/bin/sh", "-c", fmt.Sprintf("ip route flush table %d 2>/dev/null", table)).Run()
}

// tunRunning：tun2socks 当前是否在跑（status / 排障用）
func tunRunning() bool {
	tunMu.Lock()
	defer tunMu.Unlock()
	return tunCmd != nil && tunCmd.Process != nil
}
