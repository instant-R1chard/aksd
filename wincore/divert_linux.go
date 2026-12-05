//go:build linux

/*
 * divert_linux.go - OpenWrt / Linux 旁路由引流后端
 *
 * 两条路，按优先级：
 *
 *	tun      nft 打标 -> ip rule -> tun0 -> tun2socks -> SOCKS5
 *	         TCP / UDP / ICMP 全覆盖。主机联机对战是 UDP 为主，必须走这条。
 *	redirect nft REDIRECT -> redsocks -> SOCKS5
 *	         只有 TCP。缺 kmod-tun / tun2socks 时回落，并如实告知 UDP 不被加速。
 *
 * 这里的 Caps 只读探测，绝不产生副作用 —— pickPlane 在 status 轮询路径上
 * 也可能被调用，探测里执行 iptables 之类会是灾难。
 */
package main

import (
	"fmt"
	"log"
	"os"
	"os/exec"
	"strings"
	"time"
)

func buildDivertList() []divertBackend {
	return []divertBackend{tunBackend{}, redirectBackend{}}
}

/* ------------------------------------------------------------ TUN */

type tunBackend struct{}

func (tunBackend) Name() string { return "tun" }

func (tunBackend) Gate() udpGate { return gateHard }

func (tunBackend) Selected() string { return "" }

func (tunBackend) Caps() (bool, string) {
	if os.Geteuid() != 0 {
		return false, "需要 root 权限"
	}
	switch {
	case !fileExists("/dev/net/tun"):
		return false, "缺少 /dev/net/tun（opkg install kmod-tun）"
	case !hasBinary("tun2socks"):
		return false, "未安装 tun2socks"
	case !hasBinary("nft"):
		return false, "未找到 nft（需要 fw4 / nftables）"
	case !hasBinary("ip"):
		return false, "未找到 ip 命令（iproute2）"
	}
	return true, "ok"
}

func (tunBackend) Apply(c *Core, info divertInfo, devIP, nodeIP string) divertInfo {
	return c.applyTun(info, devIP, nodeIP)
}

func (tunBackend) Clear(c *Core) {
	c.clearTunRules()
	c.tunStop()
}

/* ------------------------------------------------------------ REDIRECT */

type redirectBackend struct{}

func (redirectBackend) Name() string { return "redirect" }

// redirect 本来就不碰 UDP，不需要 UDP 门禁
func (redirectBackend) Gate() udpGate { return gateNone }

func (redirectBackend) Selected() string {
	return "只能加速 TCP，主机联机对战（UDP）不会被加速"
}

func (redirectBackend) Caps() (bool, string) {
	if os.Geteuid() != 0 {
		return false, "需要 root 权限"
	}
	switch {
	case !hasBinary("nft"):
		return false, "未找到 nft（需要 fw4 / nftables）"
	case !hasBinary("redsocks"):
		return false, "未安装 redsocks（opkg install redsocks）"
	}
	return true, "ok"
}

func (redirectBackend) Apply(c *Core, info divertInfo, devIP, nodeIP string) divertInfo {
	return c.applyRedirect(info, devIP, nodeIP)
}

func (redirectBackend) Clear(c *Core) {
	exec.Command("/bin/sh", "-c", "kill $(pidof redsocks) 2>/dev/null").Run()
}

/* ------------------------------------------------------- TUN 数据面实现 */

// applyTun：拉起 tun2socks、配好 tun 设备、下发打标与策略路由
func (c *Core) applyTun(info divertInfo, devIP, nodeIP string) divertInfo {
	if err := c.tunStart(); err != nil {
		info.Mode, info.Note = "planned", err.Error()
		log.Printf("[divert] TUN 不可用：%v", err)
		return info
	}
	if !c.waitTunDev(3 * time.Second) {
		c.tunStop()
		info.Mode, info.Note = "planned", "tun 设备 "+c.tunDev()+" 未出现（kmod-tun 是否已加载？）"
		log.Printf("[divert] %s", info.Note)
		return info
	}
	if err := runShell(c.configureTunDev(), tolerateMissing); err != nil {
		c.tunStop()
		info.Mode, info.Note = "planned", "配置 tun 设备失败："+err.Error()
		log.Printf("[divert] %s", info.Note)
		return info
	}
	cmds := c.tunCommands(devIP, nodeIP)
	info.Commands = cmds
	if err := runShell(cmds, tolerateMissing); err != nil {
		info.Mode, info.Note = "planned", "导流规则下发失败："+err.Error()
		log.Printf("[divert] TUN 规则失败：%v", err)
		return info
	}
	info.Mode = "active"
	info.Note = "已把 " + devIP + " 的整机流量（TCP/UDP）导入加速隧道"
	log.Printf("[divert] %s", info.Note)
	return info
}

/* --------------------------------------------------- REDIRECT 数据面实现 */

const redsocksConfPath = "/tmp/akd_redsocks.conf"

// applyRedirect：REDIRECT 数据面 —— redsocks + nat 表（只有 TCP）
func (c *Core) applyRedirect(info divertInfo, devIP, nodeIP string) divertInfo {
	info.Plane = "redirect"
	info.Commands = c.redirectCommands(devIP, nodeIP)
	if err := os.WriteFile(redsocksConfPath, []byte(c.redsocksConf()), 0o644); err != nil {
		info.Mode, info.Note = "planned", "写 redsocks 配置失败："+err.Error()
		return info
	}
	exec.Command("/bin/sh", "-c", "kill $(pidof redsocks) 2>/dev/null").Run()
	if out, err := exec.Command("redsocks", "-c", redsocksConfPath).CombinedOutput(); err != nil {
		info.Mode, info.Note = "planned", "redsocks 启动失败："+strings.TrimSpace(string(out))
		log.Printf("[divert] redsocks 启动失败: %v %s", err, strings.TrimSpace(string(out)))
		return info
	}
	if err := runShell(info.Commands, tolerateMissing); err != nil {
		info.Mode, info.Note = "planned", "导流规则下发失败："+err.Error()
		log.Printf("[divert] 规则失败：%v", err)
		return info
	}
	info.Mode = "active"
	info.Note = "已把 " + devIP + " 的 TCP 流量导入加速隧道"
	log.Printf("[divert] %s", info.Note)
	return info
}

// redsocksConf：redsocks 配置（把本机 TCP 转给本地 SOCKS5，节点鉴权由 akd 负责）
func (c *Core) redsocksConf() string {
	return fmt.Sprintf(`base {
	log_debug = off;
	log_info = off;
	daemon = on;
	redirector = iptables;
}
redsocks {
	local_ip = 127.0.0.1;
	local_port = %d;
	ip = 127.0.0.1;
	port = %d;
	type = socks5;
}
`, c.divertPort(), c.cfg.SocksPort)
}

// redirectCommands：把该设备的 TCP 导到 redsocks（跳过 53/DNS 与节点自身）
func (c *Core) redirectCommands(devIP, nodeIP string) []string {
	cmds := []string{
		"nft delete table inet akdproxy", // 幂等：先清旧表（不存在会报错，忽略）
		"nft add table inet akdproxy",
		`nft 'add chain inet akdproxy pre { type nat hook prerouting priority -100; policy accept; }'`,
	}
	notDst := ""
	if nodeIP != "" {
		notDst = " ip daddr != " + nodeIP
	}
	cmds = append(cmds, fmt.Sprintf(
		`nft add rule inet akdproxy pre iifname "br-lan" ip saddr %s%s tcp dport != 53 redirect to :%d`,
		devIP, notDst, c.divertPort()))
	return cmds
}
