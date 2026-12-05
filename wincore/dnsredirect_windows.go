//go:build windows

/*
 * dnsredirect_windows.go - 把系统 DNS 指向本机代理，并在停止时**原样恢复**
 *
 * 为什么可以改系统 DNS，而不是劫持 53 端口：
 *
 *	劫持需要让 DNS 查询进 TUN，但 TUN 里 DNS 必须旁路（节点不转发内网/权威
 *	DNS 的查询，进隧道就是黑洞）。改成"系统 DNS = 127.0.0.1"之后，查询根本
 *	不经过网卡，直接到本进程；本进程再按原路线（绑物理网卡）发给原来的 DNS
 *	服务器。链路短、无劫持、可观测。
 *
 * 恢复为什么必须可靠：
 *
 *	系统 DNS 指向 127.0.0.1 而代理已经退出 = 整机域名解析全挂。所以：
 *	  1) 只有 TUN **成功激活**后才启用（applyWinTun 里在下发路由之后调用）；
 *	  2) 停 TUN 时第一件事就是恢复（winTunStopLocked 开头）；
 *	  3) 另有一条兜底：akd 下次启动时若发现 DNS 指向 127.0.0.1 且本机没有
 *	     代理在听，直接复位为 DHCP/原值（见 recoverStaleDNS）。
 */
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// dnsIfaceSaved：一块网卡被改之前的 DNS 配置。
type dnsIfaceSaved struct {
	Alias   string   `json:"alias"`
	Servers []string `json:"servers"`
}

var (
	dnsRedirectMu sync.Mutex
	dnsProxyRef   *dnsProxy
	dnsSavedRef   []dnsIfaceSaved
)

// psRun：跑一段 PowerShell，返回 stdout。PowerShell 本身不可用时返回错误。
func psRun(script string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "powershell", "-NoProfile", "-NonInteractive", "-Command", script)
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("powershell 执行失败：%w", err)
	}
	return strings.TrimSpace(string(out)), nil
}

/*
enableDNSRedirect：启动本地 DNS 代理并把系统 DNS 指过来。

失败一律**不算致命**：加速照常工作，只是回到"按表下发，可能漏段"的旧行为。
DNS 是命门，宁可漏加速也不能因为代理起不来让用户上不了网。
*/
func enableDNSRedirect(c *Core, upstream []string) {
	dnsRedirectMu.Lock()
	defer dnsRedirectMu.Unlock()

	if dnsProxyRef != nil {
		return
	}
	if len(upstream) == 0 {
		log.Printf("[dns] 拿不到系统上游 DNS，跳过域名层（仅按路由表下发）")
		return
	}

	p, err := startDNSProxy(upstream, c.noteDomainResolved)
	if err != nil {
		log.Printf("[dns] 本地 DNS 代理启动失败，跳过域名层：%v", err)
		return
	}

	saved, err := pointSystemDNSLoopback()
	if err != nil {
		p.Stop()
		log.Printf("[dns] 改系统 DNS 失败，回退为按表下发：%v", err)
		return
	}
	dnsProxyRef = p
	dnsSavedRef = saved

	// 清掉解析缓存：不改的话，应用还会拿改之前的 IP 直连，域名层等于没生效
	if out, err := exec.Command("ipconfig", "/flushdns").CombinedOutput(); err != nil {
		log.Printf("[dns] 清解析缓存失败：%v（%s）", err, strings.TrimSpace(string(out)))
	}
	log.Printf("[dns] 系统 DNS 已指向 %s（改了 %d 块网卡），域名解析将先补路由再放行",
		dnsListenAddr, len(saved))
}

// disableDNSRedirect：恢复系统 DNS 并停代理（幂等）。
func disableDNSRedirect() {
	dnsRedirectMu.Lock()
	defer dnsRedirectMu.Unlock()

	if dnsSavedRef != nil {
		restoreSystemDNS(dnsSavedRef)
		dnsSavedRef = nil
	}
	if dnsProxyRef != nil {
		dnsProxyRef.Stop()
		dnsProxyRef = nil
	}
}

/*
recoverStaleDNS：上次 akd 被强杀后，系统 DNS 可能还指着 127.0.0.1。

判断条件只有一个：**当前没有任何进程在 127.0.0.1:53 上应答**。既然我们自己
还没起代理，那就一定是残留。这时复位为 DHCP 自动获取，然后让用户重开加速
（重开时会重新保存、重新指向）。

只在启动时调用一次，失败只记日志——绝不能让"修 DNS"把 akd 的启动卡住。
*/
func recoverStaleDNS() {
	rows, err := readSystemDNS()
	if err != nil || len(rows) == 0 {
		return
	}
	hit := 0
	for _, s := range rows {
		for _, ip := range s.Servers {
			if strings.HasPrefix(ip, "127.") {
				hit++
				break
			}
		}
	}
	if hit == 0 {
		return
	}
	/* 本机 53 端口有人在听，说明这可能是用户自己装的 DNS 服务（AdGuard、
	   Acrylic、dnsmasq for Windows…），不是我们的残留 —— 绝不能碰。 */
	if portListening("127.0.0.1:53") {
		log.Printf("[dns] 系统 DNS 指向本机且 53 端口有服务在听，按用户自有配置处理，不改动")
		return
	}
	log.Printf("[dns] 发现 %d 块网卡的 DNS 仍指向本机、且 53 端口无人应答（上次异常退出残留），复位为自动获取", hit)
	resetSystemDNS(rows)
}

// portListening：TCP 探测端口是否有服务在听（我们自己也监听 TCP 53）。
func portListening(addr string) bool {
	c, err := net.DialTimeout("tcp4", addr, 400*time.Millisecond)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

/* ---------------------------------------------------------- 系统 DNS 读写 */

// readSystemDNS：读「有默认网关」的网卡的 IPv4 DNS 配置（原始值，用于恢复）。
func readSystemDNS() ([]dnsIfaceSaved, error) {
	const script = `
$rows = @()
Get-NetIPConfiguration | Where-Object { $_.IPv4DefaultGateway -ne $null } | ForEach-Object {
  $a = $_.InterfaceAlias
  $srv = @(Get-DnsClientServerAddress -InterfaceAlias $a -AddressFamily IPv4 -ErrorAction SilentlyContinue |
           ForEach-Object { $_.ServerAddresses } | Where-Object { $_ })
  if ($a) { $rows += [pscustomobject]@{ alias = $a; servers = $srv } }
}
@($rows) | ConvertTo-Json -Compress -Depth 4`
	out, err := psRun(script)
	if err != nil {
		return nil, err
	}
	out = strings.TrimSpace(out)
	if out == "" || out == "[]" || out == "null" {
		return nil, nil
	}
	var rows []dnsIfaceSaved
	if err := json.Unmarshal([]byte(out), &rows); err == nil {
		return rows, nil
	}
	// PowerShell 5.1 对"单元素数组"输出的是对象而不是数组，必须兼容
	var one dnsIfaceSaved
	if err := json.Unmarshal([]byte(out), &one); err != nil {
		return nil, fmt.Errorf("解析 DNS 配置失败：%v（原始输出 %.120s）", err, out)
	}
	return []dnsIfaceSaved{one}, nil
}

// setIfaceDNS：把一块网卡的主 DNS 设为 ip。
//
// 用 netsh 而不是 Set-DnsClientServerAddress：2026-11-04 实测在提权会话里
// NetAdapter 模块整块不可用，DnsClient 模块也不保证——netsh 是独立的，
// 只要有管理员权限就一定在。
func setIfaceDNS(alias, ip string) error {
	out, err := exec.Command("netsh", "interface", "ipv4", "set", "dnsservers",
		"name="+alias, "static", ip, "primary").CombinedOutput()
	if err != nil {
		return fmt.Errorf("%v（%s）", err, strings.TrimSpace(string(out)))
	}
	return nil
}

/*
pointSystemDNSLoopback：只改「有默认网关」的网卡。

为什么不是全部网卡：Hyper-V / WSL / VPN 的虚拟网卡也出现在 DNS 列表里，把它们
指向本机代理没有任何意义（那些流量不走 TUN），白白增加出问题的面。

任何一块网卡设置失败就**整批回滚**：只改一半会出现"一半域名走代理、一半直连"，
比彻底不改更难查。
*/
func pointSystemDNSLoopback() ([]dnsIfaceSaved, error) {
	rows, err := readSystemDNS()
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, fmt.Errorf("没有取到任何网卡的 DNS 配置")
	}
	var failed []string
	for _, r := range rows {
		if err := setIfaceDNS(r.Alias, "127.0.0.1"); err != nil {
			failed = append(failed, r.Alias+"："+err.Error())
		}
	}
	if len(failed) > 0 {
		restoreSystemDNS(rows)
		return nil, fmt.Errorf("设置 DNS 失败（%s）", strings.Join(failed, "；"))
	}
	return rows, nil
}

// restoreSystemDNS：按原样恢复（原来是 DHCP 就回 DHCP，原来是静态就回静态列表）。
func restoreSystemDNS(saved []dnsIfaceSaved) {
	if len(saved) == 0 {
		return
	}
	failed := 0
	for _, s := range saved {
		var err error
		if len(s.Servers) == 0 {
			out, e := exec.Command("netsh", "interface", "ipv4", "set", "dnsservers",
				"name="+s.Alias, "source=dhcp").CombinedOutput()
			if e != nil {
				err = fmt.Errorf("%v（%s）", e, strings.TrimSpace(string(out)))
			}
		} else {
			err = setIfaceDNS(s.Alias, s.Servers[0])
			for i := 1; err == nil && i < len(s.Servers); i++ {
				if out, e := exec.Command("netsh", "interface", "ipv4", "add", "dnsservers",
					"name="+s.Alias, s.Servers[i], fmt.Sprintf("index=%d", i+1)).CombinedOutput(); e != nil {
					log.Printf("[dns] 追加备用 DNS %s -> %s 失败：%v（%s）",
						s.Alias, s.Servers[i], e, strings.TrimSpace(string(out)))
					break
				}
			}
		}
		if err != nil {
			failed++
			log.Printf("[dns] 恢复网卡 %s 的 DNS 失败：%v", s.Alias, err)
		}
	}
	exec.Command("ipconfig", "/flushdns").Run()
	if failed == 0 {
		log.Printf("[dns] 系统 DNS 已恢复（%d 块网卡）", len(saved))
	} else {
		log.Printf("[dns] 有 %d/%d 块网卡未能恢复（可运行 akd -clean，或手动改回自动获取）",
			failed, len(saved))
	}
}

// resetSystemDNS：复位为 DHCP 自动获取（只在清理残留时用）。
func resetSystemDNS(saved []dnsIfaceSaved) {
	for _, s := range saved {
		exec.Command("netsh", "interface", "ipv4", "set", "dnsservers",
			"name="+s.Alias, "source=dhcp").Run()
	}
	exec.Command("ipconfig", "/flushdns").Run()
}

// dnsRedirectStatus：给 /api/status 的 DNS 层结论。
func dnsRedirectStatus() map[string]any {
	dnsRedirectMu.Lock()
	on := dnsProxyRef != nil
	var q, a, f uint64
	if on {
		q, a, f = dnsProxyRef.queries.Load(), dnsProxyRef.answered.Load(), dnsProxyRef.failed.Load()
	}
	n := len(dnsSavedRef)
	dnsRedirectMu.Unlock()

	m := map[string]any{
		"redirect": on,
		"ifaces":   n,
		"queries":  q,
		"answered": a,
		"failed":   f,
	}
	m["learn"] = dnsLearnStatus()
	return m
}
