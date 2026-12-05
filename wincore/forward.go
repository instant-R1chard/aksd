/*
 * forward.go - 特征流量导流：按设备生成 nftables 规则（策略路由到本地 SOCKS/TUN）。
 * 数据源：AK server_to_node 响应的 special_host 字段（"域名=IP" 逗号分隔）与
 * 学习到的特征域名。
 *
 * 注意：本文件是跨平台共享代码，不做平台判断。规则能不能执行由
 * nftSupported()（shell_linux.go / shell_other.go）回答，
 * 具体走哪条数据面由 divert.go 的后端列表决定。
 */
package main

import (
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"strings"
	"time"
)

// localIPv4：本机首个非回环、非虚拟网卡的 IPv4（仅用于状态展示，取不到返回 ""）
func localIPv4() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		if strings.HasPrefix(ifc.Name, "akd") || strings.Contains(strings.ToLower(ifc.Name), "wintun") {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok {
				if v4 := ipn.IP.To4(); v4 != nil && !v4.IsLoopback() && !v4.IsLinkLocalUnicast() {
					return v4.String()
				}
			}
		}
	}
	return ""
}

// parseSpecialHost：解析 special_host 字段（"a.com=1.2.3.4,b.com=5.6.7.8" 或单条）
func parseSpecialHost(s string) map[string]string {
	out := map[string]string{}
	for _, pair := range strings.Split(s, ",") {
		pair = strings.TrimSpace(pair)
		if pair == "" {
			continue
		}
		kv := strings.SplitN(pair, "=", 2)
		if len(kv) == 2 && strings.TrimSpace(kv[0]) != "" && strings.TrimSpace(kv[1]) != "" {
			out[strings.TrimSpace(kv[0])] = strings.TrimSpace(kv[1])
		} else if len(kv) == 1 && kv[0] != "" {
			out[strings.TrimSpace(kv[0])] = "" // 仅域名（待 DNS 学习补 IP）
		}
	}
	return out
}

// nftDeviceSet：单设备的 nft set 名（IP 规范化）
func nftDeviceSet(ip string) string {
	r := strings.NewReplacer(".", "_", ":", "_")
	return "akd_" + r.Replace(ip)
}

// buildNftCommands：为一批设备生成导流规则命令
// targets：目标域名/IP 列表（特征流量）；socksRedirectPort：本地 REDIRECT 端口（SOCKS 需 REDSOCKS/tun2socks 中转，
// 这里生成的是"标记+策略路由"骨架，实际转发面由 tun2socks 承接）
func buildNftCommands(deviceIPs []string, targets []string) []string {
	var cmds []string
	cmds = append(cmds,
		"nft add table inet akd",
		"nft add set inet akd game_targets { type ipv4_addr; flags interval; }",
	)
	for _, t := range targets {
		if strings.Contains(t, "/") || netIsIP(t) {
			cmds = append(cmds, fmt.Sprintf("nft add element inet akd game_targets { %s }", t))
		} else {
			// 域名：由 dnsmasq/ipset 联动或学习端解析后补入（此处生成注释性占位）
			cmds = append(cmds, fmt.Sprintf("# domain %s —— 待学习端解析后以 IP 写入", t))
		}
	}
	for _, dev := range deviceIPs {
		set := nftDeviceSet(dev)
		cmds = append(cmds,
			fmt.Sprintf("nft add set inet akd %s { type ipv4_addr; }", set),
			fmt.Sprintf("nft add element inet akd %s { %s }", set, dev),
			fmt.Sprintf("nft add rule inet akd prerouting iifname \"br-lan\" ip saddr @%s ip daddr @game_targets meta mark set 0x1 accept", set),
		)
	}
	cmds = append(cmds,
		// 策略路由：标记 0x1 的流量走本地 tun2socks 表（ip rule 已由 init 脚本建立）
		"# ip rule add fwmark 0x1 table 100 && ip route add local 0.0.0.0/0 dev tun0 table 100",
	)
	return cmds
}

// netIsIP：是否为合法 IPv4/IPv6 字面量
func netIsIP(s string) bool {
	return strings.Contains(s, ".") && !strings.ContainsAny(s, "abcdefghijklmnopqrstuvwxyz") ||
		strings.Contains(s, ":")
}

// forwardPlanAPI：/api/forward/plan 处理
// body: { device_ips: [...], special_hosts: ["a.com=1.2.3.4", ...], execute?: bool }
func forwardPlanAPI(body map[string]any) map[string]any {
	devs := toStringSlice(body["device_ips"])
	if len(devs) == 0 {
		return map[string]any{"ok": false, "message": "请至少选择一台设备"}
	}
	var targets []string
	for _, sh := range toStringSlice(body["special_hosts"]) {
		m := parseSpecialHost(sh)
		for host, ip := range m {
			if ip != "" {
				targets = append(targets, ip)
			}
			targets = append(targets, host)
		}
	}
	if len(targets) == 0 {
		return map[string]any{"ok": false, "message": "缺少特征流量目标（special_host/学习域名）"}
	}
	cmds := buildNftCommands(devs, targets)

	mode := "dry-run"
	if body["execute"] == true {
		if !nftSupported() {
			mode = "dry-run (当前环境没有 nft)"
		} else {
			mode = "executed"
			for _, c := range cmds {
				if strings.HasPrefix(c, "#") {
					continue
				}
				if out, err := exec.Command("/bin/sh", "-c", c).CombinedOutput(); err != nil {
					mode = fmt.Sprintf("executed (在「%s」处失败: %s)", c, strings.TrimSpace(string(out)))
					break
				}
			}
		}
	}
	return map[string]any{
		"ok":       true,
		"mode":     mode,
		"devices":  devs,
		"targets":  targets,
		"commands": cmds,
	}
}

// toStringSlice：宽松取 []string
func toStringSlice(v any) []string {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(arr))
	for _, x := range arr {
		if s, ok2 := x.(string); ok2 && s != "" {
			out = append(out, s)
		}
	}
	return out
}

/* ================================================================
 * 数据面：把「这台设备」的流量送进加速隧道
 *
 * Windows 端靠 process_name 认游戏进程；OpenWrt 只看得到源设备，
 * 所以加速建立后要把这台设备整机的流量导进本地 SOCKS5：
 *
 *   A. TUN（默认）—— nft 打标 -> 策略路由进 tun0 -> tun2socks -> SOCKS5
 *      TCP / UDP / ICMP 全覆盖。主机联机对战是 UDP 为主，必须走这条。
 *
 *   B. REDIRECT（降级）—— nft REDIRECT -> redsocks -> SOCKS5
 *      只有 TCP。TUN 不可用（缺 kmod-tun / 缺 tun2socks）时回落，
 *      并如实告诉界面「UDP 不会被加速」，绝不假装生效。
 *
 * 两条路都不具备时只生成计划（mode=planned）。
 * ================================================================ */

// divertInfo：一次导流下发的结果
type divertInfo struct {
	Mode     string   `json:"mode"`  // active / planned / off
	Plane    string   `json:"plane"` // tun / redirect（planned 时说明本应走哪条）
	Note     string   `json:"note"`
	DeviceIP string   `json:"device_ip"`
	Socks    int      `json:"socks_port"`
	Proxy    int      `json:"proxy_port"`
	Commands []string `json:"commands,omitempty"`
}

// divertPort：redsocks 监听端口（SOCKS 端口 +1，避开冲突）
func (c *Core) divertPort() int {
	if c.cfg.SocksPort > 0 {
		return c.cfg.SocksPort + 1
	}
	return 12345
}

/* 数据面能力探测与选择已迁到 divert.go / divert_<平台>.go：
 * 这里只保留跨平台的小工具，避免平台差异再渗回共享代码。 */

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func hasBinary(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

// setDivert：写回导流结论（只锁极短时间，status 轮询不会被下发动作卡住）
func (c *Core) setDivert(info divertInfo) {
	c.divertMu.Lock()
	c.divertMode, c.divertNote, c.divertPlane = info.Mode, info.Note, info.Plane
	c.divertDevIP = info.DeviceIP
	c.divertMu.Unlock()
}

/* watchDivert：设备换了 IP（DHCP 续约、重连、睡眠唤醒）后重新下发规则。
 *
 * 绑 MAC 的意义就在于"换 IP 也跟得上"，但 nft 规则里写死的是具体 IP，
 * 所以必须有人把它同步过去，否则加速会在半夜悄悄失效——而且界面上
 * 还显示"加速中"，最难查的那种故障。 */
func (c *Core) watchDivert() {
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	for range t.C {
		a := c.ro().Accel // 快照读取，绝不等锁（这里每 15s 跑一次，不能挡业务）
		if !a.Running || a.DeviceMAC == "" || a.NodeIP == "" {
			continue
		}
		ip := deviceTargetIP(a)
		if ip == "" {
			continue
		}
		c.divertMu.Lock()
		applied := c.divertDevIP
		c.divertMu.Unlock()
		/* applied == "" 表示本次加速**还没下发过**（accelStart 正在探测节点、
		   还在拿路由表的阶段）。这时抢跑会先建一次 TUN，紧接着 accelStart
		   自己再下发一次 —— 两次 Apply 串行执行，第一次的成果被第二次整个拆掉
		   （winTunStopLocked 会恢复 DNS、撤掉全部路由）。
		   2026-11-04 04:38 实测：04:38:45 刚把 47 条路由和 DNS 代理起好，
		   04:38:49 就被拆了重建，日志里 "[dns] 系统 DNS 已恢复" 紧跟在
		   "[dns] 系统 DNS 已指向" 后面 4 秒，DNS 层的查询计数也因此归零。
		   这个协程的职责是"已经下发之后 IP 变了"，不是首次下发。 */
		if applied == "" {
			continue
		}
		if applied == ip {
			continue
		}
		log.Printf("[divert] 设备 IP 已变化 %q -> %s，重新下发导流", applied, ip)
		c.applyDivert(ip, a.NodeIP)
	}
}

// applyDivert：按当前加速绑定的设备下发导流（尽力而为，结论如实写回 Core）
func (c *Core) applyDivert(devIP string, nodeIP string) divertInfo {
	c.divertOpMu.Lock()
	defer c.divertOpMu.Unlock()

	info := divertInfo{DeviceIP: devIP, Socks: c.cfg.SocksPort, Proxy: c.divertPort()}
	if devIP == "" && plat.LocalOnly {
		/* 单机形态（Windows）：加速对象就是这台机器，不依赖局域网设备绑定。
		   设备页那套 ARP 解析属于旁路由形态，绑了 MAC 也在此忽略。 */
		info.DeviceIP = localIPv4()
		if mac := c.ro().Accel.DeviceMAC; mac != "" {
			log.Printf("[divert] 单机形态：忽略已绑定设备 %s（只接管本机流量）", mac)
		}
	}
	if devIP == "" && !plat.LocalOnly {
		/* 绑了设备但解析不到它的 IP（主机没开机 / 不在 ARP 表）：这不是"正常"，
		   更不能当成"不限制来源"——那等于同网段谁都能蹭隧道。如实报计划态。 */
		if mac := c.ro().Accel.DeviceMAC; mac != "" {
			info.Mode = "planned"
			info.Note = "已绑定设备 " + mac + "，但解析不到它当前的 IP（主机可能未开机或不在 ARP 表），导流暂未下发"
			c.setDivert(info)
			log.Printf("[divert] %s", info.Note)
			return info
		}
		info.Mode = "off"
		info.Note = "未指定加速设备，隧道不限制来源（建议在设备页选定一台主机）"
		c.setDivert(info)
		return info
	}

	plane, notice := c.pickPlane()
	info.Plane = plane
	b := findBackend(plane)
	if b == nil {
		info.Mode, info.Note = "planned", notice
		log.Printf("[divert] 仅生成计划：%s", notice)
		c.setDivert(info)
		return info
	}
	out := b.Apply(c, info, devIP, nodeIP)
	if out.Mode == "active" && notice != "" && notice != "ok" {
		out.Note = joinNote(out.Note, notice)
	}
	c.setDivert(out)
	return out
}

// clearDivert：停止加速时撤销导流。
// 遍历当前平台的全部后端而不是只清"上次用的那条" —— 换节点、切配置、
// 上一个版本残留的规则都要能收干净，所以 Clear 必须是幂等的。
func (c *Core) clearDivert() {
	c.divertOpMu.Lock()
	defer c.divertOpMu.Unlock()

	c.setDivert(divertInfo{Mode: "off", Note: ""})
	for _, b := range platformDiverts() {
		b.Clear(c)
	}
}

// divertStatus：给 /api/status 的导流结论
func (c *Core) divertStatus() (string, string, string) {
	c.divertMu.Lock()
	defer c.divertMu.Unlock()
	return c.divertMode, c.divertNote, c.divertPlane
}
