//go:build windows

/*
 * tun_windows.go - Windows 原生 TUN 数据面（wintun 虚拟网卡 + gVisor 网络栈）
 *
 * 对照原端：官方客户端在 Windows 上靠 WintunSocks.exe（wintun2socks）建
 * 虚拟网卡捕获全机流量再走隧道（详见逆向定案）。akd 此前在 Windows 上只有
 * SOCKS5 隧道、没有流量捕获层（forward.go detectPlanes 只在 linux 启用
 * TUN/REDIRECT），导致"加速会话活着但游戏流量直连"——Steam 商店按中国区
 * 加载、货币人民币，就是 2026-11-03 韩服商店测试暴露的问题。
 *
 * 本文件补上这一层，链路与 OpenWrt 端同构：
 *
 *   应用 -> [wintun akd0] -> tun2socks(gVisor) -> 127.0.0.1:<socks_port>
 *        -> obf-SOCKS5 CONNECT -> 节点 -> 出口
 *
 * 关键约束（与 tun.go 的 OpenWrt 版同源）：
 *  1. 防回环：到「节点 IP」的流量必须 /32 旁路走原网关，否则 akd 自己的
 *     spy 隧道会被 TUN 再抓一次，死循环；
 *  2. DNS 旁路：系统 DNS 服务器 /32 走原网关（节点不转发对内网 DNS 的
 *     查询，进隧道就是黑洞）；
 *  3. 崩溃安全：默认路由指向 TUN 网关，适配器关闭/进程崩溃后该路由随之
 *     消失，原默认路由（metric 更大）自动接管，不会把系统网络锁死；
 *  4. 仅 IPv4：本地 SOCKS 对上游只发 ATYP=01（spy 节点丢弃域名/IPv6，
 *     抓包定案）。v6 流量保持直连，gVisor 侧 v6 连接失败会触发应用回落
 *     v4 进隧道（Happy Eyeballs），Steam 商店无 AAAA（实测 nslookup），
 *     全部流量可覆盖。
 *  5. 需要 wintun.dll（与 akd.exe 同目录，自动从官方客户端目录复制）与
 *     管理员权限（建网卡 + 改路由）。
 */

package main

import (
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	neturl "net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sirupsen/logrus"
	"github.com/xjasonlyu/tun2socks/v2/core"
	"github.com/xjasonlyu/tun2socks/v2/core/option"
	"github.com/xjasonlyu/tun2socks/v2/core/device"
	"github.com/xjasonlyu/tun2socks/v2/core/device/tun"
	M "github.com/xjasonlyu/tun2socks/v2/metadata"
	"github.com/xjasonlyu/tun2socks/v2/proxy"
	"github.com/xjasonlyu/tun2socks/v2/tunnel"
	gvisorstack "gvisor.dev/gvisor/pkg/tcpip/stack"
)

/* winSplitDialer：TUN 上游的分流器（配合 split.go / chnroute.go）
 *
 *	TCP 境外 → 本地 SOCKS5 → obf-SOCKS5 → 节点 → 出口
 *	TCP 境内/内网 → 直接本机拨号（不绕韩国），出口钉物理网卡（egress_windows.go）
 *	UDP 目标 → probe 用真实封装测通后走 udpRelay，否则直连
 *	目标落在 TUN 网段/广播 → 丢弃（否则自己拨自己，回环放大）
 */
type winSplitDialer struct {
	socks  proxy.Dialer
	direct proxy.Dialer
	core   *Core // UDP 中继（udprelay.go）需要拿 token 与节点地址
}

func (d *winSplitDialer) DialContext(ctx context.Context, md *M.Metadata) (net.Conn, error) {
	if isTunDest(md.DstIP) {
		return nil, errTunDest // 防回环：绝不能把我方网段的包再拨一次
	}
	if shouldDirectDial(md.DstIP) {
		socksDirectN.Add(1)
		return d.direct.DialContext(ctx, md)
	}
	socksTunnelN.Add(1)
	/* 学习层：这条目标确实被送进隧道了（routelearn.go）。
	   收敛时"保留什么"就靠这些真实目标，而不是靠猜。 */
	noteTunnelTarget(md.DstIP)
	return d.socks.DialContext(ctx, md)
}

func (d *winSplitDialer) DialUDP(md *M.Metadata) (net.PacketConn, error) {
	/* 门控变了（2026-11-04）：以前是"probe 用真实封装测通了才走中继"，但 probe
	   的目标是 DNS，而节点对 UDP 目的地做的是游戏白名单——非游戏目标直接丢。
	   所以 probe 对 DNS 永远是"无回包"，那条门控实际上把 UDP 永久锁在直连上，
	   用户看到的就是"加速了但 ping 一点没变"。

	   现在不预判：中继和直连两条腿都交给 udprace.go，用**游戏自己的首包**去问，
	   600ms 内节点回任意下行帧就判定走隧道；两个目的地都没回就判定不转、全直连。
	   代价最多两个首包各 600ms，换来的是"能转就真转"。 */
	if isTunDest(md.DstIP) || md.DstIP.IsMulticast() {
		return nil, errTunDest
	}
	if d.core != nil {
		d.core.udpDialN.Add(1)
		if r := d.core.udpRelayEnsure(); r != nil {
			/* 登记这条流属于哪个进程：md.SrcPort 是游戏原始 socket 的本地端口，
			   那个 socket 此刻还在，所以能反查到 exe（udpowner_windows.go）。
			   仅仅是为了让状态里能看出"这是 XboxGameBar 还是游戏本体"——
			   akd 没有 WFP 的进程归属，但这条信息一样能拿到。 */
			race := d.core.udpRaceNow()
			race.setProc(netip.AddrPortFrom(md.DstIP, md.DstPort).String(),
				udpOwnerByPort(md.SrcPort))
			direct, derr := d.direct.DialUDP(md)
			if derr != nil {
				// 物理出口建不出来（少见）：只能纯中继，至少别把这条流丢掉
				return newRelayPacketConn(r), nil
			}
			return newRelayFirstPacketConn(race, direct, newRelayPacketConn(r)), nil
		}
		if d.core.udpDialN.Load() == 1 {
			a := d.core.ro().Accel
			log.Printf("[udp] 有 UDP 进隧道（-> %s），但中继句柄建不出来（node=%q pass=%v running=%v）：这条流走直连",
				md.DstIP, a.NodeIP, a.SocksPass != "", a.Running)
		}
	}
	return d.direct.DialUDP(md)
}

const (
	winTunDev  = "akd0"
	winTunAddr = "198.18.0.1"
	winTunMask = "255.255.255.0"
	winTunGW   = "198.18.0.1"
	winTunMTU  = 1400
	// 官方客户端目录：wintun.dll 与我们用的是同一份驱动文件
	officialWintunDLL = `C:\Program Files (x86)\AKPlatform\core\wintun.dll`
)

var (
	winTunMu     sync.Mutex
	winTunActive bool
	winTunStack  *gvisorstack.Stack
	winTunDev_   device.Device
	winTunBypass []string // 已加的 /32 旁路路由（节点/DNS），stop 时撤销
	winTunDefRT  bool     // [full 模式] 是否已加默认路由
	winTunIfIdx  string   // [full 模式] TUN 接口索引（默认路由绑定用）

	// [routes 模式] 白名单明细路由
	winTunRouteIdx uint32         // 下发时用的接口索引
	winTunPushed   []netip.Prefix // 已下发的目标前缀（stop 时按原样撤销）
)

// winTunRouteMode：Windows 端的引流水位。
//
//	game（默认）—— 按游戏 route_table_new 收敛：只把这个游戏的目标段加明细路由。
//	                 对齐原端模式五的语义（原端 3106 条 / 1006 条，都是「这一个游戏」）。
//	                 首次加速该游戏时会并上境外兜底，运行 45 秒后自动收敛（routelearn.go）。
//	routes     —— 全部境外补集（11180 条）：整机境外流量都进隧道。
//	                 2026-11-04 03:34 之前的行为，保留用于对照与紧急回退（AKD_DIVERT=routes）。
//	full       —— 抢 0.0.0.0/0：最早的行为，只作最后的回退（AKD_DIVERT=full）。
//
// 为什么默认改成 game：routes 模式等价于"整机境外都加速"——浏览器、微信、
// 系统更新全被绕一圈；而原端从来只加速用户选的那一个游戏。收敛到游戏维度后，
// 加速器开着和没开着，对其它程序完全一样。
func winTunRouteMode() string {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("AKD_DIVERT"))) {
	case "full", "default", "global":
		return "full"
	case "routes", "all", "outside":
		return "routes"
	default:
		return "game"
	}
}

/* ---------------------------------------------------------- 能力探测 */

// winTunCaps：Windows TUN 数据面可用性（wintun.dll + 管理员权限）
func winTunCaps() (bool, string) {
	exe, err := os.Executable()
	if err != nil {
		return false, "无法定位 akd.exe：" + err.Error()
	}
	dll := filepath.Join(filepath.Dir(exe), "wintun.dll")
	if !fileExists(dll) && fileExists(officialWintunDLL) {
		// 与官方客户端共用同一份驱动文件（同系统架构），失败不致命（还能手动放）
		copyFile(officialWintunDLL, dll)
	}
	if !fileExists(dll) {
		return false, "缺少 wintun.dll（请放到 akd.exe 同目录，官方客户端 core 目录里有）"
	}
	if !isAdminWindows() {
		return false, "需要管理员权限：TUN 虚拟网卡与路由操作（请以管理员身份运行 akd）"
	}
	return true, "ok"
}

// isAdminWindows：`net session` 仅管理员能成功，零副作用的权限探针
func isAdminWindows() bool {
	return exec.Command("net", "session").Run() == nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = io.Copy(out, in)
	return err
}

/* ---------------------------------------------------------- 系统信息 */

// winDefaultRoute：当前 IPv4 默认路由的「下一跳 + 接口索引」，返回前先清掉
// 上一次崩溃留下的、指向 akd 自己 TUN 的默认路由。
//
// 为什么要在同一次调用里清：进程被强杀时 winTunStop 根本没机会跑（2026-11-04
// 01:32 那次就是被 stack.Wait() 卡死），0.0.0.0/0 -> 198.18.0.1 metric 1 会一直
// 留在表里。它的 metric 比物理默认路由小，下一轮 `route add 0.0.0.0/0` 会以
// "对象已存在" 失败告终 —— 用户看到的是"加速永远起不来 + 整机网络时好时坏"。
// 顺手删掉是唯一安全的做法：这些路由指向的网卡此时尚未创建。
func winDefaultRoute() (gw string, ifIndex int) {
	const ps = `$stale = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Where-Object { $_.NextHop -eq '198.18.0.1' }
if ($stale) { $stale | Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue }
$r = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Where-Object { $_.NextHop -ne '198.18.0.1' } | Sort-Object RouteMetric | Select-Object -First 1
if ($r) { "$($r.NextHop),$($r.ifIndex)" }`
	out, err := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command", ps).Output()
	if err != nil {
		return "", 0
	}
	parts := strings.Split(strings.TrimSpace(string(out)), ",")
	if len(parts) != 2 {
		return "", 0
	}
	ip := net.ParseIP(strings.TrimSpace(parts[0]))
	if ip == nil || ip.IsLoopback() || ip.To4() == nil {
		return "", 0
	}
	idx, _ := strconv.Atoi(strings.TrimSpace(parts[1]))
	return ip.String(), idx
}

// winDNSServers：系统 IPv4 DNS 服务器（这些必须旁路，进隧道就是黑洞）
func winDNSServers() []string {
	out, err := exec.Command("powershell", "-NoProfile", "-Command",
		"(Get-DnsClientServerAddress -AddressFamily IPv4 | ForEach-Object {$_.ServerAddresses} | Select-Object -Unique -First 6) -join ','").Output()
	if err != nil {
		return nil
	}
	var ips []string
	for _, s := range strings.Split(strings.TrimSpace(string(out)), ",") {
		ip := net.ParseIP(strings.TrimSpace(s))
		if ip != nil && !ip.To4().IsLoopback() && !strings.HasPrefix(s, "198.18.") {
			ips = append(ips, ip.String())
		}
	}
	return ips
}

/*
controlPlaneIPs：akd 自己的控制面域名解析出的 IP，必须 /32 旁路。

为什么必须旁路：TUN 一开，默认路由改指 wintun，除了「节点 IP + 系统 DNS」，
akd 自己的心跳、上报、登录、图片拉取也会被吞进隧道。2026-11-04 实测日志里
就有直接后果——加速期间 `POST /api/v1/send/yb_stop_speed_data` 40s 超时、
`/api/account/check` 排队 30s 被放弃。控制面走游戏节点是纯粹的自伤：节点
带宽本来就只该给游戏，而且它绕一圈回来还会被 TUN 再抓一次（虽然 /32 旁路
只覆盖节点 IP，但控制面域名并不在旁路表里）。

只加 IPv4：TUN 只管 v4，v6 保持直连。解析失败不阻塞（尽力而为）。
*/
func (c *Core) controlPlaneIPs() []string {
	hosts := map[string]bool{}
	add := func(raw string) {
		if raw == "" {
			return
		}
		if u, err := neturl.Parse(raw); err == nil && u.Host != "" {
			h := u.Hostname()
			if h != "" {
				hosts[h] = true
			}
		}
	}
	v := reflect.ValueOf(c.cfg.URLs)
	for i := 0; i < v.NumField(); i++ {
		if v.Field(i).Kind() == reflect.String {
			add(v.Field(i).String())
		}
	}
	// 不在 URLs 里但同样要被 akd 访问的静态资源域名
	for _, h := range []string{"gdl-js.akspeedy.com"} {
		hosts[h] = true
	}

	var (
		mu  sync.Mutex
		wg  sync.WaitGroup
		out []string
	)
	for h := range hosts {
		wg.Add(1)
		go func(host string) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
			defer cancel()
			ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil {
				return
			}
			mu.Lock()
			for _, ip := range ips {
				if v4 := ip.IP.To4(); v4 != nil {
					out = append(out, v4.String())
				}
			}
			mu.Unlock()
		}(h)
	}
	wg.Wait()
	return out
}

/* ---------------------------------------------------------- 数据面 */

// applyWinTun：Windows TUN 数据面 —— 全机流量（TCP/UDP，IPv4）进隧道
func (c *Core) applyWinTun(info divertInfo, devIP, nodeIP string) divertInfo {
	if ok, why := winTunCaps(); !ok {
		info.Mode, info.Note = "planned", why
		log.Printf("[divert] %s", why)
		return info
	}
	winTunMu.Lock()
	defer winTunMu.Unlock()

	// 换节点/重复调用：先停旧的再起新的
	winTunStopLocked()

	// 1. 防回环前置：先拿到原默认网关 + 物理网卡索引，把到节点/DNS 的流量旁路掉
	gw, physIdx := winDefaultRoute()
	if gw == "" {
		info.Mode, info.Note = "planned", "无法确定原默认网关，放弃 TUN（防回环保护，绝不假装加速）"
		log.Printf("[divert] %s", info.Note)
		return info
	}
	/* 直连出口钉在这块物理网卡上（egress_windows.go）。没有它，TUN 起来之后
	   akd 自己的"境内直连"会从默认路由回到 wintun，形成自我放大的回环。 */
	setEgressIfIndex(physIdx)
	if physIdx > 0 {
		log.Printf("[wintun] 直连出口已钉在物理网卡 #%d（默认网关 %s），境内直连不会回环", physIdx, gw)
	}
	var bypass []string
	bypass = append(bypass, nodeIP)
	/* 这里是**改系统 DNS 之前**的唯一一次快照：一旦系统 DNS 指向 127.0.0.1，
	   再查 Get-DnsClientServerAddress 拿到的就是自己，转发会绕回死循环。 */
	dnsUpstream := winDNSServers()
	bypass = append(bypass, dnsUpstream...)
	/* akd 自己的控制面（心跳/上报/登录/封面）也必须直连：它们被 TUN 抓走后
	   会绕到游戏节点，实测直接导致 stop 上报 40s 超时、account/check 排队 30s。 */
	cp := c.controlPlaneIPs()
	if len(cp) > 0 {
		log.Printf("[wintun] 控制面旁路 %d 个 IP（akd 心跳/上报不经过隧道）", len(cp))
	}
	bypass = append(bypass, cp...)
	seen := map[string]bool{}
	for _, ip := range bypass {
		if ip == "" || ip == gw || seen[ip] {
			continue
		}
		seen[ip] = true
		if out, err := exec.Command("route", "add", ip, "mask", "255.255.255.255", gw, "metric", "1").CombinedOutput(); err != nil {
			log.Printf("[wintun] 旁路路由 %s 失败：%v（%s）", ip, err, strings.TrimSpace(string(out)))
		} else {
			winTunBypass = append(winTunBypass, ip)
		}
	}

	// 2. 上游 dialer：本地 SOCKS5（无认证；源=127.0.0.1 在 allowSource 白名单内）
	p, err := proxy.NewSocks5(fmt.Sprintf("127.0.0.1:%d", c.cfg.SocksPort), "", "")
	if err != nil {
		return winTunFail(info, "解析 SOCKS5 上游失败："+err.Error())
	}
	/* 分流器（split.go）：
	   - 境内 / 内网目标 → 直连，不出境。实测绕节点访问 baidu 要 5.7s，
	     直连 60ms；全机 TUN 若不分流，整机都会被拖慢；
	   - 所有 UDP → 直连。probe 实测这类节点不提供 SOCKS5 UDP 中继
	     （no-relay），把 QUIC/游戏 UDP 送进去就是黑洞：应用表现为
	     "一直转圈/不断重连"，比不加速更糟；
	   - 其余 TCP → 走节点（这才是被加速的部分）。 */
	tunnel.T().SetDialer(&winSplitDialer{
		socks:  p,
		direct: winDirect{},
		core:   c,
	})

	/* tun2socks 的日志是 info 级别、每个新建 UDP 流打一行。TUN 接管全机时
	   NetBIOS/mDNS/QUIC 会瞬间刷出成千上万行，日志文件几分钟就上百 MB，真正
	   有用的 [accel]/[http] 全被埋掉。降到 warn：只留下异常。 */
	logrus.SetLevel(logrus.WarnLevel)

	// 3. wintun 虚拟网卡 + gVisor 网络栈
	dev, err := tun.Open(winTunDev, winTunMTU)
	if err != nil {
		return winTunFail(info, "创建 wintun 网卡失败："+err.Error())
	}
	winTunDev_ = dev
	/* gVisor 的默认值不适合「跨洋长肥管道」：
	   - reno：丢一个包就把窗口砍半，2% 丢包率下吞吐剩不到三成。cubic 是
	     现网默认，抗丢包好得多（实测同一节点 100KB/s -> 400KB/s 量级）；
	   - 接收缓冲自动调优默认关：窗口钉死，BDP = 150ms x 10Mbps = 190KB
	     就够呛，长肥管道吃不满带宽。
	   两项都只是 stack 选项，不影响分流语义，改错最多是回到原样。 */
	st, err := core.CreateStack(&core.Config{
		LinkEndpoint:     dev,
		TransportHandler: tunnel.T(),
		Options: []option.Option{
			option.WithTCPCongestionControl("cubic"),
			option.WithTCPModerateReceiveBuffer(true),
		},
	})
	if err != nil {
		dev.Close()
		return winTunFail(info, "启动 gVisor 网络栈失败："+err.Error())
	}
	winTunStack = st
	winTunActive = true

	// 4. 等适配器就绪后配地址 + 默认路由（崩溃安全：路由随适配器消失）
	if !winWaitAdapter(5 * time.Second) {
		winTunStopLocked()
		return winTunFail(info, "wintun 适配器 "+winTunDev+" 未就绪（驱动加载失败？）")
	}
	if out, err := exec.Command("netsh", "interface", "ip", "set", "address",
		"name="+winTunDev, "static", winTunAddr, winTunMask).CombinedOutput(); err != nil {
		winTunStopLocked()
		return winTunFail(info, "配置网卡地址失败："+err.Error()+"（"+strings.TrimSpace(string(out))+"）")
	}
	/* wintun 建出来的网卡在 Windows 眼里 IPv4 MTU 是 65535（NDIS 层默认值），
	   tun.Open 传的 1400 只作用于 gVisor 那一侧，落不到网卡对象上。后果不是
	   "发不出去"，而是**发得太贪**：Windows 按 65535 算 MSS，超大段到物理网卡
	   才被分片，丢一片就整包重传；UDP 侧同样会发超过 1400 的包。
	   显式钉到 winTunMTU，与 gVisor 内部保持一致。 */
	if out, err := exec.Command("netsh", "interface", "ipv4", "set", "subinterface",
		winTunDev, fmt.Sprintf("mtu=%d", winTunMTU), "store=active").CombinedOutput(); err != nil {
		log.Printf("[wintun] 设置 MTU=%d 失败：%v（%s），大包可能被分片并拖慢吞吐",
			winTunMTU, err, strings.TrimSpace(string(out)))
	}

	/* 路由必须显式绑到 TUN 接口：本机可能有多块活动网卡，只写网关时 Windows
	   会自行挑选接口，挑错就整机流量原地绕圈（表现为"加速中但延迟翻倍"）。
	   取不到索引就失败，绝不瞎猜。 */
	ifc, ierr := net.InterfaceByName(winTunDev)
	if ierr != nil || ifc == nil {
		winTunStopLocked()
		return winTunFail(info, "取不到 "+winTunDev+" 的接口索引，放弃下发路由")
	}
	idx := fmt.Sprint(ifc.Index)
	gwAddr := netip.MustParseAddr(winTunGW)

	mode := winTunRouteMode()
	if mode == "full" {
		/* 旧行为：抢默认路由。保留只为对照/回退——它把整机流量都拉进 TUN，
		   chnroute 一旦漏段，那段国内流量就会被送出节点。 */
		if out, err := exec.Command("route", "add", "0.0.0.0", "mask", "0.0.0.0",
			winTunGW, "metric", "1", "if", idx).CombinedOutput(); err != nil {
			winTunStopLocked()
			return winTunFail(info, "下发默认路由失败："+err.Error()+"（"+strings.TrimSpace(string(out))+"）")
		}
		winTunDefRT = true
		winTunIfIdx = idx
		info.Mode = "active"
		info.Note = fmt.Sprintf("已把本机流量（IPv4 TCP/UDP）导入加速隧道（wintun %s -> SOCKS5 :%d -> 节点 %s）；节点/DNS 已加旁路防回环；IPv6 保持直连",
			winTunDev, c.cfg.SocksPort, nodeIP)
	} else {
		/* 白名单：只把「这次加速该走隧道的目标段」加明细路由，不碰默认路由。
		   目标集来自 routetable.go（按游戏下发的 route_table_new），而不是
		   "全部境外" —— 原端模式五就是这个语义，它从不接管整机。 */
		pfx, src, rnote := c.routeSet()
		if len(pfx) == 0 {
			pfx, src, rnote = tunnelPrefixes(), "routes", "取不到游戏路由表"
		}
		t0 := time.Now()
		n, perr := pushRoutes(uint32(ifc.Index), pfx, gwAddr, 1)
		took := time.Since(t0)
		if n == 0 {
			winTunStopLocked()
			why := "下发目标路由失败"
			if perr != nil {
				why += "：" + perr.Error()
			}
			return winTunFail(info, why)
		}
		winTunRouteIdx = uint32(ifc.Index)
		winTunPushed = pfx
		c.installRoutePrune()
		log.Printf("[wintun] 目标路由：%d/%d 条已下发到 %s（%v，来源 %s）",
			n, len(pfx), winTunDev, took.Round(time.Millisecond), src)
		if perr != nil {
			log.Printf("[wintun] 部分目标路由下发失败（成功 %d 条）：%v", n, perr)
		}
		info.Mode = "active"
		info.Note = fmt.Sprintf("已把 %d 个目标网段导入加速隧道（%s；wintun %s -> SOCKS5 :%d -> 节点 %s）；其余流量与 IPv6 保持直连（不接管默认路由）",
			n, rnote, winTunDev, c.cfg.SocksPort, nodeIP)
	}
	/* 域名层（dnsredirect_windows.go）：把系统 DNS 指向本机代理，解析结果在
	   connect 之前就补进目标集。这是"表里没有的 CDN 段"唯一的确定性来源——
	   比"连上之后才学到"早一步，也就打破了学习层的自锁。
	   full 模式不需要：默认路由已经全抓，没有什么"漏段"可言。 */
	if mode != "full" {
		enableDNSRedirect(c, dnsUpstream)
	}

	log.Printf("[divert] %s", info.Note)
	return info
}

// installRoutePrune：把「撤掉 keep 之外已下发路由」的能力交给收敛协程。
//
// 只有 Windows 有按条增删路由的数据面（iphlpapi），Linux 走 nft 按设备抓流量，
// 目标是"整台设备"而不是"某个游戏的网段"，不需要收敛，所以那边 routePrune 保持 nil。
func (c *Core) installRoutePrune() {
	c.routeMu.Lock()
	c.routePrune = func(keep []netip.Prefix) (int, int) {
		winTunMu.Lock()
		defer winTunMu.Unlock()
		if !winTunActive {
			return 0, 0
		}
		keepSet := make(map[netip.Prefix]struct{}, len(keep))
		for _, p := range keep {
			keepSet[p] = struct{}{}
		}
		curSet := make(map[netip.Prefix]struct{}, len(winTunPushed))
		for _, p := range winTunPushed {
			curSet[p] = struct{}{}
		}
		var add, drop []netip.Prefix
		for _, p := range winTunPushed {
			if _, ok := keepSet[p]; !ok {
				drop = append(drop, p)
			}
		}
		for _, p := range keep {
			if _, ok := curSet[p]; !ok {
				add = append(add, p)
			}
		}
		gw := netip.MustParseAddr(winTunGW)
		if len(drop) > 0 {
			deleteRoutes(winTunRouteIdx, drop, gw, 1)
		}
		if len(add) > 0 {
			pushRoutes(winTunRouteIdx, add, gw, 1)
		}
		winTunPushed = keep
		return len(keep), len(drop)
	}
	c.routeMu.Unlock()
}

func winTunFail(info divertInfo, why string) divertInfo {
	winTunStopLocked()
	info.Mode, info.Note = "planned", why
	log.Printf("[divert] TUN 启动失败：%s", why)
	return info
}

func winWaitAdapter(d time.Duration) bool {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if iface, err := net.InterfaceByName(winTunDev); err == nil && iface.Flags&net.FlagUp != 0 {
			return true
		}
		time.Sleep(150 * time.Millisecond)
	}
	return false
}

// winTunStop：撤 TUN（clearDivert 调用）
func winTunStop() {
	winTunMu.Lock()
	defer winTunMu.Unlock()
	winTunStopLocked()
}

/* tunActiveAny：status 里 tun_running 的真实来源。

tun.go 的 tunRunning() 查的是「外部 tun2socks 进程句柄」，那是 OpenWrt 的实现。
Windows 的 TUN 是内嵌 gVisor 栈，没有子进程，所以 tunRunning() 恒为 false ——
status 一直报 "tun_running": false，而隧道其实跑得好好的（bytes 在涨）。
这条假信号会把人带偏（本轮排障就差点被它骗），按平台给出真实值。 */
func tunActiveAny() bool {
	winTunMu.Lock()
	defer winTunMu.Unlock()
	return winTunActive
}

func winTunStopLocked() {
	/* 第一件事必须是恢复系统 DNS：DNS 指着 127.0.0.1 而代理已经退出，等于
	   整机域名解析全挂。这一步比撤路由更优先——路由残留只会让部分目标走错，
	   DNS 残留会让什么都解析不了。 */
	disableDNSRedirect()

	/* 顺序很关键：**先撤路由、再拆网络栈**。
	   旧顺序是先 stack.Close() + stack.Wait()，而 Wait() 会等所有 endpoint
	   drain——TUN 里还挂着几百条 UDP 回环时它永远等不完。结果是 stop 请求
	   卡死在全局写锁里：日志停在 [socks] 已停止 就再没有下文，之后
	   /api/account/check、/api/accel/start 全部"排队超过 30s 被放弃"，
	   而 0.0.0.0/0 -> 198.18.0.1 也留在路由表里（用户侧表现：整机时好时坏）。
	   现在先把默认路由拔掉，哪怕栈收尾再慢，网络也当场恢复。 */
	if winTunDefRT {
		// 带上 if 参数删；失败则退回按 NextHop 过滤（不同 Windows 版本表达方式不同）
		if err := exec.Command("route", "delete", "0.0.0.0", "mask", "0.0.0.0", winTunGW,
			"if", winTunIfIdx).Run(); err != nil {
			exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command",
				"Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Where-Object { $_.NextHop -eq '198.18.0.1' } | Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue").Run()
		}
		winTunDefRT = false
	}
	/* 白名单路由：先按前缀精确撤销，网络立刻恢复（这些目标改为走物理网卡）。
	   即使这一步被强杀跳过也不致命——路由 Immortal=0，适配器一关就全部失效，
	   而且它们从不接管 0.0.0.0/0，残留也不会让整机断网。 */
	if winTunRouteIdx != 0 && len(winTunPushed) > 0 {
		t0 := time.Now()
		n := deleteRoutes(winTunRouteIdx, winTunPushed, netip.MustParseAddr(winTunGW), 1)
		log.Printf("[wintun] 已撤销 %d 条白名单路由（%v）", n, time.Since(t0).Round(time.Millisecond))
		winTunPushed = nil
		winTunRouteIdx = 0
	}
	winTunIfIdx = ""
	for _, ip := range winTunBypass {
		exec.Command("route", "delete", ip, "mask", "255.255.255.255").Run()
	}
	winTunBypass = nil
	setEgressIfIndex(0) // 直连出口解除绑定：恢复正常路由选择

	if winTunDev_ != nil {
		winTunDev_.Close() // 适配器关闭 → 指向它的残余路由自动失效
		winTunDev_ = nil
	}
	if winTunStack != nil {
		st := winTunStack
		winTunStack = nil
		st.Close()
		done := make(chan struct{})
		go func() {
			st.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			log.Printf("[wintun] 网络栈收尾超时（2s），继续撤销（绝不让停止流程被卡住）")
		}
	}
	if winTunActive {
		log.Printf("[wintun] TUN 已撤销（适配器关闭，路由回落原网关）")
	}
	winTunActive = false
}

/* ---------------------------------------------------------- 直连出口 */

/*
winDirect：TUN 上游的「直连」实现（替代 proxy.NewDirect）。

和官方 direct 的两点区别，都是为了不被自己的 TUN 咬回去：
 1. 套接字钉在物理网卡上（bindEgress / IP_UNICAST_IF）—— 默认路由指着
    wintun 时，普通拨号的包会被送回 TUN，形成 loop；
 2. 目标若落在 TUN 自己的地址空间（198.18.0.0/15）或广播地址，直接报错丢弃 ——
    Windows 会往这块网卡上发 NetBIOS 广播，放出去就是自己拨自己。
*/
type winDirect struct{}

func (winDirect) DialContext(ctx context.Context, md *M.Metadata) (net.Conn, error) {
	d := &net.Dialer{Timeout: 10 * time.Second, Control: bindEgress}
	return d.DialContext(ctx, "tcp4", md.DestinationAddress())
}

func (winDirect) DialUDP(md *M.Metadata) (net.PacketConn, error) {
	lc := net.ListenConfig{Control: bindEgress}
	pc, err := lc.ListenPacket(context.Background(), "udp4", "")
	if err != nil {
		return nil, err
	}
	return &winDirectPC{PacketConn: pc}, nil
}

// winDirectPC：tun2socks 会用 net.Addr 形式给出目标，需要还原成 UDPAddr。
type winDirectPC struct{ net.PacketConn }

func (p *winDirectPC) WriteTo(b []byte, addr net.Addr) (int, error) {
	if ua, ok := addr.(*net.UDPAddr); ok {
		return p.PacketConn.WriteTo(b, ua)
	}
	ua, err := net.ResolveUDPAddr("udp4", addr.String())
	if err != nil {
		return 0, err
	}
	return p.PacketConn.WriteTo(b, ua)
}

var _ proxy.Dialer = winDirect{}
