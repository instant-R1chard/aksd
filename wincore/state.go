/*
 * state.go - 运行状态（设备标识 / 会话 / 加速状态）与持久化
 *
 * state.json 格式与 debug/debug_server.js 兼容，登录会话字段与
 * C 版 akd 的 session.c 一致。
 */
package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type Session struct {
	Account     string `json:"account"`
	Token       string `json:"token"`
	LastToken   string `json:"last_token,omitempty"` // 最近一次登录凭据备份（会话被 403 清空后 bind 实验仍可用）
	UID         string `json:"uid"`
	UserID      string `json:"user_id"`
	Nick        string `json:"nick"`
	VipExpire   string `json:"vip_expire"`
	LeftMinute  int64  `json:"left_minute"`
	TotalMinute int64  `json:"total_minute"`
	UserType    int64  `json:"user_type"`
	Timing      bool   `json:"timing"`
	HeadImage   string `json:"head_image"`
}

type Accel struct {
	Running   bool   `json:"running"`
	GameID    int64  `json:"game_id"`
	AreaID    int64  `json:"area_id"`
	NodeID    int64  `json:"node_id"`
	GameName  string `json:"game_name"`
	AreaName  string `json:"area_name"`
	NodeName  string `json:"node_name"`
	NodeIP    string `json:"node_ip"`
	TCPPort   int64  `json:"tcp_port"`
	Line      string `json:"line"`
	StartedAt int64  `json:"started_at"`
	// verify 的 appType：2=模拟器/主机端（抓包定案默认），1=PC 端（Steam 等
	// 客户端游戏）。传错服务端报「暂无权限」。0 表示未指定（按 2 处理）。
	AppType int64 `json:"app_type,omitempty"`
	// 本次加速服务的「目标设备」（OpenWrt 上按源设备识别流量，替代 Windows 端的进程名识别）
	DeviceKey  string `json:"device_key,omitempty"`
	DeviceIP   string `json:"device_ip,omitempty"`
	DeviceMAC  string `json:"device_mac,omitempty"`
	DeviceName string `json:"device_name,omitempty"`
	DeviceKind string `json:"device_kind,omitempty"`
	// verify 返回的节点 SOCKS 账号密码（仅内存，不落盘；停止加速即清除）
	SocksUser string `json:"-"`
	SocksPass string `json:"-"`
	// 启动预热建连的结果（对齐原端 [socks5 master connect]）：
	// 加速一启动就向节点握手一次，把"账密有效 / 端口可达 / 协议兼容"
	// 三件事在玩家进游戏之前确认掉。WarmErr 非空即节点当前连不上。
	WarmMS  int64  `json:"warm_ms,omitempty"`
	WarmErr string `json:"warm_err,omitempty"`
	WarmAt  int64  `json:"warm_at,omitempty"`
}

// DeviceMark：用户对内网设备的手动标记（落盘，重启后仍然有效）。
// key 与 devices.go 的 deviceKey 一致：优先 MAC，无 MAC 时 ip:xxx。
type DeviceMark struct {
	Name      string `json:"name,omitempty"`
	Kind      string `json:"kind,omitempty"` // ps / xbox / switch / pc / phone / tv / router / other
	UpdatedAt int64  `json:"updated_at,omitempty"`
}

type State struct {
	GUID      string  `json:"guid"`
	MachineID string  `json:"machineId"`
	Session   Session `json:"session"`
	Accel     Accel   `json:"accel"`
	// 设备标记：MAC(或 ip:x) -> 名称/类型
	Devices map[string]DeviceMark `json:"devices,omitempty"`
	// 加速统计（按游戏维度，详情页头部展示：最近加速时间 / 累计加速时长）
	GameStats map[string]*GameStat `json:"game_stats,omitempty"`
}

// GameStat：单游戏的加速统计
type GameStat struct {
	LastAccelAt   int64 `json:"last_accel_at"`
	TotalAccelSec int64 `json:"total_accel_sec"`
}

// gameStat：取（或建）指定游戏的统计条目
func (s *State) gameStat(gameID int64) *GameStat {
	if s.GameStats == nil {
		s.GameStats = map[string]*GameStat{}
	}
	k := strconv.FormatInt(gameID, 10)
	g, ok := s.GameStats[k]
	if !ok {
		g = &GameStat{}
		s.GameStats[k] = g
	}
	return g
}

type Core struct {
	cfg     Config
	state   State
	dataDir string
	port    int

	/* 状态并发模型（对齐原端：资源加载 / 界面刷新完全不碰加速状态机）

	   opSem —— 只串行化「会修改状态的操作」（登录、加速启停、改配置、设备标记）。
	            读接口一个都不走这把锁，所以任何一次慢操作（verify 十几秒、节点
	            握手超时）都不可能把界面卡住，更不会出现"一个接口卡死、整站报
	            服务繁忙"。用 channel 当信号量而不是 sync.Mutex，是因为要能"试
	            一下拿不到就走"（快照刷新）和"等一会儿拿不到就报错"（写操作）。

	   snap —— 状态的只读快照。读接口只做一次 atomic 加载，永不阻塞、永不失败。
	           由 refreshSnapLoop 每 250ms 刷一次，每个写操作结束时也会立刻刷。

	   为什么必须这么改：旧代码是"全局 RWMutex + 写操作里等 goroutine 退出"，
	   而 goroutine 反过来要抢同一把写锁 —— accelStop → socksStop → wg.Wait()
	   等隧道 goroutine，隧道 goroutine 在 accelAllowIP 里等这把写锁，闭环，
	   一点"停止加速"整个 API 就永久瘫痪。 */
	opSem chan struct{}
	snap  atomic.Pointer[State]

	// 数据面句柄：独立锁，绝不与 opSem 嵌套。
	// 拿 opSem 的线程可以调 closeAll，但绝不能在 opSem 里等数据面 goroutine 的 wg。
	socksMu sync.Mutex
	relayMu sync.Mutex

	// 本地 SOCKS5 隧道（运行期，不持久化）
	socks     *socksServer
	bytesUp   int64 // atomic
	bytesDown int64 // atomic

	// UDP 数据面（a5 5a 外层 + 原样透传，udprelay.go；随加速启停/换节点重建）
	udprelay *udpRelay
	/* UDP 走法判定（udprace.go）：节点对非游戏目标的 UDP 直接丢，probe 用 DNS
	   永远测不出来，所以改成"拿游戏自己的首包去问"。这里存本次加速的判定态。 */
	udprace *udpRace
	/* udpDialN：tun2socks 向我们要过多少次 UDP 出口。
	   它是"游戏的 UDP 到底进没进隧道"的唯一硬指标：
	     dials=0                  → 一条 UDP 都没进 TUN（游戏没发 / 目标不在路由表）
	     dials>0 且 udprace=nil   → 进了 TUN，但中继句柄没建出来（token/节点缺失）
	   两种情况处理方向完全不同，所以必须分开看。 */
	udpDialN atomic.Int64

	defaultCacheAt   int64
	defaultCacheRoot map[string]any
	defaultMu        sync.Mutex // 默认列表缓存的读写锁（GET 走 RLock，不能靠 c.mu 保护）

	ipMu          sync.Mutex // publicIP 缓存专用锁（route 持有 mu 期间会调 publicIP，不可共用）
	publicIPCache string

	// 账户会话状态（多端互踢 / 登录失效检测，仅内存）
	sessMu    sync.Mutex
	sessState string // "" 未检测 / "ok" / "kicked" / "invalid"
	sessMsg   string

	// 导流下发结果（透明代理规则；仅内存，重启后由 resumeAccel 重新下发）
	divertOpMu  sync.Mutex // 串行化下发动作（nft/进程操作耗时，不能挡住 status 读取）
	divertMu    sync.Mutex
	divertMode  string // "" 未下发 / "active" 已生效 / "planned" 仅生成计划 / "off" 已撤销
	divertNote  string // 人话说明（缺少什么工具 / 失败在哪一步）
	divertPlane string // "tun"（TCP+UDP）/ "redirect"（仅 TCP）
	divertDevIP string // 规则里实际用的设备 IP（用于发现 DHCP 换 IP 后重新下发）

	// 节点 UDP 能力实测结论（内存；换节点/停止加速即清空）
	// 只有 confirmed=true 才允许走 TUN —— 没有 UDP 中继还硬走 TUN，
	// 等于把主机对战流量倒进黑洞，比不加速更糟。
	udpMu      sync.Mutex
	udpOK      bool
	udpVerdict string
	udpNote    string
	udpNode    string
	udpAt      time.Time

	/* 本次加速的「目标集」（Windows 白名单路由的数据源，见 routetable.go）
	   routeCur  —— 已经/即将下发的目标前缀；收敛后会被替换成更小的集合
	   routeSrc  —— "game"（按游戏表）/ "game+widen"（首次带兜底）/ ""
	   routeNote —— 给人看的来源说明
	   routePrune —— 平台注入的「撤掉 keep 之外已下发路由」动作（Linux 为 nil） */
	routeMu    sync.Mutex
	routeCur   []netip.Prefix
	routeSrc   string
	routeNote  string
	routePrune func(keep []netip.Prefix) (kept, dropped int)
	/* routeApplyMu —— 串行化"改目标集并下发"这个动作本身。
	   两个来源会同时想改：收敛协程（30s 一次整体替换）和 DNS 层（每解析
	   一个新 CDN 就增量并进去）。交错执行会让 winTunPushed 与 routeCur 对
	   不上，表现为路由每隔半分钟抖一次、偶尔丢掉刚学到的段。 */
	routeApplyMu sync.Mutex

	/* 平台伴随（launcher.go）：加速 steam:// 启动的游戏时，Steam 平台自己的
	   域名（商店/社区/下载）解析结果也要进隧道。原端靠抓 Steam.exe 进程，
	   我们靠"启动器 → 平台域名"这张表。 */
	platformMu     sync.Mutex
	platformSuffix []string
	platformName   string
}

/* ---------------------------------------------------------------- 快照与写操作互斥 */

var emptyState State

// clone：状态深拷贝。Devices / GameStats 是 map，浅拷贝会跟写方共享底层数组，
// 读接口一旦遍历就会和写方撞上（并发读写 map 直接 panic），必须逐项复制。
func (s *State) clone() State {
	out := *s
	if s.Devices != nil {
		out.Devices = make(map[string]DeviceMark, len(s.Devices))
		for k, v := range s.Devices {
			out.Devices[k] = v
		}
	}
	if s.GameStats != nil {
		out.GameStats = make(map[string]*GameStat, len(s.GameStats))
		for k, v := range s.GameStats {
			if v == nil {
				out.GameStats[k] = nil
				continue
			}
			g := *v
			out.GameStats[k] = &g
		}
	}
	return out
}

// initStateSync：启动时调用一次。发布首份快照并起定时刷新。
func (c *Core) initStateSync() {
	if c.opSem == nil {
		c.opSem = make(chan struct{}, 1)
	}
	c.publishSnap()
	go c.refreshSnapLoop()
}

// ro：读接口取状态快照 —— 一次原子加载，无锁、无阻塞、永不失败。
// 返回的指针是只读的，调用方绝不能写。
func (c *Core) ro() *State {
	if p := c.snap.Load(); p != nil {
		return p
	}
	return &emptyState
}

// publishSnap：把当前状态复制一份发布给读者。调用方必须持有 opSem。
func (c *Core) publishSnap() {
	s := c.state.clone()
	c.snap.Store(&s)
}

// tryBeginOp：试一下能不能独占状态（快照刷新用，拿不到直接跳过）。
func (c *Core) tryBeginOp() bool {
	select {
	case c.opSem <- struct{}{}:
		return true
	default:
		return false
	}
}

// beginOp：等一会儿再独占状态。只给写操作和后台状态任务用。
func (c *Core) beginOp(wait time.Duration) bool {
	if c.tryBeginOp() {
		return true
	}
	if wait <= 0 {
		return false
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case c.opSem <- struct{}{}:
		return true
	case <-t.C:
		return false
	}
}

func (c *Core) endOp() {
	select {
	case <-c.opSem:
	default:
	}
}

// refreshSnapLoop：把后台任务（握手结果、探测结论、流量统计写入）造成的变化
// 定期同步给读接口。250ms 的滞后对界面没有观感，换来的是读接口彻底不等锁。
func (c *Core) refreshSnapLoop() {
	t := time.NewTicker(250 * time.Millisecond)
	defer t.Stop()
	for range t.C {
		if !c.tryBeginOp() {
			continue // 正在写操作：本 tick 跳过，读者继续用上一份快照
		}
		c.publishSnap()
		c.endOp()
	}
}

func (c *Core) loadState() {
	text, err := os.ReadFile(filepath.Join(c.dataDir, "state.json"))
	if err == nil {
		var saved State
		if json.Unmarshal(text, &saved) == nil {
			c.state = saved
		}
	}
	if c.state.GUID == "" {
		c.state.GUID = deviceGUID()
	}
	if c.state.MachineID == "" {
		c.state.MachineID = randomHex(16)
	}
	// 设备标记灌进设备表内存镜像（devices.go），设备列表/加速绑定都从它取
	devSetMarks(c.state.Devices)
	c.saveState()
}

func (c *Core) saveState() {
	os.MkdirAll(c.dataDir, 0o755)
	text, _ := json.MarshalIndent(c.state, "", "  ")
	os.WriteFile(filepath.Join(c.dataDir, "state.json"), text, 0o644)
}

func (c *Core) loggedIn() bool {
	return c.state.Session.Token != ""
}

/* ---------------------------------------------------------------- 随机标识 */

func randomHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func uuid() string {
	h := randomHex(16)
	return fmt.Sprintf("%.8s-%.4s-%.4s-%.4s-%.12s", h, h[8:], h[12:], h[16:], h[20:])
}

// deviceGUID：官方客户端设备 ID（MITM 抓包定案）——Base64(明文)，
// 明文形如 "00C29CAA9C5_MVaWerN MV_E0000_<13位ms时间戳>-<20位随机数字>"。
func deviceGUID() string {
	raw := fmt.Sprintf("00%s_%s MV_E0000_%d-%s",
		strings.ToUpper(randomHex(5)), // 9 位大写十六进制（近似 MAC 段）
		randomHex(4),
		time.Now().UnixMilli(),
		fmt.Sprintf("%010d%010d", randInt63(1e10), randInt63(1e10)),
	)
	return base64.StdEncoding.EncodeToString([]byte(raw))
}

func randInt63(max int64) int64 {
	n, _ := rand.Int(rand.Reader, big.NewInt(max))
	return n.Int64()
}

/* 北京时间 00:00-14:00 免费时段（对应 AKKernel!AK_SetClientFreeTime） */
func inFreeWindow() bool {
	return (time.Now().UTC().Hour()+8)%24 < 14
}

/* vipUsable：非免费时段能否加速（会员时长是否可用）。
 *
 * 官方语义（skin 字符串 common_box_main_accel_recharge_*）：会员按「有效期 +
 * 剩余时长」双轨——vip_expire 未过或 left_minute>0 都算有会员；两者皆无即
 * 「你暂无会员时长，不能加速该游戏」。免费时段不受此限制（官方走恢复计时）。
 * 时间格式实测为 "2026-09-26 11:44:10"（北京时间），按固定 +8 区解析。 */
func vipUsable(s Session) bool {
	if s.LeftMinute > 0 {
		return true
	}
	exp := strings.TrimSpace(s.VipExpire)
	if exp == "" {
		return false
	}
	t, err := time.ParseInLocation("2006-01-02 15:04:05", exp, time.FixedZone("CST", 8*3600))
	return err == nil && t.After(time.Now())
}
