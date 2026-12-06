/*
 * main.go - akd 二进制核心（Windows 单机 / OpenWrt 旁路由，同一份代码）
 *
 * 与 C 版 akd（src/akd/src/rpc.c）暴露完全相同的 /api/* REST 契约，
 * 因此 LuCI（luci-app-akd）与内置前端都可以直接对接，不需要区分后端实现。
 *
 * 平台差异全部收在 platform.go / divert_*.go / egress_*.go 三个地方：
 *   - 部署形态（路径、监听地址、是否内置控制台）→ platform_*
 *   - 引流后端（wintun / nft-tun / redsocks）→ divert_*
 *   - 出口绑定（防自己咬自己）→ egress_*
 * 业务代码里不再出现运行期平台判断。
 *
 * 启动优先级：命令行 > 环境变量（AKD_*，与 C 版 init.d 同名）> 平台默认值。
 */
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"
)

const maxBody = 1024 * 1024

/*
KernelVersion：内核版本号（与 C 版 include/akd.h 的 AKD_VERSION 保持一致）。

	/api/status 的 version 字段报这个值，前端设置页直接展示，不在前端写死。
*/
const KernelVersion = "3.0.0"

/* ---------------------------------------------------------------- 响应封装 */

func setCors(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Access-Control-Allow-Origin", "*")
	h.Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
	h.Set("Access-Control-Allow-Headers", "Content-Type")
	h.Set("Cache-Control", "no-store")
}

func writeJSON(w http.ResponseWriter, status int, obj any) {
	text, _ := json.Marshal(obj)
	setCors(w)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	w.Write(text)
}

// api_ok：与 rpc.c 的 api_ok 对齐（HTTP 200 + {ok, message, data}）
func writeOK(w http.ResponseWriter, data any, msg string) {
	if data == nil {
		data = map[string]any{}
	}
	writeJSON(w, 200, map[string]any{"ok": true, "message": msg, "data": data})
}

// api_fail：与 rpc.c 的 api_fail 对齐（HTTP 200 + ok:false）
func writeFail(w http.ResponseWriter, msg string) {
	writeJSON(w, 200, map[string]any{"ok": false, "message": msg, "data": map[string]any{}})
}

// api_bad：未知接口（HTTP 400）
func writeBad(w http.ResponseWriter, msg string) {
	writeJSON(w, 400, map[string]any{"ok": false, "message": msg})
}

/* ---------------------------------------------------------------- 请求解析 */

func readBody(r *http.Request) map[string]any {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBody))
	if err != nil || len(body) == 0 {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var m map[string]any
	if dec.Decode(&m) != nil {
		return nil
	}
	return m
}

func queryGet(r *http.Request, key string) string {
	return r.URL.Query().Get(key)
}

/* ---------------------------------------------------------------- 路由 */

/*
并发模型（见 state.go 的 opSem / snap 注释）：

	读接口（GET）完全无锁 —— 只读一份原子快照，任意时刻都能立刻返回。
	    没有任何超时、没有任何"服务繁忙"，因为根本没有会等待的东西。
	写接口（POST）之间串行 —— 它们要改状态，必须排队；但排队不影响读。

	写操作最长等待 30s：正常操作（verify + 节点握手 + 上报）都在十几秒内，
	超过说明上一个操作真的卡住了（比如节点 TCP 一直不回），此时报明确错误，
	而不是让请求无限排队。
*/
const writeOpWait = 30 * time.Second

/*
写操作持锁人：只用于排障。

	2026-11-04 01:33~01:40 的日志里连续十几条「写操作排队超过 30s，放弃」，
	但看不出究竟是谁把锁占着（真实原因最终定位到 winTunStop 卡在 stack.Wait）。
	记下"谁、什么时候拿的"，下次这类现象一眼就能看出来。
*/
var (
	opHolderMu sync.Mutex
	opHolder   string
	opSince    time.Time
)

func markOp(method, path string) {
	opHolderMu.Lock()
	opHolder, opSince = method+" "+path, time.Now()
	opHolderMu.Unlock()
}

func clearOp() {
	opHolderMu.Lock()
	opHolder, opSince = "", time.Time{}
	opHolderMu.Unlock()
}

// opHolderInfo：当前持锁人与已持锁时长（无持锁人时返回空串）
func opHolderInfo() (string, time.Duration) {
	opHolderMu.Lock()
	defer opHolderMu.Unlock()
	if opHolder == "" {
		return "", 0
	}
	return opHolder, time.Since(opSince)
}

/*
noStateWrite：虽然是 POST，但不改持久化状态（纯探测 / 纯查询）。

	这类接口不能占写权限——节点 ping 要跑好几秒、UDP 探测要十几秒，
	占着写权限会把"点开始加速"这种真正的写操作一直挡在后面。
	它们内部只写各自的缓存（divert / udpCap），各有独立锁。
*/
func noStateWrite(path string) bool {
	switch path {
	case "/api/node/ping", "/api/accel/probe-udp", "/api/accel/latency":
		return true
	}
	return false
}

func (c *Core) route(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodOptions {
		setCors(w)
		w.WriteHeader(http.StatusNoContent)
		return
	}

	path := r.URL.Path
	t0 := time.Now()
	defer func() {
		if rec := recover(); rec != nil {
			log.Printf("[api] panic %s %s: %v\n%s", r.Method, path, rec, debug.Stack())
			writeFail(w, "服务内部错误")
		}
		if d := time.Since(t0); d > 2*time.Second {
			log.Printf("[api] slow %v %s %s", d.Round(time.Millisecond), r.Method, path)
		}
	}()

	/* 静态资源先试一次：只吃 GET/HEAD 且显式排除 /api/，
	   命中就返回，不会影响下面的排队与分派逻辑。 */
	if c.serveWeb(w, r) {
		return
	}

	/* 只有写接口需要排队；读接口一个锁都不碰。
	   注意：写操作内部绝不能再调一次 beginOp（不可重入），需要读状态时
	   用 c.ro() 拿快照，或者直接用 c.state。 */
	if r.Method == http.MethodGet || r.Method == http.MethodHead || noStateWrite(path) {
		c.dispatch(w, r)
		return
	}

	if !c.beginOp(writeOpWait) {
		h, d := opHolderInfo()
		if h == "" {
			h = "（未知/后台任务）"
		}
		log.Printf("[api] 写操作排队超过 %v，放弃 %s %s（当前持锁：%s，已 %v）",
			writeOpWait, r.Method, path, h, d.Round(time.Second))
		writeFail(w, "上一个操作还没结束，请稍后重试")
		return
	}
	markOp(r.Method, path)
	tOp := time.Now()
	defer func() {
		if d := time.Since(tOp); d > 15*time.Second {
			log.Printf("[api] 写操作 %s %s 持锁 %v —— 后续写请求都会被挡在这里",
				r.Method, path, d.Round(time.Second))
		}
		clearOp()
		c.publishSnap() // 立刻把新状态发布给所有读接口
		c.endOp()
	}()
	c.dispatch(w, r)
}

func (c *Core) dispatch(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	isGet := r.Method == http.MethodGet
	isPost := r.Method == http.MethodPost

	switch {
	case isGet && path == "/api/status":
		writeOK(w, c.statusData(), "ok")

	case isGet && path == "/api/devices":
		reply(w, nil, "", devicesAPI())

	/* 手动标记设备类型/名称（持久化到 state.json；空值即清除，回到自动识别） */
	case isPost && path == "/api/devices/mark":
		b := readBody(r)
		if b == nil {
			writeFail(w, "请求体不是合法 JSON")
			return
		}
		data, err := c.deviceMarkAPI(b)
		reply(w, err, msgOr(err, "已保存设备标记"), data)

	case isGet && path == "/api/learn":
		reply(w, nil, "", learnAPI())

	case isGet && path == "/api/log":
		n, _ := strconv.Atoi(r.URL.Query().Get("lines"))
		reply(w, nil, "", logAPI(n))

	case isGet && path == "/api/avatar":
		// 本地缓存头像 → 内置默认图，永不 404（head_image 接口是上传接口，
		// 无 file 参数时返回「file错误」，不能当读取用；真图源见 heartbeat 的 head_image_url）
		c.serveAvatar(w, r)

	case isGet && strings.HasPrefix(path, "/api/gamepic/"):
		c.gamepicHandler(w, r, path[len("/api/gamepic/"):])

	case isPost && path == "/api/forward/plan":
		b := readBody(r)
		res := forwardPlanAPI(b)
		if ok, _ := res["ok"].(bool); !ok {
			msg, _ := res["message"].(string)
			reply(w, fmt.Errorf("%s", msg), "", nil)
		} else {
			reply(w, nil, "已生成导流计划", res)
		}

	case isPost && path == "/api/login/code":
		b := readBody(r)
		msg, err := c.sendCode(asString(b["phone"]), asString(b["randstr"]), asString(b["ticket"]))
		reply(w, err, msg, nil)

	case isPost && path == "/api/login/phone":
		b := readBody(r)
		msg, err := c.loginPhone(asString(b["phone"]), asString(b["code"]))
		c.replyStatus(w, err, msg)

	case isPost && path == "/api/login/token":
		b := readBody(r)
		account := asString(b["account"])
		if account == "" {
			account = asString(b["user_account"])
		}
		token := asString(b["token"])
		if token == "" {
			token = asString(b["login_token"])
		}
		msg, err := c.loginToken(account, token)
		c.replyStatus(w, err, msg)

	case isPost && path == "/api/login/qr/start":
		ticket, err := c.qrStart()
		if err != nil {
			writeFail(w, err.Error())
			return
		}
		writeOK(w, map[string]any{"ticket": ticket}, "二维码已生成")

	case (isGet || isPost) && path == "/api/login/qr/poll":
		ticket := queryGet(r, "ticket")
		if ticket == "" {
			ticket = asString(readBody(r)["ticket"])
		}
		data, err := c.qrPoll(ticket)
		if err != nil {
			writeFail(w, err.Error())
			return
		}
		writeOK(w, data, asString(data["message"]))

	case isPost && path == "/api/logout":
		c.state.Session = Session{}
		c.saveState()
		writeOK(w, c.statusData(), "已退出登录")

	case isPost && path == "/api/account/refresh":
		msg, err := c.refreshAccount()
		c.replyStatus(w, err, msg)

	case isPost && path == "/api/login/bind":
		b := readBody(r)
		msg, err := c.loginBind(asString(b["phone"]), asString(b["code"]))
		c.replyStatus(w, err, msg)

	case isGet && path == "/api/accel/latency":
		writeOK(w, c.latencySnapshot(), "ok")

	/* 节点 UDP 能力自检：拿当前加速会话的真实凭据打一次 ASSOCIATE + 真实 UDP 往返。
	   结果只读，不改加速状态。body 可传 {"targets":["1.2.3.4:27015"]} 指定游戏服务器。 */
	case isPost && path == "/api/accel/probe-udp":
		var targets []string
		if b := readBody(r); b != nil {
			if arr, ok := b["targets"].([]any); ok {
				for _, x := range arr {
					if s := asString(x); s != "" {
						targets = append(targets, s)
					}
				}
			}
			if s := asString(b["target"]); s != "" {
				targets = append(targets, s)
			}
		}
		res, err := c.probeUDP(targets)
		if err != nil {
			writeFail(w, err.Error())
			return
		}
		writeOK(w, res, asString(res["verdict_text"]))

	case isPost && path == "/api/node/ping":
		b := readBody(r)
		if b == nil {
			writeFail(w, "请求体不是合法 JSON")
			return
		}
		writeOK(w, c.nodePing(b), "ok")

	case isPost && path == "/api/account/check":
		msg, err := c.accountCheck()
		c.replyStatus(w, err, msg)

	case isPost && path == "/api/account/timing":
		b := readBody(r)
		if b == nil {
			writeFail(w, "请求体不是合法 JSON")
			return
		}
		var status int64
		if sv, ok := b["status"]; ok {
			status = asInt64(sv, -99)
		} else if asInt64(b["timing"], 0) != 0 {
			status = 2 // 恢复
		} else {
			status = 1 // 暂停
		}
		msg, err := c.setTiming(status)
		c.replyStatus(w, err, msg)

	case path == "/api/game/list" && (isGet || isPost):
		keyword, page := "", int64(1)
		if isGet {
			keyword = queryGet(r, "keyword")
			if p := queryGet(r, "page"); p != "" {
				page, _ = strconv.ParseInt(p, 10, 64)
			}
		} else {
			b := readBody(r)
			keyword = asString(b["keyword"])
			if keyword == "" {
				keyword = asString(b["keywords"])
			}
			page = asInt64(b["page"], 1)
		}
		force := queryGet(r, "refresh") == "1"
		data, err := c.gameList(keyword, page, force)
		reply(w, err, msgOr(err, "ok"), data)

	/* 我的游戏：官方"最近加速/添加过的游戏"。list 只返回 465 个公共游戏，
	   猛兽派对(305)、橡胶强盗(2291) 这类只在这里，所以单独开一个接口，
	   前端和 /api/game/list 合并后的"我的游戏"分类共用同一份缓存。 */
	case isGet && path == "/api/game/my":
		if c.ro().Session.Token == "" {
			writeFail(w, "请先登录")
			return
		}
		reply(w, nil, "ok", c.myGames(queryGet(r, "refresh") == "1"))

	case isGet && path == "/api/game/servers":
		gameID, _ := strconv.ParseInt(queryGet(r, "game_id"), 10, 64)
		if gameID <= 0 {
			writeFail(w, "缺少 game_id")
			return
		}
		data, err := c.gameServers(gameID)
		reply(w, err, msgOr(err, "ok"), data)

	case isGet && path == "/api/node/list":
		gameID, _ := strconv.ParseInt(queryGet(r, "game_id"), 10, 64)
		areaID, _ := strconv.ParseInt(queryGet(r, "area_id"), 10, 64)
		line := queryGet(r, "line")
		if line != "exip" {
			line = "normal"
		}
		if queryGet(r, "exip") == "1" || queryGet(r, "exip") == "true" {
			line = "exip"
		}
		if gameID <= 0 {
			writeFail(w, "缺少 game_id")
			return
		}
		data, err := c.nodeList(gameID, areaID, line)
		reply(w, err, msgOr(err, "ok"), data)

	case isPost && path == "/api/accel/start":
		b := readBody(r)
		if b == nil {
			writeFail(w, "请求体不是合法 JSON")
			return
		}
		data, err := c.accelStart(b)
		reply(w, err, msgOr(err, "加速已启动"), data)

	case isPost && path == "/api/accel/stop":
		log.Printf("[accel] 收到 stop 请求：%s ua=%q ref=%q",
			r.RemoteAddr, r.UserAgent(), r.Header.Get("Referer"))
		msg, err := c.accelStop()
		c.replyStatus(w, err, msg)

	/* 运行中切换加速的目标设备（不重建隧道，只改导流目标与白名单） */
	case isPost && path == "/api/accel/device":
		b := readBody(r)
		if b == nil {
			writeFail(w, "请求体不是合法 JSON")
			return
		}
		_, err := c.accelSetDevice(b)
		c.replyStatus(w, err, msgOr(err, "已切换加速设备"))

	case isGet && path == "/api/config":
		writeOK(w, c.publicConfig(), "ok")

	case isPost && path == "/api/config":
		b := readBody(r)
		if b == nil {
			writeFail(w, "请求体不是合法 JSON")
			return
		}
		text, _ := json.Marshal(b)
		var patch map[string]any
		json.Unmarshal(text, &patch)
		// 仅接受与 GET 返回结构同形的字段；监听端口变更需重启
		if v, ok := patch["socks_port"]; ok {
			c.cfg.SocksPort = int(asInt64(v, int64(c.cfg.SocksPort)))
		}
		if v, ok := patch["client_type"].(string); ok && v != "" {
			c.cfg.ClientType = v
		}
		if v, ok := patch["client_version"].(string); ok && v != "" {
			c.cfg.ClientVersion = v
		}
		if v, ok := patch["channel_number"].(string); ok && v != "" {
			c.cfg.ChannelNumber = v
		}
		if v, ok := patch["vid_hash"].(string); ok {
			c.cfg.VidHash = v
		}
		if v, ok := patch["brand"].(string); ok && v != "" {
			c.cfg.Brand = v
		}
		if v, ok := patch["net_bar_id"].(string); ok {
			c.cfg.NetBarID = v
		}
		if v, ok := patch["app_flag"].(string); ok {
			c.cfg.AppFlag = v
		}
		if v, ok := patch["customer_header"].(string); ok {
			c.cfg.CustomerHeader = v
		}
		if urls, ok := patch["urls"].(map[string]any); ok {
			mergeURLs(&c.cfg.URLs, urls)
		}
		c.saveConfig()
		writeOK(w, c.publicConfig(), "配置已保存，端口变更需重启 akd")

	default:
		writeBad(w, "未知接口")
	}
}

func mergeURLs(dst *URLs, patch map[string]any) {
	text, _ := json.Marshal(patch)
	var m map[string]string
	json.Unmarshal(text, &m)
	apply := func(v *string, s string) {
		if s != "" {
			*v = s
		}
	}
	apply(&dst.LoginSend, m["login_send"])
	apply(&dst.LoginPhone, m["login_phone"])
	apply(&dst.PcLogin, m["pc_login"])
	apply(&dst.QrTicket, m["qr_ticket"])
	apply(&dst.QrPoll, m["qr_poll"])
	apply(&dst.AccountFlush, m["account_flush"])
	apply(&dst.AccountHeadImage, m["account_head_image"])
	apply(&dst.AccountHeartbeat, m["account_heartbeat"])
	apply(&dst.AccountVipTime, m["account_vip_time"])
	apply(&dst.GameList, m["game_list"])
	apply(&dst.GameMy, m["game_my"])
	apply(&dst.GameDefault, m["game_default"])
	apply(&dst.GameConfig, m["game_config"])
	apply(&dst.GameDetail, m["game_detail"])
	apply(&dst.Nodes, m["nodes"])
	apply(&dst.NodesExip, m["nodes_exip"])
	apply(&dst.NodesAlt, m["nodes_alt"])
	apply(&dst.Verify, m["verify"])
	apply(&dst.ReportStart, m["report_start"])
	apply(&dst.ReportData, m["report_data"])
	apply(&dst.ReportStop, m["report_stop"])
}

// reply：业务成功/失败统一封装（失败 HTTP 200 + ok:false，对齐 rpc.c api_fail）
func reply(w http.ResponseWriter, err error, msg string, data any) {
	if err != nil {
		writeFail(w, err.Error())
		return
	}
	writeOK(w, data, msg)
}

// replyStatus：成功时附带最新 status（登录/账户/加速停止等接口）
func (c *Core) replyStatus(w http.ResponseWriter, err error, msg string) {
	if err != nil {
		writeFail(w, err.Error())
		return
	}
	writeOK(w, c.statusData(), msg)
}

func main() {
	/* 命令行默认值一律留空 = "用户没指定"，这样才能把优先级排成
	   命令行 > 环境变量（AKD_*）> 平台默认值（platform_*.go）。
	   平台默认值在 detectPlatform 里已被环境变量覆盖过一次。 */
	port := flag.Int("port", 0, "监听端口（默认 8080 / 环境变量 AKD_PORT）")
	listen := flag.String("listen", "", "监听地址（默认按平台：Windows 127.0.0.1 / OpenWrt 0.0.0.0）")
	dataDir := flag.String("data", "", "数据目录（默认按平台：Windows ./data / OpenWrt /etc/akd）")
	webDir := flag.String("web", "", "前端资源目录；none 表示关闭内置控制台")
	logPath := flag.String("log", "", "日志文件路径（如 /tmp/akd.log；默认仅 stdout+内存环形缓冲）")
	clean := flag.Bool("clean", false, "清理指向 wintun 网段(198.18.0.0/15)的残留路由后退出，不启动服务")
	flag.Parse()

	if *dataDir != "" {
		plat.DataDir = *dataDir
	}
	if *webDir != "" {
		if webDirOff(*webDir) {
			plat.WebDir = ""
		} else {
			plat.WebDir = *webDir
		}
	}
	if *listen == "" {
		*listen = envStr("AKD_LISTEN", plat.ListenAddr)
	}

	setupLogging(*logPath) // 三路日志：stdout + 环形缓冲 +（可选）文件

	/* 上次被强杀时，系统 DNS 可能还指着 127.0.0.1（dnsredirect_windows.go）。
	   这里先修一次：只有在"本机 53 端口没人应答"时才复位，正常启动不受影响。
	   放在 -clean 之前，是因为"修 DNS"比"清路由"更紧急——DNS 坏了什么都上不了。 */
	recoverStaleDNS()

	/* -clean：只清残留路由，不起服务。给更新/恢复脚本用——进程被强杀后
	   wintun 适配器还在、指向它的上万条明细路由也还在，但没人转发，这些
	   目标全部黑洞。用 iphlpapi 直接删，不依赖 PowerShell 的 NetAdapter 模块。 */
	if *clean {
		n, err := cleanStaleRoutes()
		if err != nil {
			log.Printf("[clean] 清理残留路由出错：%v（已删 %d 条）", err, n)
			os.Exit(1)
		}
		log.Printf("[clean] 已删除 %d 条指向 wintun 的残留路由", n)
		return
	}

	p := *port
	if p == 0 {
		p = envInt("AKD_PORT", 8080)
	}

	if err := os.MkdirAll(plat.DataDir, 0o755); err != nil {
		log.Fatalf("[akd] 无法创建数据目录 %s：%v", plat.DataDir, err)
	}

	c := &Core{dataDir: plat.DataDir, port: p}
	c.loadConfig()
	c.loadState()
	/* 关窗口/注销时抢在进程被杀之前恢复 DNS、撤掉路由（cleanup_windows.go）。
	   必须在 loadState 之后注册：清理要用到当前加速状态。 */
	installConsoleCleanup(func() { c.exitCleanup() })
	c.initStateSync() // 建写操作信号量、发布首份只读快照、起定时刷新
	initNodeNamer(plat.DataDir)
	startMDNSSniffer() // mDNS 被动嗅探（失败不影响主流程）
	c.resumeAccel()    // 内核重启后按落盘状态重建加速隧道（自己会拿写权限）
	go c.watchDivert() // 设备 DHCP 换 IP 后自动重新下发导流
	go c.renewLoop()   // JWT 1h 有效期，每 45min 免密续期（官方 RefreshToken 同机制）

	addr := fmt.Sprintf("%s:%d", *listen, p)
	log.Printf("[akd] v%s 启动：http://%s （%s）", KernelVersion, addr, plat.summary())
	if plat.webEnabled() {
		if d, mt := webStamp(); d != "" {
			log.Printf("[web] 内置控制台：%s（app.js %s）", d, mt.Format("2006-01-02 15:04"))
		}
	}
	if err := http.ListenAndServe(addr, http.HandlerFunc(c.route)); err != nil {
		log.Fatalf("[akd] 启动失败: %v", err)
	}
}
