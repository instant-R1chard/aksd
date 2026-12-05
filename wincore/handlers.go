/*
 * handlers.go - 业务逻辑（登录 / 账户 / 游戏 / 节点 / 加速）
 *
 * 请求构造与字段映射逐条对照 debug/debug_server.js 与 src/akd/src/api_*.c，
 * 上游契约见 docs/ak-business-reverse.md。
 */
package main

import (
	"crypto/md5"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

/* ---------------------------------------------------------------- 登录 */

// 登录只用桌面端会话方法 pc_phone_login。
//
// 官网网页端/活动页用的是 gw_phone_login：同一个网关、同一个 URL，但签发的是
// 「网页会话」身份。后续 new-node / verify / 免费时段放行都按会话类型判定，
// 网页会话会被当成会员已过期，而且服务端会记下一个和本机设备不匹配的身份。
// 本进程扮演 Windows 桌面客户端，必须一条路走到底——不设 gw 回退。
func (c *Core) sendCode(phone, randstr, ticket string) (string, error) {
	if phone == "" {
		return "", errors.New("请输入手机号")
	}
	q := url.Values{}
	q.Set("type", "pc_phone_login")
	q.Set("phone", phone)
	q.Set("randstr", randstr)
	q.Set("ticket", ticket)
	q.Set("guid", c.state.GUID)
	q.Set("lang", "zh")
	if _, err := c.apiCall("GET", c.cfg.URLs.LoginSend+"?"+q.Encode(), nil); err != nil {
		log.Printf("[auth] sendCode via pc_phone_login failed: %v", err)
		return "", err
	}
	return "验证码已发送", nil
}

func (c *Core) loginPhone(phone, code string) (string, error) {
	if phone == "" || code == "" {
		return "", errors.New("请输入手机号和验证码")
	}
	// 参数集与官方桌面端一致（反编译 FUN_100d6b40 证实）：
	// type/phone/code/channel_number/guid/ct/cn/af/cv，无 lang、无 randstr/ticket
	q := url.Values{}
	q.Set("type", "pc_phone_login")
	q.Set("phone", phone)
	q.Set("code", code)
	q.Set("guid", c.state.GUID)
	q.Set("ct", c.cfg.ClientType)
	q.Set("cn", c.cfg.ChannelNumber) // 身份头保持客户端渠道
	q.Set("af", c.cfg.AppFlag)
	q.Set("cv", c.cfg.ClientVersion)
	u := c.cfg.URLs.LoginPhone + "?" + q.Encode()
	root, err := c.apiCall("GET", u, nil)
	if err != nil {
		log.Printf("[auth] loginPhone via pc_phone_login failed: %v", err)
		return "", err
	}
	if !c.applyLogin(unwrap(root)) {
		return "", errors.New("登录成功但未解析到 token，请抓包校准响应字段")
	}
	return "登录成功", nil
}

func (c *Core) loginToken(account, token string) (string, error) {
	if token == "" {
		return "", errors.New("请输入 token")
	}
	root, err := c.pcLogin(token)
	if err != nil {
		return "", err
	}
	mergeRootToken(root)
	if !c.applyLogin(unwrap(root)) {
		return "", errors.New("登录成功但未解析到 token，请抓包校准响应字段")
	}
	return "登录成功", nil
}

// pcLogin：免密重登/续期的公共请求体（官方 MITM 抓包定案契约，7 字段，
// 无 sign、无 user_account）。CUserLogin::RefreshToken 复用同一端点。
func (c *Core) pcLogin(token string) (map[string]any, error) {
	return c.apiCall("POST", c.cfg.URLs.PcLogin, map[string]any{
		"af":             numField(c.cfg.AppFlag),
		"channel_number": c.cfg.ChannelNumber,
		"cn":             c.cfg.ChannelNumber,
		"ct":             numField(c.cfg.ClientType),
		"cv":             c.cfg.ClientVersion,
		"guid":           c.state.GUID,
		"token":          token,
	})
}

// mergeRootToken：pc/login 的新 JWT 在响应【顶层】token 字段（实测 2026-11-02，
// data 里没有）。把顶层 token 合并进 data 供 applyLogin 统一解析。
func mergeRootToken(root map[string]any) {
	if root == nil {
		return
	}
	if t, ok := root["token"].(string); ok && strings.Count(t, ".") == 2 {
		if d, ok := root["data"].(map[string]any); ok {
			if _, has := d["token"]; !has {
				d["token"] = t
			}
		}
	}
}

// renewToken：免密续期 —— 用存量 token 调 pc/login 换新 JWT（对齐官方
// RefreshToken 行为）。JWT 有效期 1 小时；官方客户端靠周期刷新在过期前续命。
// 注意：过期 token 调用会回显旧 token（实测），所以必须在过期前刷新 ——
// 由 renewLoop 周期触发 + 鉴权失败重试兜底。
func (c *Core) renewToken() error {
	tok := c.state.Session.Token
	if tok == "" {
		return errors.New("无存量 token，无法免密续期")
	}
	root, err := c.pcLogin(tok)
	if err != nil {
		return err
	}
	nt := asString(root["token"])
	if strings.Count(nt, ".") != 2 {
		return errors.New("pc/login 未返回新 token")
	}
	if nt == tok {
		// 服务端回显旧 token（已过期或未轮换），续期未发生
		return errors.New("token 未轮换（回显）")
	}
	c.state.Session.Token = nt
	c.setSessionOK()
	c.saveState()
	log.Printf("[auth] 免密续期成功（pc/login 轮换新 JWT）")
	return nil
}

// jwtExp：从 JWT payload 解出 exp（不验签，仅用于自己掌握有效期）。
// 上游 JWT 固定 1h，renewTick 靠它判断"还剩多久该续"。
func jwtExp(tok string) (time.Time, bool) {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return time.Time{}, false
	}
	seg := parts[1]
	if m := len(seg) % 4; m != 0 {
		seg += strings.Repeat("=", 4-m)
	}
	raw, err := base64.URLEncoding.DecodeString(seg)
	if err != nil {
		if raw, err = base64.RawURLEncoding.DecodeString(parts[1]); err != nil {
			return time.Time{}, false
		}
	}
	var c struct {
		Exp int64 `json:"exp"`
	}
	if json.Unmarshal(raw, &c) != nil || c.Exp == 0 {
		return time.Time{}, false
	}
	return time.Unix(c.Exp, 0), true
}

// renewTick：仅在 token 剩余有效期不足 25 分钟时续期。
// 解析不出 exp 的 token 不主动轮换（避免无效请求）。
func (c *Core) renewTick() {
	if !c.loggedIn() {
		return
	}
	tok := c.state.Session.Token
	exp, ok := jwtExp(tok)
	if !ok {
		return
	}
	if time.Until(exp) > 25*time.Minute {
		return
	}
	if err := c.renewToken(); err != nil {
		log.Printf("[auth] 续期未成功（下个 tick 重试）：%v", err)
	}
}

// renewLoop：每 10 分钟检查一次，剩余 <25 分钟则免密续期。
// 启动即检查一次 —— 进程重启（含计划任务重启）不应把续期窗口错过，
// 这正是之前"重启一次就丢续期、等用户重新短信登录"的根因。
func (c *Core) renewLoop() {
	c.renewTick()
	t := time.NewTicker(10 * time.Minute)
	defer t.Stop()
	for range t.C {
		c.renewTick()
	}
}

// isAuthErr：上游鉴权类失败（token 过期/被踢/失效）。
func isAuthErr(err error) bool {
	if err == nil {
		return false
	}
	m := err.Error()
	return strings.Contains(m, "登录权限已失效") ||
		strings.Contains(m, "登录信息已失效") ||
		strings.Contains(m, "请重新登录")
}

func (c *Core) qrStart() (string, error) {
	// 官方 /oa/ticket 需要未公开参数；/oa/mini_ticket 空 body 即可返回 ticket
	root, err := c.apiCall("POST", c.cfg.URLs.QrTicket, map[string]any{})
	if err != nil {
		return "", err
	}
	d := unwrap(root)
	ticket := pickStr(d, []string{"ticket", "qr_ticket", "wx_ticket"})
	if ticket == "" {
		return "", errors.New("接口未返回 ticket，请用抓包校准扫码接口")
	}
	return ticket, nil
}

func (c *Core) qrPoll(ticket string) (map[string]any, error) {
	if ticket == "" {
		return nil, errors.New("缺少 ticket")
	}
	root, err := c.apiCall("POST", c.cfg.URLs.QrPoll, map[string]any{
		"ticket":         ticket,
		"expire_seconds": 1,
		"channel_number": numField(c.cfg.ChannelNumber),
		"guid":           c.state.GUID,
	})
	if err != nil {
		return nil, err
	}
	d := unwrap(root)
	token := pickStr(d, []string{"token", "login_token", "ticket"})
	if token != "" {
		confirmed := c.applyLogin(d)
		msg := "登录信息不完整"
		if confirmed {
			msg = "扫码登录成功"
		}
		return map[string]any{"state": map[bool]string{true: "confirmed", false: "waiting"}[confirmed], "logged_in": c.loggedIn(), "message": msg}, nil
	}
	state := "waiting"
	if asInt64(d["status"], 0) == 2 {
		state = "expired"
	}
	return map[string]any{"state": state, "logged_in": c.loggedIn(), "message": "等待扫码"}, nil
}

/* ---------------------------------------------------------------- 账户 */

// acctID：账户类/心跳类接口的 user_account 必须传 uid（官方 user_id）。
// 传手机号会被服务端直接判为"登录信息已失效"：实测 heartbeat 传 uid→200、
// 传手机号→403。headImageFromHeartbeat 曾传手机号，一个 403 就把有效会话
// 标成 invalid，表现为"刚登录就被要求重新登录"。
func (c *Core) acctID() string {
	if u := strings.TrimSpace(c.state.Session.UID); u != "" {
		return u
	}
	return c.state.Session.Account
}

func (c *Core) accountCall(url, what string) (string, error) {
	if !c.loggedIn() {
		return "", errors.New("未登录")
	}
	root, err := c.apiCall("POST", url, map[string]any{
		"user_account":   c.acctID(),
		"login_token":    c.state.Session.Token,
		"guid":           c.state.GUID,
		"channel_number": numField(c.cfg.ChannelNumber),
		"api_version":    c.cfg.ClientVersion,
	})
	if err != nil {
		return "", err
	}
	d := unwrap(root)
	s := &c.state.Session
	if v := pickStr(d, []string{"left_minute"}); v != "" {
		s.LeftMinute = asInt64(v, s.LeftMinute)
	}
	if v := pickStr(d, []string{"expired_pc_time", "pc_vip_time"}); v != "" {
		s.VipExpire = v
	}
	if v := pickStr(d, []string{"nick_name", "nickname"}); v != "" {
		s.Nick = v
	}
	if v := pickStr(d, []string{"user_id"}); v != "" {
		s.UserID = v
	} else if s.UserID == "" {
		s.UserID = s.UID
	}
	c.saveState()
	return "账户信息已刷新", nil
}

/*
 * 头像：flush 端点已在上游下线（实测五域名均 404），头像改走
 * head_image 端点（AKKernel 字符串表 /api/v1/user/client/head_image）。
 * 会员过期账户上游返回 403"登录会员已过期"——此时保留旧头像，不当作错误弹给用户。
 */
// localHeadImage：官方客户端本地头像缓存（cache/userpic/user_head_<UID>.png），
// head_image 接口报「file错误」（400）时的回退图源（官方逆向产物定案）。
func (c *Core) localHeadImage() string {
	uid := strings.TrimSpace(c.ro().Session.UID)
	if uid == "" {
		return ""
	}
	candidates := []string{
		`C:\Program Files (x86)\AKPlatform\cache\userpic\user_head_` + uid + ".png",
		`C:\Program Files\AKPlatform\cache\userpic\user_head_` + uid + ".png",
		filepath.Join(c.dataDir, "userpic", "user_head_"+uid+".png"),
	}
	for _, p := range candidates {
		if fi, err := os.Stat(p); err == nil && fi.Size() > 0 {
			return p
		}
	}
	return ""
}

// headImageFromHeartbeat：原端真实的用户信息/头像来源。
// 契约来自 AKKernel.dll 字符串 + 官方客户端抓包（fw/debug/gomitmitm/mitm_log.txt）：
//
//	POST https://api-admin-js.akspeedy.com/api/v1/user/client/heartbeat
//	body: {af, channel_number, cn, ct, cv, guid, token}   token 同时在请求头
//	响应 data: user_account / user_id / nick_name / head_image_url / left_minute /
//	          total_minutes / expired_pc_time / paid_count / my_game_info ...
//
// 注意：/api/v1/user/client/head_image 是「上传头像」接口，不带 file 参数时返回
// 「file错误」，不能用来读取头像——旧实现把它当读取用，是头像取不到的直接原因。
func (c *Core) headImageFromHeartbeat() (string, string, error) {
	if !c.loggedIn() {
		return "", "", errors.New("未登录")
	}
	root, err := c.apiCall("POST", c.cfg.URLs.AccountHeartbeat, map[string]any{
		"af":             numField(c.cfg.AppFlag),
		"channel_number": c.cfg.ChannelNumber,
		"cn":             c.cfg.ChannelNumber,
		"ct":             numField(c.cfg.ClientType),
		"cv":             c.cfg.ClientVersion,
		"guid":           c.state.GUID,
		"token":          c.state.Session.Token,
		"user_account":   c.acctID(),
	})
	if err != nil {
		return "", "", err
	}
	d := unwrap(root)
	u := pickStr(d, []string{"head_image_url"})
	if u == "" {
		if m, ok := d["data"].(map[string]any); ok {
			u = pickStr(m, []string{"head_image_url"})
		}
	}
	nick := pickStr(d, []string{"nick_name"})
	return u, nick, nil
}

func (c *Core) tryHeadImage() error {
	if !c.loggedIn() {
		return errors.New("未登录")
	}
	// 1) 原端路径：heartbeat 的 head_image_url
	if u, nick, err := c.headImageFromHeartbeat(); err == nil && u != "" {
		c.state.Session.HeadImage = u
		if nick != "" && c.state.Session.Nick != nick {
			c.state.Session.Nick = nick
		}
		c.saveState()
		c.cacheHeadImage(u)
		return nil
	} else if err != nil {
		log.Printf("[auth] heartbeat 取头像失败: %v", err)
	}
	// 2) 旧路径：head_image 接口（上传接口，通常会返回「file错误」，保留兜底）
	root, err := c.apiCall("POST", c.cfg.URLs.AccountHeadImage, c.identityBody())
	if err != nil {
		// 接口报错（如过期会话的 400「file错误」）：回退官方客户端本地头像缓存
		if local := c.localHeadImage(); local != "" {
			c.state.Session.HeadImage = "/api/avatar"
			c.saveState()
			// 同步拷贝到 data/userpic，使离线/OpenWrt 部署也有缓存
			if uid := strings.TrimSpace(c.state.Session.UID); uid != "" {
				dst := filepath.Join(c.dataDir, "userpic", "user_head_"+uid+".png")
				if data, rerr := os.ReadFile(local); rerr == nil {
					os.MkdirAll(filepath.Dir(dst), 0o755)
					os.WriteFile(dst, data, 0o644)
					log.Printf("[auth] 头像已从官方缓存落盘: %s (%dB)", dst, len(data))
				}
			}
			log.Printf("[auth] head_image 接口失败，已回退本地缓存头像: %s", local)
			return nil
		}
		return err
	}
	d := unwrap(root)
	u := pickStr(d, []string{"head_image_url", "head_image", "url", "image", "img_url"})
	if u == "" {
		if m, ok := d["data"].(map[string]any); ok {
			u = pickStr(m, []string{"head_image_url", "head_image", "url", "image", "img_url"})
		}
	}
	if u == "" {
		return errors.New("head_image 响应未包含头像 URL")
	}
	c.state.Session.HeadImage = u
	c.saveState()
	c.cacheHeadImage(u) // 后台下载落盘，供后续 /api/avatar 回退与离线展示
	return nil
}

// cacheHeadImage：下载头像缓存到 data/userpic/user_head_<UID>.png（官方客户端同款命名）。
// 失败静默（登录时序内的尽力而为操作）。
func (c *Core) cacheHeadImage(url string) {
	uid := strings.TrimSpace(c.state.Session.UID)
	if uid == "" || !strings.HasPrefix(url, "http") {
		return
	}
	dir := filepath.Join(c.dataDir, "userpic")
	os.MkdirAll(dir, 0o755)
	dst := filepath.Join(dir, "user_head_"+uid+".png")
	if fi, err := os.Stat(dst); err == nil && fi.Size() > 0 {
		return // 已有缓存
	}
	go func() {
		resp, err := http.Get(url)
		if err != nil {
			return
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK || resp.ContentLength <= 0 {
			return
		}
		data, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20)) // 上限 2MB
		if err != nil || len(data) == 0 {
			return
		}
		os.WriteFile(dst, data, 0o644)
		log.Printf("[auth] 头像已缓存: %s (%dB)", dst, len(data))
	}()
}

func (c *Core) refreshAccount() (string, error) {
	if err := c.tryHeadImage(); err != nil {
		log.Printf("[auth] head_image failed: %v", err)
		if strings.Contains(err.Error(), "过期") {
			return "会员已过期，头像暂不可获取", nil
		}
		return "", err
	}
	return "账户信息已刷新", nil
}

// setTiming：时长消耗状态同步。契约来自 AKKernel.dll：POST vip_time
// body: guid/ct/cn/cv/af/type(=1)/status/user_id；token 走请求头
// status: 0=启动时长 1=暂停时长 2=恢复时长
// accountCheck：主动校验账户会话状态（官方客户端 heartbeat 等价接口，body {user_account:uid}），
// 区分"已在其他设备登录"（多端互踢）与"登录信息失效"；成功后复位为正常。
func (c *Core) accountCheck() (string, error) {
	if !c.loggedIn() {
		return "", errors.New("当前未登录")
	}
	root, err := c.apiCall("POST", c.cfg.URLs.AccountHeartbeat,
		map[string]any{"user_account": c.state.Session.UID})
	if err != nil {
		return "", err
	}
	c.setSessionOK()
	if d, ok := root["data"].(map[string]any); ok && len(d) > 0 {
		b, _ := json.Marshal(d)
		log.Printf("[account] heartbeat data: %.400s", b)
	}
	return "账户状态正常", nil
}

func (c *Core) setTiming(status int64) (string, error) {
	if !c.loggedIn() {
		return "", errors.New("未登录")
	}
	if c.state.Session.UserID == "" {
		c.state.Session.UserID = c.state.Session.UID
	}
	if c.state.Session.UserID == "" {
		return "", errors.New("缺少 user_id，请先刷新账户信息")
	}
	if status != 0 && status != 1 && status != 2 {
		return "", errors.New("无效的计时状态")
	}
	root, err := c.apiCall("POST", c.cfg.URLs.AccountVipTime, map[string]any{
		"guid":    c.state.GUID,
		"ct":      numField(c.cfg.ClientType),
		"cn":      c.cfg.ChannelNumber,
		"cv":      c.cfg.ClientVersion,
		"af":      numField(c.cfg.AppFlag),
		"type":    1,
		"status":  status,
		"user_id": c.state.Session.UserID,
	})
	if err != nil {
		/* 非会员开启/恢复计时被上游拒（实测 message「已开始加速或vip时长已到期」）：
		   官方此场景弹「时长解冻对话框」（unfreeze_dlg），按官方原文提示而非透传 */
		if status != 1 && !inFreeWindow() && !vipUsable(c.state.Session) {
			return "", errors.New("标准会员时长已到期冻结，续费标准会员或升级无限会员可激活时长，可继续使用")
		}
		return "", err
	}
	if v := pickStr(unwrap(root), []string{"left_minute"}); v != "" {
		c.state.Session.LeftMinute = asInt64(v, c.state.Session.LeftMinute)
	}
	c.state.Session.Timing = status != 1
	c.saveState()
	/* 官方「暂停恢复时长弹窗」文案（timemsgbox_time_start_tip / time_stop_tip） */
	if status != 1 {
		return "时长已恢复", nil
	}
	return "时长已暂停", nil
}

/* ---------------------------------------------------------------- 游戏 / 节点 */

/*
myGames："我的游戏"（官方首屏"最近加速"那一栏）。

为什么必须有它：`game/client/list` 全量只有 465 条，且参数实测全部无效
（page / page_size / show_position / keywords 传什么都返回同一份；抓包证实
官方客户端的 list body 只有 af/cn/ct/cv 四个字段）。但官方客户端还能加速
一批列表里根本没有的游戏 —— 猛兽派对-Steam(305)、橡胶强盗(2291)、漫威
终极逆转(3328) 等，它们只出现在 user-oper 的 `user/client/game/my` 里，
是用户历史上添加/加速过的游戏。

不合并的结果就是用户看到的现象：明明在原端加速过，akd 游戏库搜不到。
（区服/节点接口对这些 id 完全正常：305 → 亚洲 321、2291 → 全区服 5864，
节点列表与官方日志里的 nodeid 一致，所以只差"把它们放进列表"这一步。）
*/
func (c *Core) myGames(force bool) []any {
	st := c.ro()
	if st.Session.Token == "" {
		return nil // 未登录没有"我的游戏"，静默跳过，不打扰列表加载
	}
	key := "my:" + st.Session.UserID
	if !force {
		if v, ok := myGamesCache.get(key, myGamesTTL); ok {
			if list, ok := v.([]any); ok {
				return list
			}
		}
	}
	root, err := c.apiCall("POST", c.cfg.URLs.GameMy, map[string]any{
		"af":   asInt64(c.cfg.AppFlag, 0),
		"cn":   c.cfg.ChannelNumber,
		"ct":   asInt64(c.cfg.ClientType, 0),
		"cv":   c.cfg.ClientVersion,
		"guid": st.GUID,
	})
	if err != nil {
		log.Printf("[game] 我的游戏拉取失败：%v", err)
		if v, ok := myGamesCache.get(key, 0); ok { // 上游挂了回吐旧值
			if list, ok := v.([]any); ok {
				return list
			}
		}
		return nil
	}
	list, _ := root["data"].([]any)
	myGamesCache.set(key, list)
	return list
}

/*
withMyGames：把"我的游戏"作为第一个分类插到列表最前面。

返回新切片，绝不原地改 —— data 可能直接是缓存里的那份 []any，
原地 insert 会把缓存污染成"每个请求多插一遍"。

分组 id 用 1：官方现有分类是 10 热门 / 11 外服 / 9 国服 / 13 主机 / 12 平台。
*/
func (c *Core) withMyGames(data any, force bool) any {
	groups, ok := data.([]any)
	if !ok || len(groups) == 0 {
		return data
	}
	mine := c.myGames(force)
	if len(mine) == 0 {
		return data
	}
	items := make([]any, 0, len(mine))
	for _, it := range mine {
		m, ok := it.(map[string]any)
		if !ok {
			continue
		}
		gid := asInt64(m["game_id"], 0)
		if gid <= 0 {
			continue // 没有合法 id 的条目（脏数据/空壳）直接跳过
		}
		items = append(items, map[string]any{
			"id":         gid,
			"game_name":  asString(m["game_name"]),
			"keywords":   asString(m["keywords"]),
			"is_free":    m["is_free"],
			"is_cdn":     m["is_cdn"],
			"is_virtual": m["is_virtual"],
		})
	}
	if len(items) == 0 {
		return data
	}
	head := map[string]any{
		"id":   1,
		"name": "我的游戏",
		"second_game_list": []any{map[string]any{
			"id":        1,
			"name":      "最近加速",
			"game_list": items,
		}},
	}
	out := make([]any, 0, len(groups)+1)
	out = append(out, head)
	out = append(out, groups...)
	return out
}

func (c *Core) gameList(keyword string, page int64, force bool) (any, error) {
	/* 上游的 keywords 参数实测不生效（永远返回全量 465 条），前端本来就是
	   本地过滤，所以这里不按 keyword 分键；命中缓存直接返回，0 次网络往返。
	   重启后第一次打开也从 data/cache/game_list.json 读回，不用再等 1~2 秒。
	   缓存里存的是上游原始列表，"我的游戏"每次返回时现拼（TTL 2 分钟）。 */
	const key = "all"
	if !force {
		if v, ok := gameListCache.get(key, gameListTTL); ok {
			return c.withMyGames(v, false), nil
		}
		var data any
		if c.loadJSONCache("game_list.json", gameListTTL, &data) && data != nil {
			gameListCache.set(key, data)
			return c.withMyGames(data, false), nil
		}
	}

	body := map[string]any{"page": max64(page, 1), "page_size": 200, "show_position": 1}
	if keyword != "" {
		body["keywords"] = keyword
	}
	root, err := c.apiCall("POST", c.cfg.URLs.GameList, body)
	if err != nil {
		// 上游挂了也不让游戏库变空：退回旧缓存（哪怕过期）
		if v, ok := gameListCache.get(key, 0); ok {
			log.Printf("[game] 列表拉取失败，回吐内存缓存：%v", err)
			return c.withMyGames(v, false), nil
		}
		var old any
		if c.loadJSONCache("game_list.json", 0, &old) && old != nil {
			log.Printf("[game] 列表拉取失败，回吐磁盘缓存：%v", err)
			return c.withMyGames(old, false), nil
		}
		return nil, err
	}
	if root["data"] == nil {
		return nil, errors.New("游戏列表响应缺少 data 字段")
	}
	data := root["data"]
	gameListCache.set(key, data)
	if err := c.saveJSONCache("game_list.json", data); err != nil {
		log.Printf("[game] 列表缓存落盘失败：%v", err)
	}
	return c.withMyGames(data, true), nil
}

func (c *Core) defaultList(force bool) (map[string]any, error) {
	now := time.Now().UnixMilli()
	c.defaultMu.Lock()
	cached, at := c.defaultCacheRoot, c.defaultCacheAt
	c.defaultMu.Unlock()
	if !force && cached != nil && now-at < 5*60*1000 {
		return cached, nil
	}
	root, err := c.apiCall("POST", c.cfg.URLs.GameDefault, map[string]any{})
	if err != nil {
		return nil, err
	}
	c.defaultMu.Lock()
	c.defaultCacheAt = now
	c.defaultCacheRoot = root
	c.defaultMu.Unlock()
	return root, nil
}

// findServerList：在任意层级的响应里找 game_server_list（区服数组）
func findServerList(node any) []any {
	switch t := node.(type) {
	case []any:
		for _, v := range t {
			if found := findServerList(v); found != nil {
				return found
			}
		}
	case map[string]any:
		if list, ok := t["game_server_list"].([]any); ok && len(list) > 0 {
			return list
		}
		for _, k := range sortedKeys(t) {
			if found := findServerList(t[k]); found != nil {
				return found
			}
		}
	}
	return nil
}

func (c *Core) gameServers(gameID int64) (any, error) {
	root, err := c.defaultList(false)
	if err == nil {
		if data, ok := root["data"].([]any); ok {
			for _, g := range data {
				gm, ok := g.(map[string]any)
				if !ok {
					continue
				}
				if asInt64(gm["id"], -1) == gameID {
					if list, ok := gm["game_server_list"].([]any); ok && len(list) > 0 {
						// 默认列表的区服条目 independent_ip_num 为空（全 0），
						// 回源 yb_new_detail 取真实值，保证"线路×区服"匹配（独享线路过滤）正确
						if !areasHaveExip(list) {
							return c.gameServersDetail(gameID)
						}
						return list, nil
					}
				}
			}
		}
	}
	return c.gameServersDetail(gameID)
}

// areasHaveExip：区服列表中是否存在独享 IP 数量信息（independent_ip_num>0）
func areasHaveExip(list []any) bool {
	for _, v := range list {
		m, ok := v.(map[string]any)
		if !ok {
			continue
		}
		if asInt64(m["independent_ip_num"], 0) > 0 {
			return true
		}
	}
	return false
}

func (c *Core) gameServersDetail(gameID int64) (any, error) {
	/* yb_new_detail 是纯读、且内容跟版本走：每次进游戏详情都现拉一次，
	   ARM 上光 TLS 握手就要几百毫秒。按 game_id 缓存半小时。 */
	key := strconv.FormatInt(gameID, 10)
	if v, ok := gameServersCache.get(key, gameServersTTL); ok {
		return v, nil
	}
	// 官方客户端 AK_DownloadGameDataFromGameID 的真实路径：
	// POST /api/v1/game/yb_new_detail，body {"id": game_id}，
	// 返回 data.game_server_list（含 is_all_server/independent_ip_num 等区服字段）。
	// 注意：client/detail 只返回专属年卡商品（products），不含区服。
	detailURL := strings.Replace(c.cfg.URLs.GameDetail, "/client/detail", "/yb_new_detail", 1)
	r, err := c.apiCall("POST", detailURL, map[string]any{"id": gameID})
	if err != nil {
		log.Printf("[game] yb_new_detail(game_id=%d) failed: %v", gameID, err)
		if v, ok := gameServersCache.get(key, 0); ok {
			log.Printf("[game] 区服接口失败，回吐缓存 (game_id=%d)", gameID)
			return v, nil
		}
		return nil, errors.New("该游戏暂无区服信息")
	}
	if list := findServerList(unwrap(r)); list != nil {
		gameServersCache.set(key, list)
		return list, nil
	}
	return nil, errors.New("该游戏暂无区服信息")
}

func (c *Core) nodeRequestBody(gameID, areaID int64, exip bool) map[string]any {
	nt := int64(1)
	if exip {
		nt = 4
	}
	uid := c.ro().Session.UID
	body := map[string]any{
		"game_id": gameID, "gameId": gameID,
		"area_id": areaID, "areaId": areaID,
		"server_id": areaID, "serverId": areaID,
		"node_type": nt, "type": nt,
		"page": 1, "page_size": 200,
		"guid":       c.ro().GUID,
		"nertbar_id": c.cfg.NetBarID,
		"net_bar_id": c.cfg.NetBarID,
		"user_id":    uid,
	}
	// 官方 AKKernel 请求携带完整身份字段（实测：会员过期账户经此仍可取到节点）
	for k, v := range c.identityBody() {
		if _, ok := body[k]; !ok {
			body[k] = v
		}
	}
	return body
}

// pickNodeArray：响应中的节点数组可能位于 data、data.node_list、result 等位置
func pickNodeArray(root map[string]any) []any {
	for _, path := range [][]string{{"data"}, {"data", "node_list"}, {"data", "nodes"}, {"result"}, {"result", "node_list"}} {
		var cur any = root
		ok := true
		for _, key := range path {
			m, isMap := cur.(map[string]any)
			if !isMap {
				ok = false
				break
			}
			cur, ok = m[key]
			if !ok {
				break
			}
		}
		if ok {
			if arr, isArr := cur.([]any); isArr {
				return arr
			}
		}
	}
	if d, isMap := root["data"].(map[string]any); isMap {
		return []any{d} // 单个节点对象也当成一个元素的数组
	}
	return nil
}

// pickServerToNode：server_to_node 响应 result.node_new.{one,three,...} 合并为节点数组，
// 兜底 result.node（虚拟节点形态）
func pickServerToNode(root map[string]any) []any {
	res, _ := root["result"].(map[string]any)
	if res == nil {
		return nil
	}
	var out []any
	if nn, ok := res["node_new"].(map[string]any); ok {
		for _, k := range []string{"one", "two", "three", "four"} {
			if arr, ok := nn[k].([]any); ok {
				out = append(out, arr...)
			}
		}
	}
	if out == nil {
		if arr, ok := res["node"].([]any); ok {
			out = arr
		}
	}
	return out
}

/* ---------------------------------------------------------------- 节点延迟本地探测 */

// nodePing：本地到节点线路的延迟（官方做法：节点列表延迟由客户端本机探测线路入口，
// 并按实测延迟排序）。TCP 握手时长近似 RTT；端口优先用节点自带端口，否则试常用端口。
func (c *Core) nodePing(b map[string]any) []any {
	arr, _ := b["nodes"].([]any)
	if len(arr) == 0 {
		return nil
	}
	out := make([]any, len(arr))
	sem := make(chan struct{}, 64)
	var wg sync.WaitGroup
	for i, it := range arr {
		m, ok := it.(map[string]any)
		if !ok {
			out[i] = map[string]any{"id": "", "delay": -1}
			continue
		}
		id := asString(m["id"])
		ip := pickStr(m, []string{"ip", "node_ip"})
		port := int(asInt64(m["port"], 0))
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, id, ip string, port int) {
			defer wg.Done()
			out[i] = map[string]any{"id": id, "delay": probeDelay(ip)}
			<-sem
		}(i, id, ip, port)
	}
	wg.Wait()
	return out
}

// probeDelay：ICMP echo 直 ping 线路入口（与官方内核同做法）；无原始套接字权限或
// ICMP 被节点过滤回包时，均回退 TCP 握手计时。
func probeDelay(ip string) int64 {
	/* TUN 接管期间不做 ICMP 探测：raw socket 没法钉出口网卡，echo 会被默认路由
	   送进 wintun（tun2socks 不处理 ICMP），必然超时——既白等 1.5s，又平白给
	   隧道塞几百个无用目标。此时直接用已钉网卡的 TCP 探测。 */
	if physicalIfIndex() == 0 {
		if d, _ := icmpPing(ip); d >= 0 {
			return d
		}
	}
	// 节点实测会过滤 ICMP 回包（socket 可拨但无 reply），不代表 TCP 隧道端口被滤——
	// 一律回退 TCP 探测（端口优先级见 tcpPing：9999/5201/443/80）
	return tcpPing(ip, 0)
}

// icmpPing：ICMP echo 往返耗时（毫秒），失败返回 -1；dialed 表示原始套接字是否创建成功。
// Windows 上需要管理员权限，普通权限下 Dial 直接报错。
func icmpPing(ip string) (int64, bool) {
	start := time.Now()
	conn, err := net.DialTimeout("ip4:icmp", ip, 1200*time.Millisecond)
	if err != nil {
		return -1, false
	}
	defer conn.Close()
	conn.SetDeadline(start.Add(1500 * time.Millisecond))
	id := os.Getpid() & 0xffff
	seq := int(time.Now().UnixNano()>>10) & 0xffff
	pkt := make([]byte, 16)
	pkt[0], pkt[1] = 8, 0 // Echo Request
	binary.BigEndian.PutUint16(pkt[4:6], uint16(id))
	binary.BigEndian.PutUint16(pkt[6:8], uint16(seq))
	copy(pkt[8:], []byte("akdping!"))
	cs := icmpChecksum(pkt)
	pkt[2], pkt[3] = byte(cs>>8), byte(cs)
	if _, err := conn.Write(pkt); err != nil {
		return -1, true
	}
	buf := make([]byte, 256)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return -1, true
		}
		// Windows 原始套接字可能带 IP 头（0x45 开头），Go 部分平台会剥离
		t := buf[0]
		if t == 0x45 && n > 20 {
			t = buf[20]
		}
		if t == 0 { // Echo Reply
			return time.Since(start).Milliseconds(), true
		}
	}
}

func icmpChecksum(b []byte) uint16 {
	var s uint32
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		s += uint32(b[len(b)-1]) << 8
	}
	for s>>16 != 0 {
		s = (s >> 16) + (s & 0xffff)
	}
	return ^uint16(s)
}

// tcpPing：TCP 握手耗时（毫秒），失败返回 -1。port<=0 时依次尝试
// 隧道端口 9999（官方 netstat 实测定案）与常见代理端口。
func tcpPing(ip string, port int) int64 {
	if ip == "" {
		return -1
	}
	ports := []int{port}
	if port <= 0 {
		ports = []int{9999, 5201, 443, 80}
	}
	for _, p := range ports {
		start := time.Now()
		/* 出口钉物理网卡：TUN 起来后节点列表动辄一百多个 IP，只有当前节点在
		   /32 旁路表里，其余的普通拨号会被默认路由吞进隧道 —— 实测一次
		   /api/node/ping 从 4.6s 涨到 22.5s，全是被隧道绕出来的超时。 */
		d := &net.Dialer{Timeout: 1500 * time.Millisecond, Control: directControl}
		conn, err := d.Dial("tcp4", net.JoinHostPort(ip, strconv.Itoa(p)))
		if err != nil {
			continue
		}
		conn.Close()
		return time.Since(start).Milliseconds()
	}
	return -1
}

func (c *Core) nodeList(gameID, areaID int64, line string) ([]any, error) {
	if line == "exip" {
		/* 独享IP线路：game_speed_ip。节点上下线不频繁，缓存 10 分钟，
		   免得每次切线路都重打一次上游。 */
		key := fmt.Sprintf("exip:%d:%d", gameID, areaID)
		if v, ok := exipNodesCache.get(key, exipNodesTTL); ok {
			return v.([]any), nil
		}
		root, err := c.apiCall("POST", c.cfg.URLs.NodesExip, c.nodeRequestBody(gameID, areaID, true))
		if err != nil {
			return nil, err
		}
		nodes := pickNodeArray(root)
		// 官方客户端的友好名（如"华东电信韩国独享1"）是本地生成的：
		// <大区><运营商>独享<N>，N 按 <大区><运营商> 分组从 1 递增。
		// 这里用 ip2region 离线库按入口 IP 同样生成。
		renameExipNodes(nodes, "")
		norm, nerr := c.normalizeNodes(nodes)
		if nerr == nil && len(norm) > 0 {
			exipNodesCache.set(key, norm)
		}
		return norm, nerr
	}
	// 普通线路：反编译 AKKernel 证实的真实契约（type2，官方缓存 <gid>_<sid>_2.txt）：
	//   server_to_node（body {game_id, server_id} + host-ip 头=客户端公网IP），
	//   响应 result.node_new.{one,three} 为节点数组（服务端直接下发友好名）。
	//   403"请重新登录"是会话问题（多端互踢/失效），不是会员门禁；失败时回吐本地缓存。
	// 性能：上游慢（实测 4-20s），采用 stale-while-revalidate——缓存先回立即展示，
	// 后台拉云端更新；无缓存时才阻塞等待上游。
	if cached, ok := c.loadNodeCachePlain(gameID, areaID); ok {
		log.Printf("[node] 先回缓存节点 %d 个 (game %d area %d)，后台刷新中", len(cached), gameID, areaID)
		go c.refreshNodeCache(gameID, areaID)
		return cached, nil
	}
	nodes, err := c.fetchServerNodes(gameID, areaID)
	if err != nil {
		return nil, err
	}
	c.saveNodeCache(gameID, areaID, nodes)
	return nodes, nil
}

// fetchServerNodes：拉取 server_to_node 节点（阻塞）；失败回吐缓存
func (c *Core) fetchServerNodes(gameID, areaID int64) ([]any, error) {
	body := map[string]any{"game_id": gameID, "server_id": areaID}
	root, err := c.apiCallH("POST", c.cfg.URLs.NodesServer, body,
		map[string]string{"host-ip": c.publicIP()})
	if err != nil {
		log.Printf("[node] server_to_node failed: %v (fall back to cache)", err)
		if nodes, ok := c.loadNodeCache(gameID, areaID); ok {
			log.Printf("[node] 回吐本地缓存节点 %d 个 (game %d area %d)", len(nodes), gameID, areaID)
			return nodes, nil
		}
		return nil, err
	}
	nodes, nerr := c.normalizeNodes(pickServerToNode(root))
	if nerr != nil || len(nodes) == 0 {
		// 上游响应结构异常或为空也回退缓存
		if cached, ok := c.loadNodeCache(gameID, areaID); ok {
			return cached, nil
		}
		if nerr != nil {
			return nil, nerr
		}
	}
	return nodes, nil
}

// refreshNodeCache：后台刷新节点缓存（静默失败，不打扰前端展示）
func (c *Core) refreshNodeCache(gameID, areaID int64) {
	nodes, err := c.fetchServerNodes(gameID, areaID)
	if err != nil || len(nodes) == 0 {
		return
	}
	c.saveNodeCache(gameID, areaID, nodes)
	log.Printf("[node] 后台刷新缓存完成 %d 个 (game %d area %d)", len(nodes), gameID, areaID)
}

// nodeCachePath：普通线路节点缓存文件，等价官方 GameDetailsCache 命名
// <game_id>_<server_id>_2.txt（type2 = server_to_node 节点列表），此处存明文 JSON 便于调试。
func (c *Core) nodeCachePath(gameID, areaID int64) string {
	return filepath.Join(c.dataDir, "game", fmt.Sprintf("%d_%d_2.json", gameID, areaID))
}

func (c *Core) saveNodeCache(gameID, areaID int64, nodes []any) {
	if len(nodes) == 0 {
		return
	}
	path := c.nodeCachePath(gameID, areaID)
	os.MkdirAll(filepath.Dir(path), 0o755)
	text, err := json.MarshalIndent(nodes, "", "  ")
	if err != nil {
		return
	}
	os.WriteFile(path, text, 0o644)
}

// loadNodeCachePlain：读缓存节点，不打 cached 标记（stale-while-revalidate 的静默先回）
func (c *Core) loadNodeCachePlain(gameID, areaID int64) ([]any, bool) {
	text, err := os.ReadFile(c.nodeCachePath(gameID, areaID))
	if err != nil {
		return nil, false
	}
	var nodes []any
	if json.Unmarshal(text, &nodes) != nil || len(nodes) == 0 {
		return nil, false
	}
	return nodes, true
}

// loadNodeCache：读缓存节点并给每个节点打 cached 标记（前端提示"缓存数据"）。
func (c *Core) loadNodeCache(gameID, areaID int64) ([]any, bool) {
	text, err := os.ReadFile(c.nodeCachePath(gameID, areaID))
	if err != nil {
		return nil, false
	}
	var nodes []any
	if json.Unmarshal(text, &nodes) != nil || len(nodes) == 0 {
		return nil, false
	}
	for _, item := range nodes {
		if m, ok := item.(map[string]any); ok {
			m["cached"] = true
		}
	}
	return nodes, true
}

// publicIP：本机公网出口 IP（by_area_group_node 的 host_ip 参数），进程内缓存。
// 注意必须用独立 ipMu：调用链处于 route() 持有的全局 mu 之内，再锁 mu 会自死锁。
func (c *Core) publicIP() string {
	c.ipMu.Lock()
	ip := c.publicIPCache
	c.ipMu.Unlock()
	if ip != "" {
		return ip
	}
	for _, u := range []string{"https://api.ipify.org", "https://ip.3322.net"} {
		req, err := http.NewRequest("GET", u, nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", "AKJiaSu/"+c.cfg.ClientVersion)
		client := &http.Client{Timeout: 8 * time.Second}
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 64))
		resp.Body.Close()
		if err != nil {
			continue
		}
		cand := strings.TrimSpace(string(body))
		if net.ParseIP(cand) != nil {
			c.ipMu.Lock()
			c.publicIPCache = cand
			c.ipMu.Unlock()
			return cand
		}
	}
	return ""
}

// normalizeNodes：批处理端点响应只有 {node_name, delay, packet, node_ip_list}，
// 归一化出前端与加速链路依赖的 node_id / node_ip / node_name
func (c *Core) normalizeNodes(nodes []any) ([]any, error) {
	if nodes == nil {
		return nil, errors.New("节点列表响应结构未知（无数组字段）")
	}
	for i, item := range nodes {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if pickStr(m, []string{"node_id", "id", "nodeId"}) == "" {
			m["node_id"] = i + 1
		}
		if pickStr(m, []string{"node_ip", "ip", "ip_addr", "nodeIp"}) == "" {
			if arr, ok2 := m["node_ip_list"].([]any); ok2 && len(arr) > 0 {
				m["node_ip"] = asString(arr[0])
			}
		}
		if pickStr(m, []string{"node_name", "name", "nodeName"}) == "" {
			m["node_name"] = pickStr(m, []string{"node_ip", "ip"})
		}
	}
	return nodes, nil
}

// nodeFill：字段名候选与 api_node.c 的 akd_node_fill 一致
type NodeInfo struct {
	NodeID    int64
	NodeName  string
	NodeIP    string
	MachineID string
	TCPPort   int64
	UDPPort   int64
}

func nodeFill(node map[string]any) NodeInfo {
	idKeys := []string{"node_id", "id", "nodeId"}
	var id int64 = -1
	for _, k := range idKeys {
		if v, ok := node[k]; ok && v != nil {
			id = asInt64(v, -1)
			break
		}
	}
	return NodeInfo{
		NodeID:    id,
		NodeName:  pickStr(node, []string{"node_name", "name", "nodeName"}),
		NodeIP:    pickStr(node, []string{"node_ip", "ip", "ip_addr", "nodeIp"}),
		MachineID: pickStr(node, []string{"MachineId", "machine_id", "machineId"}),
		TCPPort:   pickInt(node, []string{"tcp_port", "tcpPort", "port"}, 0),
		UDPPort:   pickInt(node, []string{"udp_port", "udpPort"}, 0),
	}
}

func (c *Core) findNode(gameID, areaID, nodeID int64, line string) (NodeInfo, error) {
	nodes, err := c.nodeList(gameID, areaID, line)
	if err != nil {
		return NodeInfo{}, err
	}
	for _, item := range nodes {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		n := nodeFill(m)
		if nodeID <= 0 || n.NodeID == nodeID {
			if n.NodeIP == "" {
				return NodeInfo{}, errors.New("节点缺少 node_ip 字段，请抓包校准")
			}
			return n, nil
		}
	}
	return NodeInfo{}, errors.New("未找到指定节点，请刷新节点列表")
}

// autoPickNode：全区服加速（node_id=0）时按实测延迟自动选节点。
// 与官方等价：官方对全区服游戏不让用户挑节点，客户端对候选节点探测后择优
// （官方日志：橡胶强盗 8 次加速 nodeid 均不同）。候选取列表前 10 个并发探测，
// ICMP 优先、TCP 握手回退（probeDelay）；全部失败时回落列表第一个，
// 行为退化为旧 findNode(nodeID<=0) 的语义。
func (c *Core) autoPickNode(gameID, areaID int64, line string) (int64, error) {
	nodes, err := c.nodeList(gameID, areaID, line)
	if err != nil {
		return 0, err
	}
	type cand struct {
		id  int64
		ip  string
		lat int64
	}
	var list []cand
	for _, item := range nodes {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		n := nodeFill(m)
		if n.NodeID <= 0 || n.NodeIP == "" {
			continue
		}
		list = append(list, cand{id: n.NodeID, ip: n.NodeIP, lat: -1})
		if len(list) >= 10 {
			break
		}
	}
	if len(list) == 0 {
		return 0, errors.New("该区服暂无可加速节点，请刷新后重试")
	}
	var wg sync.WaitGroup
	for i := range list {
		wg.Add(1)
		go func(j int) {
			defer wg.Done()
			list[j].lat = probeDelay(list[j].ip)
		}(i)
	}
	wg.Wait()
	best := list[0]
	for _, x := range list[1:] {
		if x.lat >= 0 && (best.lat < 0 || x.lat < best.lat) {
			best = x
		}
	}
	log.Printf("[accel] 全区服自动选节点 game %d area %d → node %d (%s) %dms，候选 %d 个",
		gameID, areaID, best.id, best.ip, best.lat, len(list))
	return best.id, nil
}

/* ---------------------------------------------------------------- 加速 */

func (c *Core) identityBody() map[string]any {
	return map[string]any{
		// appType=2：官方客户端 MITM 抓包实测
		"appType":   2,
		"channelId": numField(c.cfg.ChannelNumber),
		"netbarId":  c.cfg.NetBarID,
		"guid":      c.ro().GUID,
		"version":   c.cfg.ClientVersion,
		"token":     c.ro().Session.Token,
		"userId":    c.ro().Session.UID,
		"userType":  c.ro().Session.UserType,
	}
}

// accelVerify：加速鉴权（verify/accelerate）。
// 请求体字段按反编译 AKKernel 0x100df480 逐字段对齐：
// appType/userId/token/userType/channelId/netbarId/guid/nodeId/nodeIp/nodeName/
// nodeMachineId/version/publicIp/osVersion/gameId/gameName/gameAreaId/mode/sign。
// appType：2=模拟器/主机端（默认，MITM 抓包定案）；1=PC 端客户端游戏
// （橡胶强盗等 Steam 游戏 appType=2 会被服务端拒「暂无权限」）。
// 注意：mode 为加速模式（默认 0）；sign 已按官方 FUN_1007d150 逆向实现
// （key+value 顺序拼接，字符串空则跳过，无哈希）。
func (c *Core) accelVerify(gameID, areaID, nodeID int64, n NodeInfo, gameName string, appType int64) (string, string, error) {
	body := c.identityBody()
	if appType <= 0 {
		appType = 2
	}
	body["appType"] = appType
	body["userId"] = c.state.Session.UID
	body["token"] = c.state.Session.Token
	// userType=1：官方抓包定案（与登录响应 user_type=0 不同，此处为客户端加速类型）
	body["userType"] = 1
	body["channelId"] = c.cfg.ChannelNumber
	body["netbarId"] = c.cfg.NetBarID
	body["guid"] = c.state.GUID
	body["nodeId"] = n.NodeID
	body["nodeIp"] = n.NodeIP
	body["nodeName"] = n.NodeName
	body["nodeMachineId"] = n.MachineID
	body["version"] = c.cfg.ClientVersion
	body["publicIp"] = ""
	// osVersion 与 version 同值（官方抓包实测，非 "Windows"）
	body["osVersion"] = c.cfg.ClientVersion
	body["gameId"] = gameID
	body["gameName"] = gameName
	body["gameAreaId"] = areaID
	// mode：官方常量 4（重放实验定案：mode=0 报"请求参数错误"，mode=4 通过）
	const accelMode = 4
	body["mode"] = accelMode // 官方 body 为数字类型（抓包）
	// sign：对齐官方 FUN_1007d150 —— 16 字段按序，每节点 "key=value"，
	// 末尾接盐后经 FUN_1001cb90 取哈希，再 toupper 成 32 位十六进制。
	// 【已证实】FUN_1001cb90 即 MD5：其机器码调用 0x1001c3d0 / 0x1001c4d0，
	// 紧邻 MD5 初始化魔数（0x67452301/0xefcdab89/0x98badcfe/0x10325476 @0x1001c719）
	// 与 K 表（0xd76aa478… @0x1001bb29）；SHA-1 第五魔数 0xc3d2e1f0 与 SHA-256 全部缺失。
	// 【已破解·实测对齐抓包样本】签名 = MD5( 各字段按 key 升序 "key=value&" 依次拼接 + 盐 ).ToUpper()
	//
	// 逆向依据（AKKernel.dll，32 位，imageBase 0x10000000）：
	//  · 签名函数 FUN_1007d150(uint *param_1, int param_2)：把 param_2 扁平结构体
	//    （16 个字段，偏移 0x04/0x08/0x0c/0x10/…/0x44，0x30 跳过）逐条插入
	//    std::map<std::string,std::string>（FUN_1008e5b0），空串字段跳过。
	//  · 迭代该 map —— std::map 即按键升序（字典序），与插入顺序无关。
	//  · 每个节点追加 key + DAT_10134870('=') + value + DAT_1013485c('&')。
	//  · 末尾追加盐，长度 0x24=36，由 0x1013a130 处 32 字节字面量 + 硬编码 "6664" 组成：
	//        movaps xmm0,[0x1013a130] / movaps xmm0,[0x1013a140] / mov [ebp-2c],"6664"
	//    => key=FDD28305FE51466992E576C626C76664
	//    （此前 "…pp…vvv4" 是脱敏占位；只取 32 字节字面量也不完整，末尾少了 "6664"。）
	//  · FUN_10004060 经机器码确认为 std::string::assign（纯拷贝，无变换）。
	//  · FUN_1001cb90 为 MD5 封装（MD5 魔数与 K 表位于 0x1001c719 / 0x1001bb29，
	//    SHA-1 第五魔数与 SHA-256 常量缺失）。
	//  · URL 路径不参与签名：抓包中 /client/num 与 /verify/accelerate 的
	//    body 与 sign 完全相同。
	//
	// 实测①：对抓包样本计算得 4EE28A2615AC14183006637726CF1588，与线上 sign 逐字符一致。
	// 实测②：Frida 注入真实 AK.exe，在 FUN_1001cb90（fastcall: ecx=out, edx=data）
	//   上取 edx，得到运行时真实输入串，其形态为
	//     channelId=…&gameAreaId=…&gameId=…&gameName=…&guid=…&mode=…&netbarId=…
	//     &nodeId=…&nodeMachineId=…&nodeName=…&osVersion=…&token=…&userId=…
	//     &userType=…&version=…&key=FDD28305FE51466992E576C626C76664
	//   直接印证：字典序、k=v& 重复、盐值与拼接方式（末尾无额外分隔符）。
	signMap := make(map[string]string, 16)
	if v := c.state.Session.UID; v != "" {
		signMap["userId"] = v
	}
	if v := c.state.Session.Token; v != "" {
		signMap["token"] = v
	}
	signMap["userType"] = "1" // 与 body userType=1 一致（抓包样本验证）
	if v := c.cfg.ChannelNumber; v != "" {
		signMap["channelId"] = v
	}
	if v := c.cfg.NetBarID; v != "" {
		signMap["netbarId"] = v
	}
	if v := c.state.GUID; v != "" {
		signMap["guid"] = v
	}
	signMap["nodeId"] = strconv.FormatInt(n.NodeID, 10)
	if v := n.NodeIP; v != "" {
		signMap["nodeIp"] = v
	}
	if v := n.NodeName; v != "" {
		signMap["nodeName"] = v
	}
	if v := n.MachineID; v != "" {
		signMap["nodeMachineId"] = v
	}
	if v := c.cfg.ClientVersion; v != "" {
		signMap["version"] = v
	}
	signMap["osVersion"] = c.cfg.ClientVersion
	signMap["gameId"] = strconv.FormatInt(gameID, 10)
	if v := gameName; v != "" {
		signMap["gameName"] = v
	}
	signMap["gameAreaId"] = strconv.FormatInt(areaID, 10)
	signMap["mode"] = strconv.Itoa(accelMode)

	// std::map 迭代顺序 = key 升序；每段以 '&' 结尾，末尾再接盐（无额外分隔符）
	const signSalt = "key=FDD28305FE51466992E576C626C76664"
	signKeys := make([]string, 0, len(signMap))
	for k := range signMap {
		signKeys = append(signKeys, k)
	}
	sort.Strings(signKeys)
	var signRaw strings.Builder
	for _, k := range signKeys {
		signRaw.WriteString(k)
		signRaw.WriteByte('=')
		signRaw.WriteString(signMap[k])
		signRaw.WriteByte('&')
	}
	signRaw.WriteString(signSalt)
	sum := md5.Sum([]byte(signRaw.String()))
	body["sign"] = strings.ToUpper(hex.EncodeToString(sum[:]))
	_ = body["user_account"]
	_ = body["login_token"]

	log.Printf("[verify] body=%s", func() string { b, _ := json.Marshal(body); return string(b) }())
	root, err := c.apiCall("POST", c.cfg.URLs.Verify, body)
	if err != nil {
		return "", "", err
	}
	scope := unwrap(root)
	/* 只记字段名、不记值。排障要用：UDP 数据面的 token 取的是 SocksPass，
	   而 ak7 抓包里 token 等于 9997 端口的 spy 密码。如果响应里还有第二个
	   密码字段（比如 udp_password / spy_pass），这里一眼就能看出来；没有，
	   就说明 token 只能是它。 */
	if scope != nil {
		keys := make([]string, 0, len(scope))
		for k := range scope {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		log.Printf("[verify] 响应字段：%s", strings.Join(keys, ","))
	}
	user := pickStr(scope, []string{"user"})
	pass := pickStr(scope, []string{"password"})
	if pn := pickStr(scope, []string{"process_name"}); pn != "" {
		/* 原端 WFP 就是按这份名单挑流量的；这里先记下来，用于在状态里区分
		   "游戏进程发的 UDP" 和 Xbox Game Bar / Steam 这些噪声（proclist.go）。 */
		setGameProcs(pn)
		names, any := gameProcSnapshot()
		log.Printf("[verify] 进程名单 %d 项（通配=%v）", len(names), any)
	}
	if user == "" && pass == "" {
		return "", "", errors.New("加速鉴权未返回节点账号密码，请抓包校准响应字段")
	}
	return user, pass, nil
}

/* ---------------------------------------------------------------- 加速目标设备 */

// macIPAt：MAC -> 当前 IP 的小缓存（每次 SOCKS 连接都读 ARP 太贵）
var (
	macIPMu sync.Mutex
	macIPAt = map[string]macIPEntry{}
)

type macIPEntry struct {
	ip string
	at time.Time
}

// macIPResolve：MAC -> 当前 IP（10s 缓存，每次 SOCKS 连接都读 ARP 太贵）。
// 只用 macIPMu，不碰 c.mu —— 这样在已持 c.mu 的调用链里也能安全使用。
func macIPResolve(mac string) string {
	if mac == "" {
		return ""
	}
	macIPMu.Lock()
	e, ok := macIPAt[mac]
	macIPMu.Unlock()
	if ok && e.ip != "" && time.Since(e.at) < 10*time.Second {
		return e.ip
	}
	if ip := deviceIPByMAC(mac); ip != "" {
		macIPMu.Lock()
		macIPAt[mac] = macIPEntry{ip: ip, at: time.Now()}
		macIPMu.Unlock()
		return ip
	}
	return ""
}

// deviceTargetIP：这台设备此刻的 IP（绑定 MAC 时按 ARP 实时解析）。
// 纯读取、不持 c.mu，statusData 也能用。
func deviceTargetIP(a Accel) string {
	if ip := macIPResolve(a.DeviceMAC); ip != "" {
		return ip
	}
	return a.DeviceIP
}

// accelTargetIPLocked：当前加速设备的实时 IP。调用方必须已持有 c.mu。
func (c *Core) accelTargetIPLocked() string {
	return deviceTargetIP(c.state.Accel)
}

// resolveAccelDevice：把请求里的 device_key/device_mac/device_ip 解析成设备信息。
// 设备表里找不到也要能绑定：key 本身就是 MAC 时直接拿来用，IP 等下发导流时
// 再按 ARP 解析（主机开机、DHCP 换 IP 都不影响绑定关系）。
func (c *Core) resolveAccelDevice(body map[string]any) DeviceInfo {
	ref := asString(body["device_key"])
	if ref == "" {
		ref = asString(body["device_mac"])
	}
	if ref == "" {
		ref = asString(body["device_ip"])
	}
	if d := deviceFind(ref); d != nil {
		return *d
	}
	ip := strings.TrimSpace(asString(body["device_ip"]))
	mac := strings.TrimSpace(asString(body["device_mac"]))
	if mac == "" && looksLikeMAC(ref) {
		mac = ref
	}
	if ip == "" && mac != "" {
		ip = macIPResolve(mac)
	}
	if ip == "" && mac == "" {
		return DeviceInfo{}
	}
	info := DeviceInfo{
		Key: deviceKey(mac, ip), IP: ip, MAC: mac,
		Name: strings.TrimSpace(asString(body["device_name"])),
		Kind: normalizeKind(asString(body["device_kind"])), Manual: true,
	}
	// 用户以前给它起过名字/定过类型，优先沿用
	if m, ok := c.state.Devices[info.Key]; ok {
		if info.Name == "" {
			info.Name = m.Name
		}
		if info.Kind == "" {
			info.Kind = normalizeKind(m.Kind)
		}
	}
	return info
}

// looksLikeMAC：形如 aa:bb:cc:dd:ee:ff
func looksLikeMAC(s string) bool {
	return len(s) == 17 && strings.Count(s, ":") == 5
}

// accelSetDevice：运行中切换加速设备（不重建隧道，只改导流目标与白名单）
func (c *Core) accelSetDevice(body map[string]any) (map[string]any, error) {
	if !c.state.Accel.Running {
		return nil, errors.New("当前未在加速")
	}
	dev := c.resolveAccelDevice(body)
	if dev.IP == "" && dev.MAC == "" {
		return nil, errors.New("请指定要加速的设备")
	}
	a := &c.state.Accel
	a.DeviceKey, a.DeviceIP, a.DeviceMAC = dev.Key, dev.IP, dev.MAC
	a.DeviceName, a.DeviceKind = dev.Name, dev.Kind
	c.saveState()
	macIPMu.Lock()
	delete(macIPAt, a.DeviceMAC) // 换设备了，旧的 MAC->IP 缓存必须失效
	macIPMu.Unlock()
	ip := c.accelTargetIPLocked()
	info := c.applyDivert(ip, a.NodeIP)
	log.Printf("[accel] 加速设备切换为 %s (%s)，导流=%s", dev.Name, ip, info.Mode)
	return map[string]any{"device_ip": ip, "device_name": dev.Name, "forward": info}, nil
}

// deviceMarkAPI：POST /api/devices/mark {key|ip, name?, kind?}
// 只改请求里出现的字段（改类型不会把已起的名字冲掉）；两者都为空 = 清除标记。
func (c *Core) deviceMarkAPI(body map[string]any) (map[string]any, error) {
	key := strings.ToLower(strings.TrimSpace(asString(body["key"])))
	if key == "" {
		if d := deviceFind(asString(body["ip"])); d != nil {
			key = d.Key
		}
	}
	if key == "" {
		return nil, errors.New("缺少设备标识")
	}
	if c.state.Devices == nil {
		c.state.Devices = map[string]DeviceMark{}
	}
	m := c.state.Devices[key] // 以现有标记为底，做局部更新
	if v, ok := body["name"]; ok {
		m.Name = strings.TrimSpace(asString(v))
	}
	if v, ok := body["kind"]; ok {
		kind := strings.TrimSpace(asString(v))
		if kind != "" && !validKind(kind) {
			return nil, errors.New("不支持的设备类型")
		}
		m.Kind = kind
	}
	/* 与自动识别完全相同的"标记"没有信息量：当成清除，否则界面会一直挂着
	   「已标记」，而用户其实什么都没改。*/
	dev := deviceFind(key)
	sameAsAuto := dev != nil &&
		strings.EqualFold(m.Name, dev.Hostname) &&
		m.Kind != "" && normalizeKind(m.Kind) == normalizeKind(dev.Guess)
	if (m.Name == "" && m.Kind == "") || sameAsAuto {
		delete(c.state.Devices, key)
	} else {
		m.UpdatedAt = time.Now().Unix()
		c.state.Devices[key] = m
	}
	log.Printf("[device] 标记 %s -> name=%q kind=%q", key, m.Name, m.Kind) // 正在加速的正是这台设备时，把名字/类型同步过去（详情页标签要跟着变）
	if c.state.Accel.Running && strings.EqualFold(c.state.Accel.DeviceKey, key) {
		c.state.Accel.DeviceName, c.state.Accel.DeviceKind = m.Name, m.Kind
	}
	c.saveState()
	devSetMarks(c.state.Devices)
	return devicesAPI(), nil
}

/* ---------------------------------------------------------------- 节点预热建连 */

/*
warmNode：加速一启动就向节点握手一次（对齐原端 AccelCore 的 [socks5 master connect]）。

原端在"点下加速"时即连 node_ip:9999 并完成认证，连上才算加速开始；失败会
[socks5 master retry] 并当场报错。我们早期是懒加载——等设备第一条流量进来才
dialNode，于是节点不可达时界面照样显示"加速中"，玩家进游戏才发现连不上，
属于最难查的那类假象故障。

这里只验通路：握手成功立即关闭，真实数据连接仍由流量触发。结果写进 state
并在 status 暴露（node_warm_ms / node_warm_err）。
*/
// warmResult：一次节点握手的结论
type warmResult struct {
	ms  int64
	err error
	at  int64
}

// warmDial：真正去连节点做一次 SOCKS 握手，只回传结论，不碰任何共享状态。
func warmDial(a Accel) warmResult {
	t0 := time.Now()
	conn, err := dialNode(a.NodeIP, int(a.TCPPort), a.SocksUser, a.SocksPass)
	if err == nil {
		conn.Close()
	}
	return warmResult{ms: time.Since(t0).Milliseconds(), err: err, at: t0.Unix()}
}

// applyWarm：把握手结论写回状态（调用方必须已持 op）。
// 握手期间可能已停止加速或换了节点：只有仍指向同一节点时才写，
// 否则会把 A 节点的失败记到 B 节点头上。
func (c *Core) applyWarm(nodeIP string, r warmResult) {
	if !c.state.Accel.Running || c.state.Accel.NodeIP != nodeIP {
		return
	}
	c.state.Accel.WarmMS = r.ms
	c.state.Accel.WarmAt = r.at
	if r.err != nil {
		c.state.Accel.WarmErr = r.err.Error()
		log.Printf("[warm] 节点 %s 握手失败（%dms）：%v", nodeIP, r.ms, r.err)
	} else {
		c.state.Accel.WarmErr = ""
		log.Printf("[warm] 节点 %s 握手成功 %dms（账密有效、端口可达）", nodeIP, r.ms)
	}
	c.saveState()
	c.publishSnap()
}

/*
warmNodeSync：加速启动流程里的同步预热。

	启动接口返回给前端之前就把「节点到底通不通」问清楚 —— 否则前端进度条走完、
	详情页显示"加速中"，而后端其实还在后台试探节点，这就是前后端进度不一致的来源。

	最长只等 wait：超过就交给后台继续等（拿到 op 再写回），接口照常返回 ready=pending。
	调用方（accelStart）此时已经持有 op，所以这里绝不能再 beginOp —— opSem 不可重入。
*/
func (c *Core) warmNodeSync(wait time.Duration) (int64, string, bool) {
	a := c.ro().Accel
	if !a.Running || a.NodeIP == "" || a.TCPPort <= 0 {
		return 0, "", true
	}
	ch := make(chan warmResult, 1)
	go func() { ch <- warmDial(a) }()

	select {
	case r := <-ch:
		c.applyWarm(a.NodeIP, r)
		if r.err != nil {
			return r.ms, r.err.Error(), true
		}
		return r.ms, "", true
	case <-time.After(wait):
		go func() {
			r := <-ch
			if !c.beginOp(10 * time.Second) {
				return
			}
			defer c.endOp()
			c.applyWarm(a.NodeIP, r)
		}()
		return 0, "", false
	}
}

// warmNode：后台预热（不阻塞调用方）。自己拿 op。
func (c *Core) warmNode() {
	a := c.ro().Accel // 快照读取：握手几秒，绝不能占着状态
	if !a.Running || a.NodeIP == "" || a.TCPPort <= 0 {
		return
	}
	r := warmDial(a)

	/* 握手完成后才去拿写权限：本函数是 `go` 出去的独立 goroutine，
	   拿不到就放弃这次写回（下一次加速会重新握手），绝不阻塞别的东西。 */
	if !c.beginOp(20 * time.Second) {
		log.Printf("[warm] 节点 %s:%d 握手结果 %dms，但状态正忙未写回（%v）", a.NodeIP, a.TCPPort, r.ms, r.err)
		return
	}
	defer c.endOp()
	c.applyWarm(a.NodeIP, r)
}

func (c *Core) accelStart(body map[string]any) (map[string]any, error) {
	if !c.loggedIn() {
		return nil, errors.New("未登录")
	}
	/* 分流计数按「本次加速」统计：每次开始加速归零，status 里的
	   split_direct / split_tunnel 才是这次会话的真实形状。 */
	socksDirectN.Store(0)
	socksTunnelN.Store(0)
	gameID := asInt64(body["game_id"], 0)
	areaID := asInt64(body["area_id"], 0)
	nodeID := asInt64(body["node_id"], 0)
	gameName := asString(body["game_name"])
	areaName := asString(body["area_name"])
	line := asString(body["line"])
	if line != "exip" {
		line = "normal"
	}
	if gameID <= 0 {
		return nil, errors.New("缺少 game_id")
	}
	/* node_id=0 = 全区服加速（官方规则，原端 UI 文案证据）：
	   「当前为全区服加速，无需选择区服节点……如需手动选择节点，请切换到单服加速」。
	   官方日志证据：橡胶强盗（全区服）8 次加速 nodeid 各不相同（6070/5809/5806…）——
	   官方客户端就是 2086 探测候选节点后自动择优。选点动作在下方 resolveNode 闭包里，
	   与 verify 共用 token 续期重试（nodeList 上游 403 同样是会话问题）。 */

	/* OpenWrt 端没有"游戏进程"可识别（原 Windows 端靠 process_name 匹配），
	   改为按「目标设备」识别流量：加速时就指定这台设备，节点隧道只服务它。 */
	dev := c.resolveAccelDevice(body)

	/* 同一时间只允许一项加速（与原端一致）。这里区分两种情况：
	   1) 目标完全相同 —— 用户重复点了同一个「加速」：幂等返回，绝不重建隧道
	      （重建会让正在跑的游戏当场断线，还会给服务端发一对假的 stop/start）；
	   2) 目标不同 —— 切换加速。原端先弹「切换加速可能导致在运行游戏掉线」，
	      确认后由客户端把旧项正常结束（上报时长/流量）再起新项。
	      旧实现直接覆盖 c.state.Accel，旧项的 ReportStop 从不发出、累计时长
	      也不入账，服务端看到的是一个"没有终点的加速"。 */
	var switchedFrom map[string]any
	if cur := c.ro().Accel; cur.Running {
		sameTarget := cur.GameID == gameID && cur.AreaID == areaID &&
			cur.Line == line && cur.DeviceKey == dev.Key &&
			/* 全区服（node_id=0）不指定节点：同游戏/区服/线路/设备即视为同一目标，
			   重复点「加速」绝不重建隧道（节点由后端自动选，两次可能不同，属正常） */
			(nodeID <= 0 || cur.NodeID == nodeID)
		if sameTarget {
			return map[string]any{
				"noop":        true,
				"already":     true,
				"node_id":     cur.NodeID,
				"node_name":   cur.NodeName,
				"node_ip":     cur.NodeIP,
				"tcp_port":    cur.TCPPort,
				"socks_port":  c.cfg.SocksPort,
				"device_ip":   deviceTargetIP(cur),
				"device_name": cur.DeviceName,
				"warm_ms":     cur.WarmMS,
				"warm_err":    cur.WarmErr,
				"ready":       cur.WarmErr == "" && c.socksRunning(),
			}, nil
		}
		switchedFrom = map[string]any{
			"game_id":   cur.GameID,
			"game_name": cur.GameName,
			"area_name": cur.AreaName,
			"node_name": cur.NodeName,
			"elapsed":   max64(time.Now().Unix()-cur.StartedAt, 0),
		}
		log.Printf("[accel] 切换加速：%s(%d) → %s(%d)，先结算旧项",
			cur.GameName, cur.GameID, gameName, gameID)
		if _, err := c.accelStop(); err != nil {
			log.Printf("[accel] 切换时结束旧项失败：%v", err)
		}
	}

	/* 会员门禁前置（官方等价行为）：非免费时段且无可用会员时长时，官方客户端
	   根本不发加速请求，直接弹 common_box_main_accel_recharge_title
	   「你暂无会员时长，不能加速该游戏」（按钮「购买时长」）。
	   akd 之前把上游 verify/accelerate 的 code=400"暂无权限"原样透传给前端，
	   用户看到的是一句没头没脑的「暂无权限」（2026-11-03 17:14 Apex 实测）。
	   免费时段（北京时间 00:00-14:00）不拦：官方走「恢复计时并开始加速」。 */
	if !inFreeWindow() && !vipUsable(c.ro().Session) {
		log.Printf("[accel] 拒绝加速：非免费时段且会员时长不可用（vip_expire=%q left_minute=%d）",
			c.ro().Session.VipExpire, c.ro().Session.LeftMinute)
		return nil, errors.New("你暂无会员时长，不能加速该游戏")
	}

	/* 选节点：node_id=0（全区服）按实测延迟自动择优（官方等价行为）；
	   nodeList/verify 的上游 403 都是会话问题，统一走 token 续期重试 */
	pickedID := nodeID
	resolveNode := func() (NodeInfo, error) {
		if pickedID <= 0 {
			id, e := c.autoPickNode(gameID, areaID, line)
			if e != nil {
				return NodeInfo{}, e
			}
			pickedID = id
		}
		return c.findNode(gameID, areaID, pickedID, line)
	}
	node, err := resolveNode()
	if err != nil && isAuthErr(err) {
		// token 过期自愈：免密续期（官方 RefreshToken 同机制）后重试一次
		if rerr := c.renewToken(); rerr == nil {
			node, err = resolveNode()
		} else {
			log.Printf("[auth] 加速选节点失败后续期未果：%v", rerr)
		}
	}
	if err != nil {
		return nil, err
	}
	socksUser, socksPass, err := c.accelVerify(gameID, areaID, node.NodeID, node, gameName,
		asInt64(body["app_type"], asInt64(body["appType"], 0)))
	if err != nil && isAuthErr(err) {
		// token 过期自愈：免密续期（官方 RefreshToken 同机制）后重试一次
		if rerr := c.renewToken(); rerr == nil {
			socksUser, socksPass, err = c.accelVerify(gameID, areaID, node.NodeID, node, gameName,
				asInt64(body["app_type"], asInt64(body["appType"], 0)))
		} else {
			log.Printf("[auth] 加速鉴权失败后续期未果：%v", rerr)
		}
	}
	if err != nil {
		/* 兜底映射：本地会员态判定漏网（如缓存过期）而上游仍以 code=400
				   "暂无权限" 拒绝时，翻成官方文案。注意不能见"暂无权限"就翻——
				   appType 传错（模拟器/PC 端）上游也报同样的词，那属于参数 bug，
		           得保留原文好排查。 */
		if strings.Contains(err.Error(), "暂无权限") && !vipUsable(c.ro().Session) {
			err = errors.New("你暂无会员时长，不能加速该游戏")
		}
		return nil, err
	}

	c.state.Accel = Accel{
		Running:  true,
		GameID:   gameID,
		AreaID:   areaID,
		NodeID:   node.NodeID,
		GameName: gameName,
		AreaName: areaName,
		NodeName: node.NodeName,
		NodeIP:   node.NodeIP,
		AppType:  asInt64(body["app_type"], asInt64(body["appType"], 0)),
		// 节点隧道端口 9999（官方 netstat 实测定案：TCP 连 node_ip:9999，443 被拒）
		TCPPort:   max64(node.TCPPort, 9999),
		Line:      line,
		StartedAt: time.Now().Unix(),
		SocksUser: socksUser,
		SocksPass: socksPass,

		DeviceKey:  dev.Key,
		DeviceIP:   dev.IP,
		DeviceMAC:  dev.MAC,
		DeviceName: dev.Name,
		DeviceKind: dev.Kind,
	}
	c.state.gameStat(gameID).LastAccelAt = time.Now().Unix()
	atomic.StoreInt64(&c.bytesUp, 0)
	atomic.StoreInt64(&c.bytesDown, 0)
	c.saveState()
	c.publishSnap() // 立刻让 status/详情页看到"加速中"，后面还有上报和导流要做

	// 启动本地 SOCKS5 隧道（C 版 enable_socks 门控在 OpenWrt 由 rpc 配置；
	// Windows 核心以 socks_port>0 为启用条件，置 0 可禁用）
	if c.cfg.SocksPort > 0 {
		if err := c.socksStart(); err != nil {
			c.state.Accel.Running = false
			c.state.Accel.NodeIP = ""
			c.state.Accel.TCPPort = 0
			c.state.Accel.SocksUser = ""
			c.state.Accel.SocksPass = ""
			c.saveState()
			return nil, err
		}
	}

	/* 上报加速开始（data-api /send/start）。
	   字段集不能复用 identityBody：这个接口服务端映射的是 ClientStartNum，
	   ClientType/ClientId/UserId 都是 required，缺一个就整单 400
	   （"Field validation for 'ClientType' failed on the 'required' tag"）。
	   以前这里就是复用 identityBody，于是每次加速都在静默失败 ——
	   客户端显示"加速中"，服务端根本没收到这次加速，两边的进度自然对不上。
	   字段按 C 版 akd_accel_report_start 对齐。 */
	st := c.ro().Session
	report := map[string]any{
		"ClientType":   numField(c.cfg.ClientType),
		"client_type":  numField(c.cfg.ClientType),
		"ClientId":     st.UID,
		"UserId":       st.UID,
		"user_account": st.Account,
		"guid":         c.ro().GUID,
		"gameId":       gameID,
		"gameid":       gameID,
		"gameName":     gameName,
		"gameAreaId":   areaID,
		"nodeId":       node.NodeID,
		"nodeIp":       node.NodeIP,
		"nodeName":     node.NodeName,
		"gamestatus":   1,
		"version":      c.cfg.ClientVersion,
	}
	reportOK := true
	if _, err := c.apiCall("POST", c.cfg.URLs.ReportStart, report); err != nil {
		reportOK = false
		log.Printf("[warn] report start 失败（服务端未记录本次加速）：%v", err)
	} else {
		log.Printf("[accel] 服务端已记录加速开始：%s / %s", gameName, node.NodeName)
	}

	// 与原客户端一致：加速启动即同步时长状态；免费时段发「恢复」，其余发「启动」
	tstatus := int64(0)
	if inFreeWindow() {
		tstatus = 2
	}
	if _, err := c.setTiming(tstatus); err != nil {
		log.Printf("[warn] vip_time start: %v", err)
	}

	// 把「这台设备」的流量导进隧道（OpenWrt 上真正生效的一步；环境不具备时只出计划）
	macIPMu.Lock()
	delete(macIPAt, c.state.Accel.DeviceMAC)
	macIPMu.Unlock()
	devIP := c.accelTargetIPLocked()
	/* 先算「这次要导进隧道的目标集」：按游戏下发的 route_table_new
	   （对齐原端），第一次加速该游戏时并上境外兜底，运行中自动收敛。
	   这一步必须在 applyDivert 之前，否则 TUN 起来时还不知道该加哪些路由。 */
	resetLearned()
	c.prepareGameRoute(gameID)
	div := c.applyDivert(devIP, node.NodeIP)
	c.startRouteDrain(gameID)
	c.startPeerWatch(gameID)
	if devIP == "" {
		log.Printf("[accel] 本次加速未绑定设备，隧道不限制来源（建议在设备页选定主机）")
	}
	/* 换节点了，上一个节点的 UDP 能力结论作废；随后后台实测一次，
	   确认能过 UDP 才允许把数据面从 REDIRECT 升级到 TUN。 */
	c.resetUDPCap()

	/* 关键：返回前同步确认节点是否真的通。
	   以前这里是 `go c.warmNode()` —— 接口秒回"加速成功"，前端进度条走完、
	   详情页显示加速中，几秒后才发现节点握手失败，前端却不会自己翻脸，
	   于是用户在"已加速"的界面上玩着一个没接通的隧道。这就是前后端进度不一致。
	   现在最多等 2.5s：拿到结论就带着真实结果返回，拿不到标记 pending 交给后台。 */
	warmMS, warmErr, warmDone := c.warmNodeSync(2500 * time.Millisecond)
	ready := warmDone && warmErr == ""

	/* 握手本身就是一次到节点的 TCP RTT，与 probeHost 量的是同一条链路。
	   先把它当作首帧的「实时延迟」，详情页一打开就有数；随后后台三连发精化。 */
	if ready && warmMS > 0 {
		linkMu.Lock()
		if linkCur.GameID != gameID || linkCur.At.IsZero() {
			linkCur = linkSnapshot{
				Local:  probeStat{Ping: warmMS, Loss: 0},
				Remote: noStat,
				At:     time.Now(),
				GameID: gameID,
			}
		}
		linkMu.Unlock()
	}
	go c.sampleLink()   // 精化采样（不阻塞返回）
	go c.autoProbeUDP() // UDP 数据面能力实测
	heartStart(c)       // 2086/UDP 心跳+探测（9559 协议，2026-11-03 抓包定案）

	return map[string]any{
		"node_id":     node.NodeID,
		"node_name":   node.NodeName,
		"node_ip":     node.NodeIP,
		"tcp_port":    c.state.Accel.TCPPort,
		"socks_port":  c.cfg.SocksPort,
		"device_ip":   devIP,
		"device_name": c.state.Accel.DeviceName,
		"forward":     div,
		/* 启动结果的真实性：ready=false 时前端必须说"还在校验"，不能报"加速成功" */
		"ready":         ready,
		"pending":       !warmDone,
		"warm_ms":       warmMS,
		"warm_err":      warmErr,
		"switched_from": switchedFrom,
		/* 服务端是否记下了这次加速（false = 上游 400/超时，时长与流量统计会缺） */
		"report_ok": reportOK,
	}, nil
}

func (c *Core) accelStop() (string, error) {
	was := c.state.Accel.Running
	if was {
		/* 停止上报（data-api /send/yb_stop_speed_data）。
		   【逆向定案 2026-11-04】AKKernel.dll FUN_100808a0（kernel\Accel.cpp:0x5bf，
		   "report stop accel failed : %s" 的装配函数）：真实契约为 {type:1, data:{...}}
		   双层包裹 + snake_case 字段，与旧逆向记录 §4.5 的扁平清单完全不同（那份清单
		   是错的——扁平体实测永远 "请求参数错误"）。按定案结构实测回 code:1 success。
		     - type=1（stop；错误上报同构 type=9 + module/error_msg，FUN_10089940）
		     - data 内键：user_id/ct/af/cn/cv/os/bits/guid/game_id/game_name/area_id/
		       area_name/node_id/node_name/mode/accid/accel_time/accel_flow_up|down|all/
		       accel_avg_delay_a|b|c/accel_avg_loss_a|b|c
		     - accid 为字符串（加速会话属性，官方日志「[加速信息]accid:%s」），空串可过
		     - os 取 "pc"（与官方请求头 Os: pc 抓包定案一致） */
		st := c.ro().Session
		a := c.state.Accel
		up := atomic.LoadInt64(&c.bytesUp)
		down := atomic.LoadInt64(&c.bytesDown)
		elapsed := max64(time.Now().Unix()-a.StartedAt, 0)
		report := map[string]any{
			"type": 1,
			"data": map[string]any{
				"user_id":           st.UID,
				"ct":                numField(c.cfg.ClientType),
				"af":                numField(c.cfg.AppFlag),
				"cn":                c.cfg.ChannelNumber,
				"cv":                c.cfg.ClientVersion,
				"os":                "pc",
				"bits":              strconv.FormatInt(time.Now().Unix(), 10),
				"guid":              c.ro().GUID,
				"game_id":           a.GameID,
				"game_name":         a.GameName,
				"area_id":           a.AreaID,
				"area_name":         a.AreaName,
				"node_id":           a.NodeID,
				"node_name":         a.NodeName,
				"mode":              4,
				"accid":             "",
				"accel_time":        elapsed,
				"accel_flow_up":     up,
				"accel_flow_down":   down,
				"accel_flow_all":    up + down,
				"accel_avg_delay_a": 0, "accel_avg_loss_a": 0,
				"accel_avg_delay_b": 0, "accel_avg_loss_b": 0,
				"accel_avg_delay_c": 0, "accel_avg_loss_c": 0,
			},
		}
		if _, err := c.apiCall("POST", c.cfg.URLs.ReportStop, report); err != nil {
			log.Printf("[warn] report stop 失败（本次加速的时长/流量未入账）：%v", err)
		} else {
			log.Printf("[accel] 服务端已记录加速结束：%s，时长 %ds，流量 %dB", a.GameName, elapsed, up+down)
		}
	}
	c.state.Accel.Running = false
	c.state.Accel.NodeIP = ""
	c.state.Accel.TCPPort = 0
	c.state.Accel.SocksUser = ""
	c.state.Accel.SocksPass = ""
	c.state.Accel.WarmMS, c.state.Accel.WarmErr, c.state.Accel.WarmAt = 0, "", 0
	if was {
		g := c.state.gameStat(c.state.Accel.GameID)
		g.TotalAccelSec += max64(time.Now().Unix()-c.state.Accel.StartedAt, 0)
	}
	c.saveState()
	c.publishSnap() // 状态已变为"未加速"，界面立刻刷新，不必等隧道收尾
	heartStop()
	c.udpRelayClose()
	c.socksStop()
	c.clearDivert()
	/* 目标学习集落盘（game_id 取自停下之前的 Accel，clearDivert 不影响它）。
	   必须在清状态前取，否则 flushLearned 拿到的 gameID 会变成 0。 */
	c.stopRouteDrain(c.ro().Accel.GameID)
	c.resetUDPCap()
	if was {
		return "加速已停止", nil
	}
	return "当前未在加速", nil
}

/* ---------------------------------------------------------------- 状态 */

// maskAccount：手机号打码（官方格式 139*****974：前3后3，中间5星）。
// 非 11 位手机号形状的值（昵称等）原样返回。
// 完整手机号只留在后端内部供上游请求使用，绝不出现在任何 API 响应里。
func maskAccount(s string) string {
	if len(s) != 11 || s[0] != '1' {
		return s
	}
	for i := 0; i < 11; i++ {
		if s[i] < '0' || s[i] > '9' {
			return s
		}
	}
	return s[:3] + "*****" + s[8:]
}

func (c *Core) statusData() map[string]any {
	/* /api/status 是前端轮询最频繁的接口：只读快照，绝不等任何锁。
	   以前它直接读 c.state，靠"恰好没加锁"才不卡；写操作一多就是数据竞争。 */
	st := c.ro()
	s := st.Session
	a := st.Accel
	elapsed := int64(0)
	if a.Running {
		elapsed = max64(time.Now().Unix()-a.StartedAt, 0)
	}
	ss, sm := c.sessionState()
	forwardMode, forwardNote, forwardPlane := c.divertStatus()
	udpOK, udpVerdict, udpNote := c.udpCap()
	return map[string]any{
		"version":    KernelVersion,
		"guid":       st.GUID,
		"machine_id": st.MachineID,
		"logged_in":  s.Token != "",
		/* platform：当前部署形态。前端/LuCI 用它决定显示口径——
		   单机形态（Windows）说"本机已加速"，旁路由形态说"已把设备 X 纳入加速"；
		   排障时也能第一眼看到数据目录与控制台路径对不对。 */
		"platform": map[string]any{
			"name":       plat.Name,
			"data_dir":   plat.DataDir,
			"web_dir":    plat.WebDir,
			"cache_dir":  plat.CacheDir,
			"local_only": plat.LocalOnly,
			"diverts":    backendNames(),
		},
		"session": map[string]any{
			"state":  ss,
			"valid":  sessionValid(ss),
			"reason": sm,
		},
		"account": map[string]any{
			"account":      maskAccount(s.Account),
			"nick":         maskAccount(s.Nick),
			"uid":          s.UID,
			"vip_expire":   s.VipExpire,
			"left_minute":  s.LeftMinute,
			"total_minute": s.TotalMinute,
			"user_type":    s.UserType,
			"timing":       s.Timing,
			"head_image":   s.HeadImage,
		},
		"accel": map[string]any{
			"running":    a.Running,
			"game_stats": st.GameStats,
			"game_id":    a.GameID,
			"area_id":    a.AreaID,
			"node_id":    a.NodeID,
			"game_name":  a.GameName,
			"area_name":  a.AreaName,
			"node_name":  a.NodeName,
			"node_ip":    a.NodeIP,
			"line":       a.Line,
			/* 本次加速服务的目标设备（OpenWrt 上靠它识别要加速的流量） */
			"device_key":   a.DeviceKey,
			"device_ip":    deviceTargetIP(a),
			"device_mac":   a.DeviceMAC,
			"device_name":  a.DeviceName,
			"device_kind":  a.DeviceKind,
			"forward_mode": forwardMode,
			"forward_note": forwardNote,
			"route":        c.routeStatus(),
			/* 域名层（dnsredirect/dnsroute）：redirect=系统 DNS 是否已指向本机，
			   learn.added=DNS 层补进目标集的段数。这两个数一起看就能判断
			   "表里没有的 CDN 段"有没有被自动补上。 */
			"dns": dnsRedirectStatus(),
			/* 平台伴随（launcher.go）：加速 steam:// 游戏时，Steam 平台自己的
			   域名是否已挂上。原端靠抓 Steam.exe 进程，我们靠启动器表。 */
			"platform": c.platformStatus(),
			/* 按进程锚定（peerwatch.go）：直接读系统 TCP 表里「白名单进程在连谁」，
			   把对端 /24 补进目标集。猛兽派对那张 62 条的表里根本没有游戏服务器，
			   只有这条路能把它们拉进隧道。added>0 就说明表确实缺段。
			   （非 Windows 平台恒为 0，不适用） */
			"peer_watch":    peerWatchStatus(),
			"forward_plane": forwardPlane, // tun（TCP+UDP）/ redirect（仅 TCP）
			"tun_running":   tunActiveAny(),
			/* 分流计数（split.go）：直连=境内/内网目标，隧道=走节点。
			   加速时它应该是个"隧道数在涨、直连也在涨"的形状；若直连恒为 0
			   而隧道猛涨，说明分流没生效（目标全被当境外送进了节点）。 */
			"split_direct": socksDirectN.Load(),
			"split_tunnel": socksTunnelN.Load(),
			/* 节点 UDP 能力：probe 只能测"节点给不给 SOCKS5 UDP 中继端点"，
			   而 UDP 实际能不能加速取决于**游戏首包节点转不转**（udprace.go）。
			   udp_capable 保留原义（探针 confirmed），udp_relay 才是真实走法，
			   排障看后者：racing / tunnel / direct。 */
			"udp_capable": udpOK,
			"udp_verdict": udpVerdict,
			"udp_note":    udpNote,
			"udp_relay":   c.udpRaceStatus(),
			/* verify 下发的进程白名单（proclist.go）。原端 WFP 就是按它挑流量的；
			   这里透出来，是为了让 check 里每条 UDP 流旁边的 exe 名有对照物——
			   一眼能看出"这条是 Rubber Bandits.exe 还是 XboxApp.exe"。 */
			"game_procs": func() []string { n, _ := gameProcSnapshot(); return n }(),
			"tcp_port":   a.TCPPort,
			"socks_port": socksPortNow(c, a.Running),
			/* 启动预热建连结果：ms 为到节点的握手耗时，err 非空即节点当前连不上 */
			"node_warm_ms":  a.WarmMS,
			"node_warm_err": a.WarmErr,
			"elapsed":       elapsed,
			"bytes_up":      atomic.LoadInt64(&c.bytesUp),
			"bytes_down":    atomic.LoadInt64(&c.bytesDown),
		},
		"config": map[string]any{
			"listen_port":  c.port,
			"socks_port":   c.cfg.SocksPort,
			"enable_socks": false,
		},
	}
}

// socksPortNow：运行中返回监听端口，未运行返回 0（与 C 版 status 语义一致）
func socksPortNow(c *Core, running bool) int {
	if !running || c.cfg.SocksPort <= 0 {
		return 0
	}
	return c.cfg.SocksPort
}

// sessionValid：""（未检测）返回 null，让前端能区分"未检测"与"确认失效"
func sessionValid(st string) any {
	switch st {
	case "ok":
		return true
	case "":
		return nil
	default:
		return false
	}
}

/* ---------------------------------------------------------------- 小工具 */

func firstOr(err, def error) error {
	if err != nil {
		return err
	}
	return def
}

// msgOr：业务成功时返回默认成功文案，失败时返回错误信息
func msgOr(err error, def string) string {
	if err != nil {
		return err.Error()
	}
	return def
}

func max64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

// numField：上游部分字段要求 JSON number（channel_number/ct/af），纯数字才转数值
func numField(s string) any {
	if s == "" {
		return 0
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		return n
	}
	return s
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	rand.Shuffle(len(keys), func(i, j int) { keys[i], keys[j] = keys[j], keys[i] }) // 顺序无关，仅保证遍历确定性由调用方决定
	return keys
}

/* ---------------------------------------------------------------- 加速状态恢复 */

// resumeAccel：进程重启（OpenWrt 重启 / 升级 / 崩溃拉起）后 state.json 里可能仍是
// running=true，但节点 SOCKS 凭据与监听端口都只在内存里，随进程一起消失。
// 这里按落盘的游戏/区服/节点重新 verify 一次并重建隧道；失败就清状态，
// 避免界面显示"加速中"而实际没有任何链路（前端刷新后还会还原到假的加速详情页）。
func (c *Core) resumeAccel() {
	a := c.state.Accel
	if !a.Running || a.GameID <= 0 || a.NodeID <= 0 {
		return
	}
	if !c.loggedIn() {
		log.Printf("[accel] 落盘状态为加速中但当前未登录，复位")
		c.state.Accel.Running = false
		c.saveState()
		return
	}
	go func() {
		// 恢复流程会改状态，要独占；读接口不受影响（它们只读快照）
		if !c.beginOp(60 * time.Second) {
			log.Printf("[accel] 恢复加速：状态一直忙，跳过本次恢复")
			return
		}
		defer func() {
			c.publishSnap()
			c.endOp()
		}()
		line := a.Line
		if line != "exip" {
			line = "normal"
		}
		node, err := c.findNode(a.GameID, a.AreaID, a.NodeID, line)
		if err != nil {
			log.Printf("[accel] 恢复失败（取节点）：%v，复位加速状态", err)
			c.resetAccel()
			return
		}
		u, p, err := c.accelVerify(a.GameID, a.AreaID, a.NodeID, node, a.GameName, a.AppType)
		if err != nil && isAuthErr(err) {
			// 启动恢复遇 token 过期：续期后重试一次，而不是直接复位加速状态
			if rerr := c.renewToken(); rerr == nil {
				u, p, err = c.accelVerify(a.GameID, a.AreaID, a.NodeID, node, a.GameName, a.AppType)
			}
		}
		if err != nil {
			log.Printf("[accel] 恢复失败（verify）：%v，复位加速状态", err)
			c.resetAccel()
			return
		}
		if !c.state.Accel.Running { // 期间用户已停止
			return
		}
		c.state.Accel.SocksUser, c.state.Accel.SocksPass = u, p
		c.state.Accel.NodeIP = node.NodeIP
		c.state.Accel.NodeName = node.NodeName
		c.state.Accel.TCPPort = max64(node.TCPPort, 9999)
		c.state.Accel.Line = line // 线路也要落盘，否则重启一次就丢（老状态里本来就是空）
		c.saveState()
		/* 必须立刻发布快照！
		   下面的 warmNode / autoProbeUDP 都是 go 出去的，它们通过 c.ro() 读的是
		   **已发布的快照**。快照原本只在函数退出时（defer publishSnap）才更新，
		   warmNode 于是读到"还没有账密"的旧状态，握手时只提议 0x00（无认证），
		   节点回 0xFF → 日志「节点认证方式协商失败」（2026-11-04 01:32 实测：
		   明明 verify 已经拿到 user/password，却握不上手，加速等于没接）。 */
		c.publishSnap()
		if c.cfg.SocksPort > 0 {
			if err := c.socksStart(); err != nil {
				log.Printf("[accel] 恢复隧道失败：%v", err)
				c.resetAccel()
				return
			}
		}
		/* 目标集也是内存态，进程一重启就没了。这里不重算，applyDivert 只能
		   退回「全境外补集」——2026-11-04 03:50 实测：重启恢复后日志写的是
		   「来源 routes / 11180 条」，等于又变回整机境外加速，按游戏收敛白做。 */
		resetLearned()
		c.prepareGameRoute(a.GameID)
		/* 导流规则（nft 表 / redsocks）也是随进程与重启消失的，一并补回来 */
		c.applyDivert(deviceTargetIP(c.state.Accel), node.NodeIP)
		/* 必须在 applyDivert 之后：收敛需要 routePrune，而它是在 winTunStart
		   里装上的；提前调用会看到 nil 直接返回，于是永远不收敛。 */
		c.startRouteDrain(a.GameID)
		c.startPeerWatch(a.GameID)
		c.resetUDPCap()
		go c.warmNode()     // 重启恢复也要先确认节点还连得上，别让界面空欢喜
		go c.autoProbeUDP() // 结论不落盘，重启后重新实测一次再决定能不能上 TUN
		log.Printf("[accel] 已恢复加速：%s / %s (%s)", a.GameName, node.NodeName, node.NodeIP)
	}()
}

// resetAccel：清掉加速状态（不动已累积的统计时长）
func (c *Core) resetAccel() {
	c.state.Accel.Running = false
	c.state.Accel.NodeIP = ""
	c.state.Accel.TCPPort = 0
	c.state.Accel.SocksUser = ""
	c.state.Accel.SocksPass = ""
	c.state.Accel.WarmMS, c.state.Accel.WarmErr, c.state.Accel.WarmAt = 0, "", 0
	c.saveState()
	c.publishSnap()
	c.udpRelayClose()
	c.socksStop()
}
