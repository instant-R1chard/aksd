/*
 * upstream.go - 官方上游接口客户端
 *
 * 公共请求头、成功判定、登录字段解析均与 C 版 akd（src/akd/src/http.c、
 * session.c）和 Windows 调试服务（debug/debug_server.js）保持一致。
 */
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

/* ---------------------------------------------------------------- JSON 工具 */

func asString(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	case json.Number:
		return t.String()
	case bool:
		if t {
			return "1"
		}
		return "0"
	default:
		b, _ := json.Marshal(v)
		return string(b)
	}
}

func asInt64(v any, def int64) int64 {
	switch t := v.(type) {
	case nil:
		return def
	case int:
		return int64(t)
	case int64:
		return t
	case json.Number:
		if n, err := t.Int64(); err == nil {
			return n
		}
		if f, err := t.Float64(); err == nil {
			return int64(f)
		}
	case float64:
		return int64(t)
	case string:
		if f, err := strconv.ParseFloat(strings.TrimSpace(t), 64); err == nil {
			return int64(f)
		}
	case bool:
		if t {
			return 1
		}
		return 0
	}
	return def
}

func pickStr(m map[string]any, keys []string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			if s := asString(v); s != "" {
				return s
			}
		}
	}
	return ""
}

func pickInt(m map[string]any, keys []string, def int64) int64 {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			switch v.(type) {
			case string:
				if s := asString(v); s == "" {
					continue
				}
			}
			return asInt64(v, def)
		}
	}
	return def
}

// unwrap：data 为对象时解包，其余（含数组）原样返回
func unwrap(root map[string]any) map[string]any {
	if root == nil {
		return nil
	}
	if d, ok := root["data"].(map[string]any); ok {
		return d
	}
	return root
}

func pickError(root map[string]any) string {
	msg := ""
	for _, key := range []string{"msg", "errmsg", "message", "info"} {
		if s, ok := root[key].(string); ok && s != "" {
			msg = s
			break
		}
	}
	if msg != "" && msg != "fail" {
		return msg
	}
	// 通用 "fail" 时优先取 result 详情（如"未查询到节点信息"）
	if r, ok := root["result"].(string); ok && r != "" && r != "fail" {
		return r
	}
	if msg != "" {
		return msg
	}
	if ec, ok := root["errorcode"].(json.Number); ok {
		return "接口调用失败，errorcode：" + ec.String()
	}
	if c, ok := root["code"].(json.Number); ok {
		return "接口调用失败，code：" + c.String()
	}
	return "接口调用失败"
}

/* ---------------------------------------------------------------- 请求 */

func (c *Core) identityHeaders() map[string]string {
	// bits：官方 = _Xtime_get_ticks()/10^7（秒级时间戳）；原实现为毫秒&掩码，不符
	bits := strconv.FormatInt(time.Now().Unix(), 10)
	return map[string]string{
		"Content-Type": "application/json; charset=utf-8",
		"Accept":       "application/json",
		"User-Agent":   "AKJiaSu/" + c.cfg.ClientVersion,
		"token":        c.state.Session.Token,
		"guid":         c.state.GUID,
		"ct":           c.cfg.ClientType,
		"af":           c.cfg.AppFlag,
		"cv":           c.cfg.ClientVersion,
		"cn":           c.cfg.ChannelNumber,
		"vid_hash":     c.cfg.VidHash,
		"brand":        c.cfg.Brand,
		"net_bar_id":   c.cfg.NetBarID,
		"Os":           "pc", // 官方抓包确认：小写 pc
		"bits":         bits,
	}
}

/*
upstreamClient：全进程共用一个连接池。

原来每次 rawRequest 都 new 一个 http.Client + Transport：新建的空 Transport
连接池用一次就丢，等于每个请求都要重新 DNS + TCP + TLS 握手（本机实测
50~200ms，ARM/路由器上更久），也永远建不成 keep-alive。

换成包级单例后，同一 host 的第二次请求直接复用 TLS 连接；gzip 交给
Transport 自动协商（上游 game/client/list 原始 60KB，gzip 后约 10KB）。
*/
var upstreamClient = &http.Client{
	Timeout: 25 * time.Second,
	Transport: &http.Transport{
		/* akd 自己的控制面（登录/心跳/上报/游戏封面）绝不能进游戏隧道：
		   Windows TUN 是全机接管，不钉网卡的话这些请求会被默认路由吞进
		   wintun，绕韩国一圈再回来 —— 实测 stop 上报 40s 超时、account/check
		   排队 30s。钉在物理网卡上比"给每个控制面域名加 /32 旁路"更可靠：
		   域名解析出的 IP 随时在变（CDN），旁路表根本追不上。 */
		DialContext:         dialUpstreamPinned,
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true}, // 与 C 版 CURLOPT_SSL_VERIFYPEER=0 对齐
		MaxIdleConns:        32,
		MaxIdleConnsPerHost: 8,
		IdleConnTimeout:     90 * time.Second,
		ForceAttemptHTTP2:   true,
	},
}

// dialUpstreamPinned：控制面拨号。TUN 未启用时 directControl 为 nil，等价于普通拨号。
func dialUpstreamPinned(ctx context.Context, network, address string) (net.Conn, error) {
	d := &net.Dialer{Timeout: 10 * time.Second, Control: directControl}
	return d.DialContext(ctx, network, address)
}

// rawRequest 发送原始请求，返回 HTTP 状态码与响应体；extra 叠加在身份请求头之上
func (c *Core) rawRequest(method, rawURL string, body any, extra map[string]string) (int, []byte, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return 0, nil, fmt.Errorf("非法接口地址：%s", rawURL)
	}

	var payload io.Reader
	if body != nil && method == http.MethodPost {
		text, _ := json.Marshal(body)
		payload = bytes.NewReader(text)
	}

	req, err := http.NewRequest(method, rawURL, payload)
	if err != nil {
		return 0, nil, err
	}
	for k, v := range c.identityHeaders() {
		req.Header.Set(k, v)
	}
	for k, v := range extra {
		req.Header.Set(k, v)
	}

	t0 := time.Now()
	log.Printf("[http] %s %s", method, u)
	resp, err := upstreamClient.Do(req)
	if err != nil {
		log.Printf("[http] error: %v", err)
		return 0, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp.StatusCode, nil, err
	}
	// 上游只要超过 1 秒就记一笔：定位"哪个接口慢"不用再靠猜
	if d := time.Since(t0); d > time.Second {
		log.Printf("[http] slow %v %s (%d bytes)", d.Round(time.Millisecond), u.Path, len(data))
	}
	if len(data) > 0 {
		snippet := string(data)
		if len(snippet) > 400 {
			snippet = snippet[:400]
		}
		log.Printf("[http] %d %s body=%.400s", resp.StatusCode, u.Host, snippet)
	}
	return resp.StatusCode, data, nil
}

// apiCall：发送请求并做业务成功判定（与 http.c 的 akd_api_call 一致）。
// 登录族接口（yb_login/*）用 errorcode==0 表示成功，其余接口用 code==200。
func (c *Core) apiCall(method, rawURL string, body any) (map[string]any, error) {
	return c.apiCallH(method, rawURL, body, nil)
}

// apiCallH 同 apiCall，可附加请求头（server_to_node 需要 host-ip）
func (c *Core) apiCallH(method, rawURL string, body any, extra map[string]string) (map[string]any, error) {
	status, text, err := c.rawRequest(method, rawURL, body, extra)
	if err != nil {
		return nil, errors.New("网络请求失败")
	}
	var root map[string]any
	dec := json.NewDecoder(bytes.NewReader(text))
	dec.UseNumber()
	if err := dec.Decode(&root); err != nil {
		return nil, fmt.Errorf("响应解析失败(HTTP %d)", status)
	}

	var code int64 = -1
	if c, ok := root["code"]; ok {
		code = asInt64(c, -1)
	}
	errcode := int64(-1)
	hasErrcode := false
	if ec, ok := root["errorcode"]; ok {
		errcode = asInt64(ec, -1)
		hasErrcode = true
	}
	hasData := root["data"] != nil
	success, hasSuccess := false, false
	if sv, ok := root["success"].(bool); ok {
		success, hasSuccess = sv, true
	}

	var ok bool
	switch {
	case hasErrcode:
		ok = errcode == 0 && !(hasSuccess && !success)
	case code >= 0:
		// verify/accelerate 成功时返回 code:0 + user/password（官方抓包/重放实验定案）；
		// 批处理端点（game_speed_ip / server_to_node 等）成功时返回 code:1 + msg/info:"success"，其余接口用 code:200
		ok = (code == 200 || code == 0 && (root["password"] != nil || root["user"] != nil) ||
			(code == 1 && (asString(root["msg"]) == "success" || asString(root["info"]) == "success"))) &&
			!(hasSuccess && !success)
	default:
		ok = success || hasData
	}
	if !ok {
		msg := pickError(root)
		log.Printf("[api] fail: %s -> %s (HTTP %d)", rawURL, msg, status)
		c.markSessionFromError(code, msg)
		return nil, errors.New(msg)
	}
	// 自愈：只要有一次上游成功，就说明 token 仍被接受，把此前一次 403 留下的
	// 失效标记复位。否则界面会一直挂着"登录信息已失效"（sticky 状态），
	// 明明登录有效却每次刷新都弹提示。
	if c.loggedIn() {
		if st, _ := c.sessionState(); st != "" && st != "ok" {
			log.Printf("[auth] session %s -> ok (上游请求成功，复位)", st)
			c.setSessionOK()
		}
	}
	return root, nil
}

/* ---------------------------------------------------------------- 账户会话检测 */

// markSessionFromError：从上游 403 识别多端互踢 / 登录失效。
// 官方对会话失效的通用拒绝文案是"登录会员已过期，请重新登录"——属会话问题，不是会员校验。
func (c *Core) markSessionFromError(code int64, msg string) {
	if code != 403 || !c.loggedIn() {
		return
	}
	var st, reason string
	switch {
	case strings.Contains(msg, "其他设备"):
		st, reason = "kicked", "您的账号已在其他设备登录，请重新登录"
	// 只有明确指向登录态/会话的文案才算会话失效（避免"优惠券已失效"之类的
	// 业务 403 被误判成掉线）
	case strings.Contains(msg, "登录") && strings.Contains(msg, "失效"):
		st, reason = "invalid", "登录信息已失效，请重新登录"
	case strings.Contains(msg, "登录") && strings.Contains(msg, "重新登录"):
		st, reason = "invalid", "登录状态已失效，请重新登录"
	default:
		return
	}
	c.sessMu.Lock()
	if c.sessState != st {
		log.Printf("[auth] session %s -> %s (%s)", c.sessState, st, reason)
		c.sessState, c.sessMsg = st, reason
	}
	c.sessMu.Unlock()
}

// setSessionOK：登录成功 / 检测通过后复位
func (c *Core) setSessionOK() {
	c.sessMu.Lock()
	c.sessState, c.sessMsg = "ok", ""
	c.sessMu.Unlock()
}

// sessionState：sessState 为 "" 表示尚未检测
func (c *Core) sessionState() (string, string) {
	c.sessMu.Lock()
	defer c.sessMu.Unlock()
	return c.sessState, c.sessMsg
}

/* ---------------------------------------------------------------- 登录字段解析 */

// applyLogin：与 session.c 的 akd_session_apply_login 对齐。
// 网页网关（gw_*）把账号信息包在 data.user_info 里，桌面端平铺在 data；
// 未命中的字段保留原值，避免刷新时把已有会话信息清空。
// loginBind：官方新版客户端登录契约（AKKernel FUN_100d7ae0）：
// client/bind_phone（body send_type/phone/code/channel_number/guid/ct/cn/af/cv）→ login_token。
// 与 gw/login_phone（JWT）属两个 token 家族，用于验证 new-node 普通线路是否按 token 家族放行。
func (c *Core) loginBind(phone, code string) (string, error) {
	if phone == "" || code == "" {
		return "", errors.New("请输入手机号与验证码")
	}
	body := map[string]any{
		"send_type":      1,
		"phone":          phone,
		"code":           code,
		"channel_number": numField(c.cfg.ChannelNumber),
		"guid":           c.state.GUID,
		"ct":             numField(c.cfg.ClientType),
		"cn":             numField(c.cfg.ChannelNumber),
		"af":             numField(c.cfg.AppFlag),
		"cv":             c.cfg.ClientVersion,
	}
	tk := c.state.Session.Token
	if tk == "" {
		tk = c.state.Session.LastToken // 会话可能已被心跳 403 清空，用登录备份
	}
	root, err := c.apiCallH("POST", c.cfg.URLs.LoginBind, body, map[string]string{
		"token": tk,
	})
	if err != nil {
		return "", err
	}
	token := pickStr(root, []string{"login_token", "token"})
	if token == "" {
		if d, ok := root["data"].(map[string]any); ok {
			token = pickStr(d, []string{"login_token", "token"})
		}
	}
	if token == "" {
		b, _ := json.Marshal(root)
		if len(b) > 300 {
			b = b[:300]
		}
		return "", fmt.Errorf("bind_phone 未返回 token：%s", b)
	}
	c.state.Session.Token = token
	c.state.Session.LastToken = token
	c.state.Session.Account = phone
	c.setSessionOK()
	c.saveState()
	log.Printf("[auth] bind_phone 登录成功，token 长度 %d", len(token))
	return "登录成功", nil
}

func (c *Core) applyLogin(data map[string]any) bool {
	if data == nil {
		return false
	}
	c.setSessionOK()
	ui, _ := data["user_info"].(map[string]any)
	get := func(key string) any {
		if v, ok := data[key]; ok && v != nil && asString(v) != "" {
			return v
		}
		if ui != nil {
			if v, ok := ui[key]; ok && v != nil && asString(v) != "" {
				return v
			}
		}
		return nil
	}
	pick := func(keys []string, cur string) string {
		for _, k := range keys {
			if v := get(k); v != nil {
				return asString(v)
			}
		}
		return cur
	}
	pickN := func(keys []string, cur int64) int64 {
		for _, k := range keys {
			if v := get(k); v != nil {
				return asInt64(v, cur)
			}
		}
		return cur
	}

	s := &c.state.Session
	s.Account = pick([]string{"account", "user_account", "mobile"}, s.Account)
	s.Token = pick([]string{"token", "login_token", "svr_sid", "sid", "ticket"}, s.Token)
	if s.Token != "" {
		s.LastToken = s.Token
	}
	s.UID = pick([]string{"uid", "user_id"}, s.UID)
	if v := get("user_id"); v != nil {
		s.UserID = asString(v)
	} else if s.UserID == "" {
		s.UserID = s.UID
	}
	s.Nick = pick([]string{"nick_name", "nickname"}, s.Nick)
	s.VipExpire = pick([]string{"expired_pc_time", "pc_vip_time"}, s.VipExpire)
	s.LeftMinute = pickN([]string{"left_minute"}, s.LeftMinute)
	s.TotalMinute = pickN([]string{"total_minutes", "total_minute"}, s.TotalMinute)
	s.UserType = pickN([]string{"user_type"}, s.UserType)
	c.saveState()
	if s.Token != "" {
		if err := c.tryHeadImage(); err != nil {
			log.Printf("[auth] head_image after login failed: %v", err)
		}
	}
	return s.Token != ""
}
