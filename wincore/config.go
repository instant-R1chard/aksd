/*
 * config.go - 配置默认值与持久化
 *
 * 与 C 版 akd（src/akd/src/config.c）及 Windows 调试服务（debug/debug_server.js）
 * 的 config.json 格式保持兼容：同一份配置文件可在两者间互换。
 */
package main

import (
	"encoding/json"
	"os"
	"path/filepath"
)

type URLs struct {
	LoginSend        string `json:"login_send"`
	LoginPhone       string `json:"login_phone"`
	LoginBind        string `json:"login_bind"`
	PcLogin          string `json:"pc_login"`
	QrTicket         string `json:"qr_ticket"`
	QrPoll           string `json:"qr_poll"`
	AccountFlush     string `json:"account_flush"`
	AccountHeadImage string `json:"account_head_image"`
	AccountHeartbeat string `json:"account_heartbeat"`
	AccountVipTime   string `json:"account_vip_time"`
	GameList         string `json:"game_list"`
	GameMy           string `json:"game_my"`
	GameDefault      string `json:"game_default"`
	GameConfig       string `json:"game_config"`
	GameDetail       string `json:"game_detail"`
	Nodes            string `json:"nodes"`
	NodesExip        string `json:"nodes_exip"`
	NodesVir         string `json:"nodes_vir"`
	NodesAlt         string `json:"nodes_alt"`
	NodesServer      string `json:"nodes_server"`
	Verify           string `json:"verify"`
	ReportStart      string `json:"report_start"`
	ReportData       string `json:"report_data"`
	ReportStop       string `json:"report_stop"`
}

type Config struct {
	ListenPort     int    `json:"listen_port"`
	SocksPort      int    `json:"socks_port"`
	EnableSocks    bool   `json:"enable_socks"`
	Debug          bool   `json:"debug"`
	ClientType     string `json:"client_type"`
	ClientVersion  string `json:"client_version"`
	ChannelNumber  string `json:"channel_number"`
	VidHash        string `json:"vid_hash"`
	Brand          string `json:"brand"`
	NetBarID       string `json:"net_bar_id"`
	AppFlag        string `json:"app_flag"`
	BitsMode       string `json:"bits_mode"`
	CustomerHeader string `json:"customer_header"`
	/* 数据面：auto（默认，TUN 优先回落 REDIRECT）/ tun / redirect */
	ForwardMode string `json:"forward_mode,omitempty"`
	/* TUN 设备名，默认 akd0（不同固件可能需要避开已有接口） */
	TunDev string `json:"tun_dev,omitempty"`
	/* 策略路由表号与 fwmark，默认 100 / 1（passwall、mwan3 可能占用，冲突时改这两项） */
	TunTable int  `json:"tun_table,omitempty"`
	TunMark  int  `json:"tun_mark,omitempty"`
	URLs     URLs `json:"urls"`
}

func defaultConfig() Config {
	return Config{
		ListenPort:  8080,
		SocksPort:   1080,
		EnableSocks: false,
		Debug:       true,
		ClientType:  "1",
		// 官方客户端 MITM 抓包实测（2026-10）：cv=2.0.3.75、渠道 PV00001、brand 小写
		// 登录网关只认 PC 渠道 1000（PV00001 发验证码被拒），加速走 PV00001
		ClientVersion: "2.0.3.75",
		ChannelNumber: "PV00001",
		Brand:         "ak",
		NetBarID:      "", // 官方抓包：netbarId 为空串
		AppFlag:       "0",
		BitsMode:      "plain",
		URLs: URLs{
			LoginSend:        "https://api-login.akspeedy.com/api/v1/yb_login/gw/login_send",
			LoginPhone:       "https://api-login.akspeedy.com/api/v1/yb_login/gw/login_phone",
			LoginBind:        "https://api-login.akspeedy.com/api/v1/client/bind_phone",
			PcLogin:          "https://api-login.akspeedy.com/api/v1/yb_login/pc/login",
			QrTicket:         "https://api-login.akspeedy.com/api/v1/yb_login/oa/mini_ticket",
			QrPoll:           "https://api-login.akspeedy.com/api/v1/yb_login/oa/ticket_user",
			AccountFlush:     "https://api-admin-js.akspeedy.com/api/v1/user/client/flush",
			AccountHeadImage: "https://api-admin-js.akspeedy.com/api/v1/user/client/head_image",
			AccountHeartbeat: "https://api-admin-js.akspeedy.com/api/v1/user/client/heartbeat",
			AccountVipTime:   "https://api-admin-js.akspeedy.com/api/v1/user/client/vip_time",
			GameList:         "https://new-g-yb.akspeedy.com/api/v1/game/client/list",
			// "我的游戏"（官方首屏最近加速 / 添加过的游戏）。挂 user-oper，不是 api-admin-js；
			// body 只需 af/cn/ct/cv/guid + Token 头（MITM 抓包确认）。
			// 官方 list 全量只有 465 个且参数全部无效，猛兽派对-Steam(305)、橡胶强盗(2291)
			// 这类游戏只在这个接口里出现 —— 不合并就会"库里没有我明明加速过的游戏"。
			GameMy:      "https://user-oper.akspeedy.com/api/v1/user/client/game/my",
			GameDefault: "https://new-g-yb.akspeedy.com/api/v1/game/yb_default_list",
			GameConfig:  "https://api-common-client.akspeedy.com/api/v1/game/config",
			GameDetail:  "https://new-g-yb.akspeedy.com/api/v1/game/client/detail",
			// 反编译 AKKernel 证实的线路契约：
			//   普通线路 server_to_node（body {game_id, server_id} + host-ip 头=客户端公网IP，
			//   响应 result.node_new.{one,three}；403"请重新登录"是会话问题（多端登录互踢），非会员门禁）；
			//   独享IP线路 game_speed_ip（body {game_id, area_id}，过期会员可用）；
			//   game_speed_ip_node 是"按 node_name 查单节点延迟"的刷新接口，非列表。
			Nodes:       "https://speed-ip.akspeedy.com/api/v1/yb_client/game_speed_ip_node",
			NodesExip:   "https://speed-ip.akspeedy.com/api/v1/yb_client/game_speed_ip",
			NodesServer: "https://new-node.akspeedy.com/api/v1/node/server_to_node",
			NodesVir:    "https://new-node.akspeedy.com/api/v1/node/server_vir_node",
			NodesAlt:    "https://new-node.akspeedy.com/api/v1/node/by_area_group_node",
			Verify:      "https://auth.akspeedy.com/api/v1/verify/accelerate",
			ReportStart: "https://data-api.akspeedy.com/api/v1/send/start",
			ReportData:  "https://data-api.akspeedy.com/api/v1/send/data_send",
			ReportStop:  "https://data-api.akspeedy.com/api/v1/send/yb_stop_speed_data",
		},
	}
}

func (c *Core) loadConfig() {
	c.cfg = defaultConfig()
	text, err := os.ReadFile(filepath.Join(c.dataDir, "config.json"))
	if err == nil {
		var saved Config
		if json.Unmarshal(text, &saved) == nil {
			if saved.SocksPort > 0 {
				c.cfg.SocksPort = saved.SocksPort
			}
			mergeStr := func(dst *string, src string) {
				if src != "" {
					*dst = src
				}
			}
			mergeStr(&c.cfg.ClientType, saved.ClientType)
			mergeStr(&c.cfg.ClientVersion, saved.ClientVersion)
			mergeStr(&c.cfg.ChannelNumber, saved.ChannelNumber)
			mergeStr(&c.cfg.VidHash, saved.VidHash)
			mergeStr(&c.cfg.Brand, saved.Brand)
			mergeStr(&c.cfg.NetBarID, saved.NetBarID)
			mergeStr(&c.cfg.AppFlag, saved.AppFlag)
			mergeStr(&c.cfg.BitsMode, saved.BitsMode)
			mergeStr(&c.cfg.CustomerHeader, saved.CustomerHeader)
			// urls：逐键合并，未提供的键保留默认值
			dj, _ := json.Marshal(c.cfg.URLs)
			sj, _ := json.Marshal(saved.URLs)
			var dm, sm map[string]any
			json.Unmarshal(dj, &dm)
			json.Unmarshal(sj, &sm)
			for k, v := range sm {
				if s, ok := v.(string); ok && s != "" {
					dm[k] = s
				}
			}
			fixed, _ := json.Marshal(dm)
			json.Unmarshal(fixed, &c.cfg.URLs)
		}
	}
	// vid_hash：官方为安装时生成的稳定随机值（JSON Install.vid_hash，跨重启不变）；
	// 缺失时生成一次并持久化，比空串更贴近官方行为
	if c.cfg.VidHash == "" {
		c.cfg.VidHash = randomHex(16)
		c.saveConfig()
	}
}

func (c *Core) saveConfig() {
	os.MkdirAll(c.dataDir, 0o755)
	text, _ := json.MarshalIndent(c.cfg, "", "  ")
	os.WriteFile(filepath.Join(c.dataDir, "config.json"), text, 0o644)
}

// publicConfig 返回 GET /api/config 的 data（与 debug_server.js 的 publicConfig 对齐）
func (c *Core) publicConfig() map[string]any {
	return map[string]any{
		"listen_port":     c.port,
		"socks_port":      c.cfg.SocksPort,
		"enable_socks":    false,
		"debug":           true,
		"client_type":     c.cfg.ClientType,
		"client_version":  c.cfg.ClientVersion,
		"channel_number":  c.cfg.ChannelNumber,
		"vid_hash":        c.cfg.VidHash,
		"brand":           c.cfg.Brand,
		"net_bar_id":      c.cfg.NetBarID,
		"app_flag":        c.cfg.AppFlag,
		"bits_mode":       c.cfg.BitsMode,
		"customer_header": c.cfg.CustomerHeader,
		"urls":            c.cfg.URLs,
	}
}
