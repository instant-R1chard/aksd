# AK OpenWrt 加速客户端（akd + LuCI）

基于对 AK 加速器 Windows 客户端的逆向结果重写的 OpenWrt 客户端：C99 守护进程 `akd` 负责业务与 SOCKS5 数据面，同一套 Web 控制台既随二进制分发到路由器，也可在 Windows 上用 Node 调试服务联调。

## 已确认的官方接口契约

逆向报告见工作区 `re/docs/ak-business-reverse.md`（逆向材料不入库）。经在线探测校准后的真实端点：

| 用途 | 方法与地址 |
| --- | --- |
| 发送短信验证码 | `GET https://api-login.akspeedy.com/api/v1/yb_login/gw/login_send`（**只用 `type=pc_phone_login`**；`gw_phone_login` 是网页/活动页方法，会带来会话身份不一致，禁止使用） |
| 手机验证码登录 | `GET .../api/v1/yb_login/gw/login_phone`（同上，只走 `pc_phone_login`） |
| Token 登录 | `POST .../api/v1/yb_login/pc/login` |
| 扫码取 ticket | `POST .../api/v1/yb_login/oa/mini_ticket`（空 body；Web 无法复刻扫码） |
| 扫码轮询 | `POST .../api/v1/yb_login/oa/ticket_user` |
| 账户刷新 / 心跳 | `POST .../api/v1/user/client/flush` / `.../heartbeat` |
| 游戏分类列表 | `POST https://new-g-yb.akspeedy.com/api/v1/game/client/list`（全量 465 条，`page/page_size/show_position/keywords` **全部无效**，body 只有 `af/cn/ct/cv`，所以要本地过滤） |
| 我的游戏 | `POST https://user-oper.akspeedy.com/api/v1/user/client/game/my`（body `af/cn/ct/cv/guid` + `Token` 头）。**猛兽派对-Steam(305)、橡胶强盗(2291) 等只在 这里**，akd 会把它作为「我的游戏」分类合并进游戏库 |
| 游戏区服表 | `POST .../api/v1/game/yb_default_list` |
| 游戏配置 | `GET https://api-common-client.akspeedy.com/api/v1/game/config` |
| 加速节点 | `POST https://speed-ip.akspeedy.com/api/v1/yb_client/game_speed_ip_node` |
| 加速鉴权 | `POST https://new-g-yb.akspeedy.com/api/v1/verify/accelerate` |
| 上报开始/结束 | `POST https://data-api.akspeedy.com/api/v1/send/start` / `yb_stop_speed_data` |

要点：
- **无 Cookie 鉴权**。所有请求由 libcurl 发出，并固定追加 `token/guid/ct/af/cv/cn/vid_hash/brand/net_bar_id/bits` 公共头；`Content-Type` 强制 `application/json; charset=utf-8`。
- 节点列表与加速鉴权需要已登录（缺少 token 时返回 `无权访问`）。
- 旧文档中的 `https://www.akspeedy.com/api/v1/auth`、`/api/v1/servers` 不存在，已废弃。

## 目录结构

```
fw/                        编译区（推 GitHub 后由 Actions 自动构建）
├── src/akd/
│   ├── include/akd.h       配置/账户/加速状态与模块声明
│   ├── src/                main / util / config / http / device / session /
│   │                       api_auth / api_game / api_node / accel / socks5 / rpc
│   ├── www/                控制台（index.html / style.css / app.js）
│   └── CMakeLists.txt      本地原生 CMake（可选，不参与 OpenWrt 打包）
├── luci/root/              LuCI 菜单、ACL、视图（仅 LuCI 侧文件）
├── openwrt/akd/Makefile    核心包（二进制 + www + init.d + UCI 默认值）
├── openwrt/luci-app-akd/Makefile  LuCI 插件包（依赖 akd）
├── debug/serve_www.mjs     Windows 前端静态伺服（3000，只发 www/ + 注入 AKD_API_BASE）
├── debug/debug_server.js   离线 mock 服务器（8080，假 API，仅无核心时使用）
└── build_openwrt.sh        本机 SDK 构建（备用，CI 为首选）
re/                         逆向工程区（样本、反编译导出、截图、报告）
```

## 构建

### 首选：GitHub Actions（不用本地装 SDK）

**仓库根就是本目录 `fw/`**（`git init` 在这里执行），工作区的 `re/` 不在仓库内。
`.github/workflows/build.yml` 拉官方 SDK 矩阵编译，产物直接下载：

- Actions → `build-openwrt` → Run workflow（或推 `v*` tag）
- Artifacts 命名：`akd-openwrt-<release>-<target>-<fmt>`（内含 `akd` 与 `luci-app-akd` 两个包）
- 矩阵：`23.05.5`（ipk）× x86_64 / ramips-mt7621 / ramips-mt7620 / ipq806x，
  `24.10.1`（apk）× x86_64 / mediatek-filogic / ramips-mt7621 / mvebu-cortexa9
- 增删架构只改 `matrix.include`

### 备选：本机 SDK

Ubuntu 上先装工具：`sudo apt install -y build-essential curl zstd xz-utils file binutils`。

一次产出正确架构的 ipk / apk。

```bash
# 23.05.x 及更早 -> ipk
./build_openwrt.sh --release 23.05.5 --targets ramips/mt7621,x86/64

# 24.10 系列 -> apk（写具体 patch 号；24.10 / 24.10.0 在镜像上不存在）
./build_openwrt.sh --release 24.10.1 --targets mediatek/filogic,x86/64
```

产物汇总在 `dist/<release>/<target>/`（含 `MANIFEST.txt`）。

## 路由器部署

```bash
# 23.05 及更早（opkg）：先装核心包，再装 LuCI 插件
opkg install akd_3.0.0-1_mipsel_24kc.ipk luci-app-akd_3.0.0-1_mipsel_24kc.ipk
# 24.10+（apk，本地包未签名）
apk add --allow-untrusted akd-3.0.0-r1.apk luci-app-akd-3.0.0-r1.apk

# 首次配置
uci set akd.main.listen_port='8080'
uci set akd.main.socks_port='1080'
uci set akd.main.enable_socks='1'
uci commit akd
/etc/init.d/akd enable
/etc/init.d/akd start
```

访问 LuCI 的「服务 → AK 加速器」，页面内嵌 `http://<router>:<listen_port>/` 控制台。

UCI 选项（`/etc/config/akd`）：

| 选项 | 默认 | 说明 |
| --- | --- | --- |
| `listen_port` | 8080 | Web/API 监听端口 |
| `socks_port` | 1080 | 本地 SOCKS5 端口 |
| `enable_socks` | 1 | 是否启动 SOCKS5 数据面 |
| `debug` | 0 | 输出调试日志到 stderr |

守护进程同时接受环境变量 `AKD_DATA_DIR`、`AKD_WEB_DIR`、`AKD_CONFIG`、`AKD_PORT`、`AKD_SOCKS_PORT`、`AKD_ENABLE_SOCKS`、`AKD_DEBUG`，优先级高于配置文件。

## 使用流程

1. 控制台登录：手机号 + 腾讯图形验证码 + 短信验证码，或账号 + Token。微信扫码依赖微信小程序框架且官方扫码页禁止跨端嵌入，只能在官方客户端完成。
2. 拉取游戏列表 → 选择区服 → 拉取该游戏节点。
3. 点击「开始加速」：先调用 verify 鉴权，拿到上游 SOCKS5 凭据后启动本地 SOCKS5。
4. 将需要加速的设备/应用指向路由器 `socks5://<router>:1080`。

本地 SOCKS5 同时支持 TCP CONNECT 与 UDP ASSOCIATE；OpenWrt 包内置 tun2socks
（`CGO_ENABLED=0` 静态二进制，按目标架构随包编译），由 `nft` 打标 + 策略路由把绑定设备的
TCP/UDP 流量送入 `akd0 → tun2socks → 本地 SOCKS5`。`planned` 状态表示引流规则未下发，
此时 UDP 不会被加速，界面会如实显示 `UDP: none`。

## Windows 调试

**默认调试拓扑 = 静态伺服 + 纯后端核心（前后端分离，与 OpenWrt/LuCI 一致）**

```bash
# 1) 前端静态伺服（3000）：只发 www/ 的 HTML/CSS/JS，并注入 window.AKD_API_BASE
node debug/serve_www.mjs                 # 默认注入 http://127.0.0.1:8080
# 端口/后端可改：WWW_PORT=3001 AKD_API=http://127.0.0.1:8099 node debug/serve_www.mjs

# 2) 纯后端核心（8080）：提供全部 /api/*
wincore/akd.exe --port 8080 --log wincore/data/akd.log

# 3) 打开 http://127.0.0.1:3000
```

`serve_www.mjs` **不实现任何 `/api/*`**。因此前端里所有指向核心的资源（`/api/avatar`、
`/api/gamepic/<id>`）都必须经 `apiUrl()` 解析到 `AKD_API_BASE`，否则浏览器会把它们打到
3000 上变成 404（头像 404 就是这么来的）。

**`debug/debug_server.js` 已降级为离线 mock**：它自己实现了一整套假 API（登录、发码、
节点列表均为硬编码/模拟数据），只在没有 Go 核心、且不需要真实接口时使用——不要用它验证
接口行为或 UI 数据真实性。

```bash
node debug/debug_server.js   # 离线 mock：http://127.0.0.1:8080（前端与 API 同源）
```

## 本地 REST API

统一响应 `{ ok, message, data }`；`GET` 走 query，`POST` 走 JSON body。

| 端点 | 说明 |
| --- | --- |
| `GET /api/status` | 版本、guid、登录状态、账户、加速状态、配置摘要 |
| `POST /api/login/code` `{phone, randstr, ticket}` | 发送验证码（`randstr/ticket` 来自腾讯验证码 appid `191855987`） |
| `POST /api/login/phone` `{phone, code}` | 验证码登录 |
| `POST /api/login/token` `{account, token}` | Token 登录 |
| `POST /api/login/qr/start` | 生成扫码 ticket |
| `GET/POST /api/login/qr/poll` `ticket` | 轮询扫码结果 |
| `POST /api/logout` | 退出登录 |
| `POST /api/account/refresh` | 刷新账户信息 |
| `GET/POST /api/game/list` `keyword,page` | 游戏分类与游戏列表 |
| `GET /api/game/servers?game_id=` | 该游戏区服列表 |
| `GET /api/node/list?game_id=&area_id=&exip=` | 加速节点列表 |
| `POST /api/accel/start` `{game_id,area_id,node_id,game_name,area_name}` | 鉴权并启动加速 |
| `POST /api/accel/stop` | 停止加速并上报 |
| `GET/POST /api/config` | 读取/保存配置（端口、身份头、接口地址） |

## 故障排除

- 启动失败：确认 `libcurl`、`libjson-c` 已安装，端口未被占用，`logread -e akd`。
- 「验证码发送失败」：AK 服务端要求腾讯图形验证（appid `191855987`）。控制台需能访问 `turing.captcha.qcloud.com`，完成滑块后再发送；直接用 curl/空 `randstr/ticket` 会被服务端拒绝。
- 微信扫码：官方扫码页 403 且依赖微信小程序框架，Web 控制台不提供扫码登录，请用官方客户端登录。
- 节点列表提示「无权访问」：token 缺失或已过期，重新登录。
- 加速启动后无法代理：确认 `enable_socks=1`，客户端指向 `socks5://<router>:1080`。
