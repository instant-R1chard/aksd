# AK OpenWrt 加速客户端（akd + LuCI）

基于对 AK 加速器 Windows 客户端的逆向结果重写的 OpenWrt 客户端：C99 守护进程 `akd` 负责业务与 SOCKS5 数据面，同一套 Web 控制台既随二进制分发到路由器，也可在 Windows 上用 Node 调试服务联调。

## 已确认的官方接口契约

逆向报告见 `docs/ak-business-reverse.md`。经在线探测校准后的真实端点：

| 用途 | 方法与地址 |
| --- | --- |
| 发送短信验证码 | `GET https://api-login.akspeedy.com/api/v1/yb_login/gw/login_send` |
| 手机验证码登录 | `GET .../api/v1/yb_login/gw/login_phone` |
| Token 登录 | `POST .../api/v1/yb_login/pc/login` |
| 扫码取 ticket | `POST .../api/v1/yb_login/oa/ticket` |
| 扫码轮询 | `POST .../api/v1/yb_login/oa/ticket_user` |
| 账户刷新 / 心跳 | `POST .../api/v1/user/client/flush` / `.../heartbeat` |
| 游戏分类列表 | `POST https://new-g-yb.akspeedy.com/api/v1/game/client/list` |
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
├── luci/root/              init.d、UCI 默认值、菜单、ACL、LuCI 视图
├── openwrt/luci-app-akd/Makefile   SDK 编译入口
├── debug/debug_server.js   Windows 调试服务（镜像同一套 API）
├── docs/                   构建指南
└── build_openwrt.sh        本机 SDK 构建（备用，CI 为首选）
re/                         逆向工程区（样本、反编译导出、截图、报告）
```

## 构建

### 首选：GitHub Actions（不用本地装 SDK）

**仓库根就是本目录 `fw/`**（`git init` 在这里执行），工作区的 `re/` 不在仓库内。
`.github/workflows/build.yml` 拉官方 SDK 矩阵编译，产物直接下载：

- Actions → `build-openwrt` → Run workflow（或推 `v*` tag）
- Artifacts 命名：`luci-app-akd-<release>-<arch>-<fmt>`（如 `luci-app-akd-25.12.5-aarch64_cortex-a53-apk`）
- 矩阵：`25.12.5`（apk）只编两个架构 —— `x86/64`（x86_64）与 `mediatek/filogic`（aarch64_cortex-a53）
- 格式由 release 决定：**24.10 及更早只能产出 ipk，25.12 起才产出 apk**
  （24.10 SDK 的 `CONFIG_USE_APK` 在 Kconfig 里 `depends on BROKEN`，强开也只出 ipk）

### 备选：本机 SDK

Ubuntu 上先装工具：`sudo apt install -y build-essential curl zstd xz-utils file binutils`。
完整说明（依赖、架构矩阵、排错）见 [docs/openwrt-build-guide.md](docs/openwrt-build-guide.md)。

一次产出正确架构的 ipk / apk。

```bash
# apk（x86_64 / aarch64_cortex-a53，对应 CI 矩阵）
./build_openwrt.sh --release 25.12.5 --targets x86/64,mediatek/filogic

# 需要 opkg 老固件时，换 24.10 及更早的 release 即可自动产出 ipk
./build_openwrt.sh --release 24.10.1 --targets x86/64,mediatek/filogic
```

产物汇总在 `dist/<release>/<target>/`（含 `MANIFEST.txt`）。

## 路由器部署

```bash
# 24.10 及更早（opkg）
opkg install luci-app-akd_3.0.0-r1_x86_64.ipk
# 25.12 起（apk，本地包未签名）
apk add --allow-untrusted luci-app-akd-3.0.0-r1.apk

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

1. 控制台登录：手机验证码、账号 + Token、微信扫码三种方式。
2. 拉取游戏列表 → 选择区服 → 拉取该游戏节点。
3. 点击「开始加速」：先调用 verify 鉴权，拿到上游 SOCKS5 凭据后启动本地 SOCKS5。
4. 将需要加速的设备/应用指向路由器 `socks5://<router>:1080`。

数据面仅支持 TCP CONNECT（SOCKS5），不实现 UDP 与 tun2socks。

## Windows 调试

```bash
node debug/debug_server.js
# 打开 http://127.0.0.1:8080
```

调试服务复用 `src/akd/www` 的同一套前端与 REST 契约，`debug/data/` 保存 guid、会话与配置；它与 C 实现的差别仅是不提供 SOCKS5 数据面，加速启动后返回 `socks_port: 0`。

## 本地 REST API

统一响应 `{ ok, message, data }`；`GET` 走 query，`POST` 走 JSON body。

| 端点 | 说明 |
| --- | --- |
| `GET /api/status` | 版本、guid、登录状态、账户、加速状态、配置摘要 |
| `POST /api/login/code` `{phone}` | 发送验证码 |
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
- 节点列表提示「无权访问」：token 缺失或已过期，重新登录。
- 加速启动后无法代理：确认 `enable_socks=1`，客户端指向 `socks5://<router>:1080`。
- 二维码不刷新：接口字段可能随版本变化，对照 `docs/ak-business-reverse.md` 抓包校准。
