# akd 平台分层设计：同一份核心，两种运行环境

> 目标：**一份业务代码**，同时满足
> ① Windows 单机全功能调试（TUN、抓本机流量、完整前端）
> ② OpenWrt 路由器旁路由（procd、UCI、按设备分流、LuCI）
>
> 结论：用 `build tag` 做**编译期隔离**，用**后端注册表**做**运行期选择**。
> 共享代码里不出现 `runtime.GOOS`。

## 1. 现状与问题

改造前 `fw/wincore` 是「Windows 纯后端核心」，平台差异散在三个地方：

| 问题 | 位置 | 后果 |
| --- | --- | --- |
| `runtime.GOOS` 分支 10 处 | `forward.go` / `probe.go` / `devices.go` | 加一种环境要改共享逻辑，容易漏 |
| Windows TUN 分支插在 Linux switch 外面 | `pickPlane` | 两边逻辑不对称，改一边忘一边 |
| 无静态资源服务 | `main.go` | OpenWrt 上装完打不开界面 |
| 路径写死相对 `./data` | `main.go` | procd 启动时 cwd 是 `/`，数据跑到 `/data` |
| 监听地址写死 `127.0.0.1` | `main.go` | 旁路由形态内网访问不到 |

## 2. 三层结构

```
┌───────────────────────────────────────────────────────────────┐
│ L0 业务层（跨平台，不含任何平台判断）                           │
│   handlers  state  config  socks  udprelay  probe  devices     │
│   gamepic   avatar  nodename  learn  www(静态服务)  divert(注册表)│
└──────────────────────────┬────────────────────────────────────┘
                           │ 只依赖接口 / 只读 plat 结构
┌──────────────────────────▼────────────────────────────────────┐
│ L1 平台适配层（build tag 决定编进哪些实现）                     │
│                                                               │
│   部署形态  platform_{windows,linux,other}.go                  │
│             → plat{Name, DataDir, WebDir, CacheDir,           │
│                    ListenAddr, LocalOnly}                     │
│                                                               │
│   引流后端  divert_{windows,linux,other}.go                    │
│             → []divertBackend{...}                            │
│                                                               │
│   出口绑定  egress_{windows,other}.go                          │
│   规则执行  shell_{linux,other}.go                             │
└──────────────────────────┬────────────────────────────────────┘
                           │
┌──────────────────────────▼────────────────────────────────────┐
│ L2 运行环境                                                    │
│   Windows：wintun.dll + 内嵌 gVisor + 路由表                   │
│   OpenWrt：内置 tun2socks + nft 打标 + ip rule 策略路由        │
└───────────────────────────────────────────────────────────────┘
```

## 3. 文件归属

| 文件 | 标签 | 职责 |
| --- | --- | --- |
| `platform.go` | — | `platformInfo` 结构、环境变量覆盖、`summary()` |
| `platform_windows.go` | `windows` | `./data` + `../src/akd/www` + `127.0.0.1` + `LocalOnly=true` |
| `platform_linux.go` | `linux` | 识别 OpenWrt → `/etc/akd` + `/usr/share/akd/www` + `0.0.0.0` |
| `platform_other.go` | `!windows && !linux` | 只为能编译/跑测试 |
| `divert.go` | — | `divertBackend` 接口、`pickPlane`、UDP 门禁 |
| `divert_windows.go` | `windows` | `[wintunBackend]` |
| `divert_linux.go` | `linux` | `[tunBackend, redirectBackend]` + nft/tun2socks/redsocks 实现 |
| `divert_other.go` | 其它 | 空列表 |
| `shell_linux.go` | `linux` | `runShell` / `tolerateMissing` / `nftSupported` |
| `shell_other.go` | `!linux` | 同签名桩，调用即返回明确错误 |
| `egress_windows.go` | `windows` | `IP_UNICAST_IF` 钉物理网卡 |
| `egress_other.go` | `!windows` | 空实现 |
| `tun.go` | — | OpenWrt TUN（只被 `divert_linux.go` 调用） |
| `tun_windows.go` | `windows` | wintun + 内嵌 gVisor（被 `divert_windows.go` 调用） |
| `tun_stub.go` | `!windows` | `winTun*` 桩 |
| `www.go` | — | 内置控制台（gzip 协商、分级缓存、防穿越） |

## 4. 引流后端接口

```go
type divertBackend interface {
    Name() string                          // 同时是 forward_mode 的取值
    Caps() (ok bool, why string)           // 只读探测，绝不能有副作用
    Gate() udpGate                         // UDP 不 ready 时：拦 / 放行但说明 / 无关
    Selected() string                      // 被选中时的补充说明
    Apply(c *Core, info divertInfo, devIP, nodeIP string) divertInfo
    Clear(c *Core)                         // 必须幂等
}
```

`Gate()` 的三种语义来自「拒绝之后还有没有别的路」：

| 值 | 用在哪 | 理由 |
| --- | --- | --- |
| `gateHard` | Linux `tun` | UDP 进隧道但节点不转发 = 主机整块断网，比不加速更糟；此时还能回落 `redirect` |
| `gateSoft` | Windows `wintun` | 只有这一条路，拒绝等于完全没数据面；数据面内部已把 UDP 直连 |
| `gateNone` | Linux `redirect` | 本来只做 TCP，与 UDP 能力无关 |

`clearDivert` 会遍历**全部**后端调用 `Clear`，而不是只清"上次用的那条" ——
换节点、切配置、上一版本残留的规则都要能收干净。

## 5. 双形态配置矩阵

| 项 | Windows | OpenWrt | 来源 |
| --- | --- | --- | --- |
| 数据目录 | `./data` | `/etc/akd` | `platform_*` |
| 缓存目录 | `%TEMP%\akd-cache` | `/tmp/akd`（tmpfs） | `platform_*` |
| 前端资源 | `../src/akd/www` → `./www` | `/usr/share/akd/www` | `platform_*` |
| 监听地址 | `127.0.0.1` | `0.0.0.0` | `platform_*` |
| 加速对象 | 本机（`LocalOnly`） | 绑定设备 | `platform_*` |
| 数据面 | `wintun` | `tun` → `redirect` | `divert_*` |
| 进程管理 | 批处理 / 前台 | procd | 部署 |
| 配置来源 | `config.json` | UCI → 环境变量 → `config.json` | `init.d` |

环境变量名与 C 版 `init.d` **完全一致**（`AKD_DATA_DIR` / `AKD_WEB_DIR` /
`AKD_CACHE_DIR` / `AKD_PORT` / `AKD_SOCKS_PORT` / `AKD_DEBUG`），
所以现有启动脚本不用改一行就能换成 Go 版二进制。

启动优先级：**命令行 > 环境变量 > 平台默认值**。

## 6. 静态资源

- 不 embed 进二进制：`src/akd/www` 760 KB，embed 会让 mips 产物体积 +8%。
- 用文件系统路径，与 C 版**共用同一份前端**，不会出现"两边不一致"。
- `/api/*` 一律不进静态服务；`assets/` 缺失老实 404，其它路径回落 `index.html`（SPA）。
- 入口文件 `Cache-Control: no-cache`，`assets/` 7 天 —— 前端迭代时曾被浏览器缓存咬过。
- 构建期预压缩的 `.gz` 优先发送（C 版 Makefile 已 `gzip -9`），路由器上省 CPU。
- `AKD_WEB_DIR=none` 可关闭内置控制台（纯 LuCI 部署）。

## 7. 交叉编译产物（2026-11-04 02:45 实测，`CGO_ENABLED=0`）

| 目标 | 命令 | 体积 | 说明 |
| --- | --- | --- | --- |
| Windows x64 | `GOOS=windows GOARCH=amd64` | 11.20 MB | 含 wintun + gVisor（内嵌数据面） |
| ramips/mt7621 | `GOOS=linux GOARCH=mipsle GOMIPS=softfloat` | 8.69 MB | 软浮点，1004Kc 可用 |
| mediatek/filogic | `GOOS=linux GOARCH=arm64` | 7.25 MB | |
| x86/64 | `GOOS=linux GOARCH=amd64` | 7.81 MB | |

均为 `-trimpath -ldflags "-s -w"` 的**静态**二进制，不依赖 target libc。
Linux 产物比 Windows 小 3.4 MB —— gVisor 与 wintun 只编进 Windows 构建，
OpenWrt 侧使用随包发布的独立 tun2socks 静态二进制（不是内嵌库），
因此**不存在 gVisor 在 mips 上的兼容性风险**。

## 8. OpenWrt 打包（建议）

现有 `openwrt/akd/Makefile` 编译的是 C 版。换成 Go 版有两条路：

### A. 预编译二进制（推荐）

```makefile
define Build/Prepare
	$(INSTALL_DIR) $(PKG_BUILD_DIR)
	# 宿主侧已交叉编译好：akd-$(GOARCH)
	$(CP) ./files/akd.$(ARCH) $(PKG_BUILD_DIR)/akd
endef

define Build/Compile
	# 无需编译，二进制已就绪
endef
```

配合 `build_openwrt.sh` 在**宿主**上 `go build` 完再塞进 ipk：

```bash
case "$TARGET" in
  ramips/mt7621)  export GOARCH=mipsle GOMIPS=softfloat ;;
  mediatek/filogic|x86/64) export GOARCH=arm64 ;;   # x86/64 用 amd64
esac
GOOS=linux CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o files/akd.$ARCH .
```

优点：构建快、不拉 Go 工具链、产物可控。
缺点：ipk 与架构绑定（本来也是）。

### B. SDK 内编译（`golang-package.mk`）

符合 OpenWrt 惯例，但要给 SDK 装 `golang` 宿主工具链，首次构建十几分钟，
且 `GOMODCACHE` 与 `GOFLAGS` 容易和宿主冲突。对只有两个 target 的项目不划算。

### 服务脚本

现有 `files/etc/init.d/akd` 已经通过 `procd_set_param env` 传全部 `AKD_*`，
**直接可用**；只需把 `PROG` 指向新二进制。

## 9. 扩展新平台

只需三步，`forward.go` / `handlers.go` 一行不用改：

1. 加 `platform_<os>.go`：实现 `platformDefaults()`（路径、监听、`LocalOnly`）；
2. 加 `divert_<os>.go`：实现 `buildDivertList()` 返回后端；
3. 若需要执行本地命令，加 `shell_<os>.go`。

接口契约由 `divert.go` 保证：`Caps` 只读、`Apply` 幂等、`Clear` 幂等。

## 10. 验证清单

```bash
# 编译期：三个目标都要过
GOOS=windows GOARCH=amd64 go build -o /dev/null .
GOOS=linux  GOARCH=mipsle GOMIPS=softfloat go build -o /dev/null .
GOOS=linux  GOARCH=arm64 go build -o /dev/null .

# 共享代码里不应再有平台判断
grep -rn 'runtime.GOOS' *.go     # 只应剩 devices.go 的 ARP 读取

# Windows 调试
./akd.exe -port 8080             # 自动找到 ../src/akd/www
curl -s 127.0.0.1:8080/api/status | jq .data.platform

# OpenWrt
AKD_DATA_DIR=/etc/akd AKD_WEB_DIR=/usr/share/akd/www ./akd
curl -s 192.168.1.1:8080/api/status | jq .data.platform.diverts   # ["tun","redirect"]
```
