# 在 OpenWrt 上用 AK 内核完成节点建连

> 配套文档：`re/docs/node-establish-windows.md`（原端建连全流程与证据）
> 代码基线：`fw/wincore/*.go`（Go 版内核，当前在 Windows 上跑通登录/节点/加速/数据面）
> 目标：把"点加速 → 换账密 → 连 node_ip:9999 → 设备流量过隧道"这条链，在路由器上真正跑起来，而不是只跑通一半。

---

## 0. 结论先说

**可行，且原端的协议面几乎可以照抄**。真正要重写的是"谁进隧道"和"UDP 怎么办"这两件事。

三条候选路线（已实测排除前两条的短板）：

| 路线 | TCP | UDP | 依赖 | 结论 |
| --- | --- | --- | --- | --- |
| A. nft REDIRECT → 本地 SOCKS5 → 节点 | 通 | 不通（REDIRECT 是 NAT 语义，只改 TCP 目的端口） | nftables | 止损方案，已实现为回落 |
| B. TUN → tun2socks → 本地 SOCKS5 → 节点 | 通 | **取决于节点** | `kmod-tun` + `tun2socks` 二进制 | 目标方案，但被 UDP 门禁挡住 |
| C. 内核 TPROXY → 本地 SOCKS5 | 通 | 通（要 UDP relay） | nftables + TPROXY + 额外 relay | 比 B 复杂，收益相同，不选 |

**当前状态一句话**：A 已经跑通（`latency` 接口能拿到真实 RTT）；B 的代码与规则全部就位，但卡在"节点不给 UDP 中继端点"（`verdict=no-relay`），门禁按设计拒绝升级。

所以路由器上现在的建连是：**TCP 走隧道，UDP 直连（不加速）**。这不是 bug，是刻意选择——UDP 进隧道会被黑洞，游戏表现比不加速更差。

---

## 1. 拓扑

```
┌─ 内网 ────────────────────┐        ┌─ 路由器 ───────────────────────────┐
│ PS5 / Switch / Xbox       │        │                                    │
│ 192.168.1.50  ──┐         │        │  ┌── akd (Go) ──────────────────┐  │
│ 手机/PC ────────┘         │        │  │ :8080  JSON API + Web 控制台 │  │
└──────────────────┬────────┘        │  │ :1080  本地 SOCKS5（不鉴权） │  │
                   │ br-lan          │  │        └─ dialNode() ────────┼──┼──> 节点 node_ip:9999
        ┌──────────▼──────────┐       │  │           SOCKS5 + RFC1929  │  │     （裸 SOCKS5）
        │ nft prerouting      │       │  └─────────────────────────────┘  │
        │ ip saddr <设备>     │       │            ▲                       │
        │   ├ daddr <节点> return       │            │ 127.0.0.1:1080        │
        │   ├ udp dport 53 return      │  ┌─────────┴──────────┐            │
        │   └ mark 0x1         │       │  │ tun2socks (akd0)   │            │
        └──────────┬──────────┘       │  │ 用户态 TCP/IP 栈   │            │
                   │                  │  └─────────▲──────────┘            │
        ip rule fwmark 0x1 table 100  │            │ 198.18.0.1/15 MTU1400 │
        default dev akd0 ─────────────┼────────────┘                       │
                                      └────────────────────────────────────┘
```

关键约束（写死在 `tun.go` 注释里，也是排障第一条）：

1. 只对**绑定设备的 LAN 入口**打标，路由器自身与其它设备零影响；
2. **DNS 不进隧道**（`udp dport 53 return`）——主机先解析出真实 IP，节点只认 IP；
3. **到节点自身的流量 return**，否则 tun2socks 出站会被自己再抓一次；
4. **MTU 必须 1400**，UDP 没有 MSS 钳制，MTU 不对就是丢包 + 卡顿，且症状和"节点差"一模一样。

---

## 2. 概念映射：原端每个东西在 akd 里对应什么

| 原端（Windows） | akd（OpenWrt） | 代码位置 |
| --- | --- | --- |
| `AK_StartAccelV2` 线程池任务 | `accelStart()` | `handlers.go:accelStart` |
| `verify/accelerate` 换 `user/password` | `accelVerify()` | `handlers.go:accelVerify` |
| `process_name` 按进程识别 | **设备绑定**（MAC/IP）+ `resolveAccelDevice()` | `handlers.go:resolveAccelDevice`、`devices.go` |
| `M4_Init/M4_Start`（master） | `socksStart()` 本地监听 | `socks.go:76` |
| master 连节点 | `dialNode()`（greeting + RFC1929） | `socks.go:275` |
| `[socks5 master connect]` 启动即建连 | `warmNode()` | `handlers.go` |
| 每条游戏连接一个 CONNECT | `upstreamConnect()` | `socks.go:312` |
| 短格式响应兼容 | `readSocksBound()` / 500ms 探测 | `socks.go:542` |
| `M4_SetRouteServer` 分流表 | `tunCommands()` 的 nft 规则 | `tun.go:163` |
| Wintun2socks / Hgate 驱动 | `tun2socks` 进程 + `akd0` | `tun.go:79` |
| `mode_selecter` 两模式 | `pickPlane()`：`forward_mode=auto\|tun\|redirect` | `forward.go:239` |
| `M4_SetUdp2Tcp` | **未实现**（见 §5-C） | — |
| `[socks5 master retry]` 失败退避重试 | **未实现**（预热只记录不重试，见 §4 末） | — |
| `/send/start`、`/send/data_send` | `accelStart()` 内尽力上报、`accelStop()` 汇总 | `handlers.go:accelStart` |

---

## 3. 建连时序：现在实际发生什么

```
用户点「为它加速」（指定设备）
  │
  ├─ accelStart()
  │    ├─ resolveAccelDevice()      设备 key 即 MAC，IP 走 ARP 懒解析
  │    ├─ findNode()                从节点缓存里按 node_id 取 {node_ip, machine_id}
  │    ├─ accelVerify()             ★ 换 user/password（HTTP，唯一一次）
  │    ├─ state.Accel = {...}       落盘，重启能恢复
  │    ├─ socksStart()              0.0.0.0:1080 本地 SOCKS5
  │    ├─ POST /send/start          尽力而为，失败只记日志
  │    ├─ setTiming(0|2)            免费时段发 2，否则 0
  │    ├─ applyDivert(devIP, nodeIP)  ★ 真正把设备流量导进隧道
  │    ├─ go warmNode()             ★ 启动即向节点握手（验账密/端口/协议）
  │    └─ go autoProbeUDP()         后台实测节点 UDP 能力
  │
  └─ 设备第一条流量到来时才建立数据连接
       ├─ 内核 → tun/redirect → 127.0.0.1:1080
       ├─ handleClient()          源 IP 校验（只放行绑定设备）
       ├─ dialNode()              TCP 连 node_ip:9999 + greeting + RFC1929
       ├─ upstreamConnect()       CONNECT 目标 → 节点回 05 00
       └─ relay()                 双向中继，累计上下行字节
```

**两段式**：`warmNode()` 在加速启动时就把"节点通不通"验掉（只握手、不传数据）；真正的数据连接仍是懒加载，由设备第一条流量触发。这样既对齐了原端 `[socks5 master connect]` 的语义，又不会为没有流量的设备白占一条长连接。

---

## 4. 缺口 A：启动即建连（已实现）

### 为什么必须做

- 节点抖动（跨境链路很常见）时，用户看到的是"游戏卡/连不上"，而不是"节点连不上"；
- 无法在加速详情页给出**首包前**的节点握手耗时；
- `password` 是一次性凭据，预热时顺带验证凭据有效性，能把"鉴权过期"提前暴露。

### 实现（`handlers.go:warmNode`）

`accelStart()` 与 `resumeAccel()` 在导流下发之后各起一个 goroutine：

```go
go c.warmNode() // 启动即建连：节点/凭据有问题必须在玩家进游戏之前暴露
```

`warmNode` 做三件事：

1. 取 `Accel` 值快照（不占业务锁，握手期间 `status` 轮询不受影响）；
2. `dialNode(node_ip, 9999, user, pass)` —— 只验 greeting + RFC1929，握手成功立刻 `Close()`，真实数据连接仍由流量触发；
3. 把耗时与错误写回 state，**但只在仍指向同一节点时写**（避免把 A 节点的失败记到 B 节点头上）。

对外暴露在 `status.accel`：

```json
"node_warm_ms": 114,
"node_warm_err": ""
```

`node_warm_err` 非空即"节点当前连不上"，UI 可以直接把它显示在数据面那一行后面，不必等玩家报障。

### 实测（Windows 核心，2026-11-01 00:15）

```
2026/11/01 00:15:52 [verify] ... password":"2259463352" ...
2026/11/01 00:15:52 [socks] 本地 SOCKS5 已监听 0.0.0.0:1080
2026/11/01 00:15:52 [accel] 已恢复加速：雷电模拟器 / 石家庄电信001 (106.119.179.182)
2026/11/01 00:15:52 [warm] 节点 106.119.179.182:9999 握手成功 114ms（账密有效、端口可达）
2026/11/01 00:15:52 [probe] 握手成功 122ms
```

`curl /api/status` 回读：`"node_warm_ms":114,"node_warm_err":""`。

预热成功即同时证明"账密有效 + 节点端口可达 + 协议兼容"三件事，这三件原本要等玩家进游戏才知道。

### 还没做的加强版

失败后按 1s/3s/9s 退避重试 3 次，全失败则把 `divertNote` 改成"节点不可达，加速未生效"。当前只记录不重试、不阻断加速（节点可能只是瞬时抖动）。

---

## 5. 缺口 B~D

### B. 节点多入口 IP 选优

现状：`normalizeNodes()` 固定取 `node_ip_list[0]`（`handlers.go:890`）。

原端在 `node_ip_list`（如 `["171.43.243.117","183.95.69.114","223.76.112.107"]`）里挑优。改法：

1. `NodeInfo` 增加 `IPs []string`，`normalizeNodes` 全量收集；
2. 预热时对候选 IP 并发 `dialNode`（每路 3s 超时），取最快成功者写回 `Accel.NodeIP`；
3. 只要有一个成功就继续；全失败才报错。

代价：加速启动多 100~300ms（可并发，取最小）。收益：单入口抽风时自动绕过，这是跨境链路最实用的一层冗余。

### C. UDP：三条路，按代价排序

| 方案 | 做法 | 前置条件 | 评价 |
| --- | --- | --- | --- |
| C1 维持门禁 | 节点无 UDP 就只用 REDIRECT，UI 明说"仅 TCP" | 无 | **当前选择**，诚实但功能缺失 |
| C2 UDP over TCP | 自研封装：UDP 报文加长度头塞进既有 SOCKS5 TCP 隧道 | 节点侧要能解封装 | 节点已不返回 `udp_port`，**大概率无解** |
| C3 换节点/自建中转 | 找支持标准 UDP ASSOCIATE 的节点，或自建一级中转 | 有可用节点 | 门禁会自动放开，代码零改动 |

判断依据：`autoProbeUDP()` 已经能区分 `supported` / `no-relay` / `unreachable` 三种结论。**只要哪天探测返回 `supported`，`pickPlane()` 会自动把数据面从 REDIRECT 升到 TUN**，不需要改代码。这就是把"能力探测"和"数据面选择"解耦的价值。

### D. 凭据时效

`password` 每次 verify 都换（抓包三次分别是 `3682383408` / `3166384752` / `1925384883`）。当前实现是加速期间复用同一对。

风险：长时间运行后节点侧可能使凭据失效，表现为新连接 `01 01` 认证失败。处理：`dialNode` 返回认证失败时，重新 `accelVerify` 一次并用新凭据重试（只重试一次，避免打死服务端）。

---

## 6. 打包与真机部署

### 6.1 当前包的三个缺口（必须先补，否则装上去跑不起来）

1. **包内还是 C 版 akd**。`openwrt/akd/Makefile` 用 `$(TARGET_CC)` 编 `src/*.c`，而新内核在 `wincore/*.go`。要改成 Go 交叉编译（`GOOS=linux GOARCH=mipsle GOMIPS=softfloat` 之类，视机型），或引入 `golang-package.mk`。
2. **依赖没写**。`DEPENDS` 只有 `libcurl libjson-c ca-bundle`，TUN 路线实际需要：
   ```
   DEPENDS:=+kmod-tun +ip-full +nftables +kmod-nft-nat
   ```
   `tun2socks` 在官方 feed 里没有稳定包；已改为 CI 按 target 交叉编译固定版本，
   安装到 `/usr/libexec/akd-tun2socks`，C 版 `split.c` 优先调用该内置路径。
3. **桥名/表号/标记写死**。`tun.go`、`forward.go` 里 `iifname "br-lan"` 是硬编码，部分固件是 `br-lan` 之外的桥名（如 `br0`、`lan`）。应提到配置项（`lan_if`），UCI 与 `akd.json` 都要能改。

### 6.2 真机操作顺序

```sh
# 1. 依赖
opkg update
opkg install kmod-tun ip-full nftables kmod-nft-nat

# 2. 装包（或手工放二进制先验证）
opkg install /tmp/akd_*.ipk
/etc/init.d/akd enable && /etc/init.d/akd start
logread -f | grep akd          # 另开一个窗口

# 3. 登录（手机验证码，需要腾讯验证码票据）
#    打开 http://<路由器IP>:8080 完成登录

# 4. 设备页：给主机打标记（MAC 或 IP + 类型 + 名字）
#    —— 这一步替代原端的 process_name，"为它加速"就是绑定它

# 5. 选游戏 / 区服 / 节点 → 点「为它加速」
```

### 6.3 手工验证（不依赖 UI，排障时最有用）

```sh
# a) 本地 SOCKS5 是否起来
netstat -lntp | grep 1080

# b) 整链是否通（本地 SOCKS5 → 节点 → 目标）
#    注意用 socks5h 让它把目标交给上游，别在本地解析
curl -x socks5h://127.0.0.1:1080 -s --max-time 15 http://ip.3322.net
# 返回的 IP 应该“不是”家里宽带 IP —— 而是节点出口

# c) 数据面规则
nft list table inet akdproxy
ip rule show | grep fwmark
ip route show table 100
ip -brief addr show akd0

# d) 设备流量是否真的进了隧道（需要 conntrack-tools）
opkg install conntrack-tools
conntrack -L | grep 192.168.1.50 | head

# e) 节点 UDP 能力结论
curl -s --noproxy '*' http://127.0.0.1:8080/api/status | grep -o '"udp_[a-z]*":"[^"]*"'
```

**b 是最硬的判据**：它一条命令同时证明"本地 SOCKS5 正常 + 账密有效 + 节点可达 + 节点能出网"。b 通而主机不通，问题一定在 nft/路由层（桥名、设备 IP、fwmark）；b 不通则问题在节点或凭据。

---

## 7. 验收判据与排障对照

| 现象 | 最可能原因 | 查法 |
| --- | --- | --- |
| UI "加速中"，主机完全没网 | nft 规则未命中（桥名不对/设备 IP 变了） | `nft list table inet akdproxy` 看 `iifname`；`conntrack -L` 看流是否还在 |
| 主机能上网页，游戏连不上 | 游戏走 UDP，被门禁挡在隧道外 | `/api/status` 看 `udp_verdict`；`udp_note` 会写明原因 |
| 隧道通但游戏登录失败 | 目标用了域名，节点 `05 01` 拒 | 看日志 `[socks] 节点 CONNECT 被拒绝 (rep=1)` |
| 延迟高、丢包、画面卡 | MTU 没到 1400 / 节点选错 | `ip link show akd0`；换节点对比 |
| 半夜开始失效、UI 仍显示加速 | 设备 DHCP 换了 IP | `watchDivert()` 15s 巡检；日志有 `[divert] 设备 IP 已变化` |
| 加速一会儿就断、重连 | 凭据失效或节点踢人 | 日志 `节点用户密码认证失败` → 缺口 D |
| `planned` 而不是 `active` | 设备解析不到 IP（未开机/不在 ARP） | `/api/status` 的 `forward_note` 会直接说明 |

---

## 8. 一句话总结落地顺序

1. **先改打包与桥名配置**（不改这个，新内核装不上去）—— 未做；
2. **加启动预热建连**（缺口 A）—— **已完成并实测**（握手 114ms，`node_warm_ms` 已暴露）；
3. **加多 IP 选优**（缺口 B，跨境链路刚需）—— 未做；
4. **UDP 听探测结果**（缺口 C，等节点侧或换节点）—— 代码已就绪，不用改。

第 2、3、4 步都只动内核内部，不碰协议、不需要新节点，属于"立刻能变好"的部分；第 1 步是前提。

---

## 9. 改动记录

| 时间 | 改动 | 位置 |
| --- | --- | --- |
| 2026-11-01 | 新增 `warmNode()`：加速启动/恢复即向节点握手，结果落 `state.Accel.WarmMS/WarmErr/WarmAt`，经 `status.accel.node_warm_ms/node_warm_err` 暴露 | `wincore/handlers.go`、`wincore/state.go` |
