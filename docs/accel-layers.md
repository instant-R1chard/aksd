# 加速器的四层分流，以及 WFP / OpenWrt 的能力边界

> 2026-11-04 定案。回答三个问题：
> 1. 手工 SOCKS5 能拿到台服，TUN 全自动却拿到国区——差在哪？
> 2. 能不能让 akd 直接做原端那种 **WFP 按进程拦截**？
> 3. 这套东西在 **OpenWrt** 上还能不能成立？

---

## 0. 先把问题放对位置

「加速没生效」在这套架构里有三种完全不同的故障，症状却一模一样（商店还是国区）：

| 层 | 故障 | 症状 | 怎么区分 |
|---|---|---|---|
| 隧道 | 没连上节点 | 全都不通 | `forward_mode: planned`、节点 warm err |
| 路由 | **该进隧道的目标没进** | 能上网、商店判区 CN | `Find-NetRoute <目标IP>` 走物理网卡 |
| 身份 | 账号钱包地区 | 货币永远 CNY | 换 IP 也没用，是账号属性 |

2026-11-04 那次是第二种。证据链：

- 手工 `curl --socks5-hostname` 走节点 → `Set-Cookie: steamCountry=TW`，页面 `NT$` 出现 1045 次；
- 同一台机器开着加速 → `store.steampowered.com` 解析到 `23.45.138.131`，
  `Find-NetRoute` 显示走 `Ethernet0`，出口中国 IP；
- `route.source = game, prefixes = 977`（后收敛到 83），但表里只有 `23.45.96.0/24`
  和 `23.45.201.0/24`，**没有 `23.45.138.0/24`**。

所以不是隧道坏，是「谁该进隧道」这个判定错了。而判定的依据，就是下面这四层。

---

## 1. 四层，从下往上

```
┌─────────────────────────────────────────────────────────┐
│ L3 进程层   WFP / WinDivert / 注入                        │ 原端在这里
│     "某个 exe 的流量，全部进隧道"                          │ 需要签名驱动
├─────────────────────────────────────────────────────────┤
│ L2 路由层   route_table_new + promoteTo16 + 运行期学习     │ akd 的主战场
│     "这些网段，全部进隧道"                                 │ 纯用户态、纯 IP
├─────────────────────────────────────────────────────────┤
│ L1 域名层   DNS 旁听 → 域名→IP → 即时补路由                │ ★ 本次新增
│     "这个域名解析出来的 IP，进隧道"                         │ 纯用户态、跨平台
├─────────────────────────────────────────────────────────┤
│ L0 隧道     wintun → tun2socks → SOCKS5 → 节点             │ 已验证可用
└─────────────────────────────────────────────────────────┘
```

**层越低越精确，但越依赖"枚举"**。L2 是枚举网段——枚举就一定会漏。
L1 是枚举域名——域名是有限的，而且解析是连接的**前置动作**，漏不掉。
L3 是枚举进程——最准，但要驱动。

`L0` 已经在工作（手工 SOCKS5 证明了它）。问题只出在「入口」：没有进程维度、
也没有域名维度时，只能用一张不完整的 IP 表去猜。

---

## 2. L1 域名层：本次的实现（`dnsproxy.go` / `dnsroute.go` / `dnsredirect_windows.go`）

### 为什么是 DNS，而不是抓包

时序上，应用要连 `store.steampowered.com`：

```
解析域名  ──►  connect(23.45.138.131)  ──►  TLS  ──►  HTTP
   ↑
   这里拦下，路由已经下好了
```

DNS 是**连接之前**唯一必经的可观测点。在这里补路由，连接一次都不会漏。
事后抓包再补，第一条连接已经直连了，商店的判区结果也就定了。

### 链路

```
应用 ──DNS──► 127.0.0.1:53 (akd)
                   │  ① 原样转发给"改成 127.0.0.1 之前"抓到的上游
                   │     出口绑物理网卡（directControl），否则会绕回 TUN
                   │  ② 旁听应答，拿 (域名, [A 记录])
                   │  ③ noteDomainResolved 判定 → 立刻 pushRoutes → 再回给应用
                   ▼
              上游 DNS（10.0.0.1 之类）
```

### 判定规则：邻域外推，不是域名白名单

```
域名解析出 IP  ──┬── 已在目标集 → 什么都不做
                 ├── 与已下发的任一段共享 /16 → 收 /24，立即下发
                 └── 其它 → 忽略（那是别的网站，拉进隧道就是整机绕出国）
```

为什么不用 `steampowered.com` 后缀白名单：那只是把"特判"从 IP 层搬到域名层，
换一个游戏照样漏。**加速器不是 Steam 专用工具**。

邻域外推用的是"这张表本来就在描述这个游戏的服务端"这一事实——表里出现了
`23.45.x`，说明这个游戏的 CDN 家族在 `23.45.0.0/16`；域名解析出来的
`23.45.138.131` 属于同一家族，收下。对任何游戏都成立，不需要知道它叫什么。

三道阀：只收境外（`isChinaIP`）、只在白名单模式下工作（`routeCur` 非空）、
总量上限 512 段（`dnsLearnMax`）。

### 安全约束

| 风险 | 处理 |
|---|---|
| 把用户 DNS 改坏 | 只在 TUN **成功激活后**启用；`winTunStopLocked` 第一件事就是恢复 |
| akd 被强杀留下 `127.0.0.1` | 下次启动 `recoverStaleDNS()`：53 端口无人应答才复位为 DHCP |
| 53 端口被占 | `startDNSProxy` 直接失败 → 回退为"仅按表下发"，不影响加速 |
| 上游 DNS 全挂 | 立刻回 SERVFAIL（不是干等），应用马上失败重试，不卡十秒 |
| akd 自己的心跳被自己劫持 | 控制面 IP 在改 DNS **之前**解析并 /32 旁路 |

### 它解决什么、不解决什么

- 解决：**表里只有邻近 /24、没有实际在用的那个 /24**（Steam 商店这一类）。
- 不解决：**表里完全没有这个 CDN 家族**（一个 /16 都不沾）。这种只能靠 L3 或
  「全境外兜底」，而后者会把浏览器一起绕出国（`cn.bing.com → 首尔 Akamai → 403`
  就是这么来的）。

---

## 2.5 平台伴随：加速一个游戏时，平台自己也得进来

2026-11-04 04:38 实测《猛兽派对》（game 305）：

```
route_table_new 62 条 → 清洗后 47 段，全是 AWS GameLift 的那一套
（18.136.x / 3.82.x / 34.199.x / 52.119.x …）
Steam 商店的 23.45.x —— 一条都没有
```

结果：游戏服务器在隧道里，商店在隧道外。出口还是中国，判区还是 CN，
下载地区不变，国区下架的游戏搜不到。而接口返回里明写着
`tips: "已同时加速Steam平台"`。

原端做得到，是因为它按进程抓 `Steam.exe`：只要客户端在跑，它所有的连接
（商店、社区、下载、游戏）都在隧道里。**这不是"表"能表达的东西**，表描述
的是游戏服务器，不描述平台。

### 等价做法：启动器表

`launcher.go` 是一张表，不是 if-else：

| 启动 URI | 跟进域名 | 说明 |
|---|---|---|
| `steam://` | steampowered.com / steamcommunity.com / steamstatic.com / steamcontent.com / steamserver.net / steam-chat.com | Steam 平台 |
| `com.epicgames.launcher://` | epicgames.com / epiconlineservices.com / unrealengine.com | Epic |
| `uplay://` | ubisoft.com / ubisoftconnect.com | Ubisoft Connect |
| `battlenet://` | blizzard.com / battle.net | 战网 |
| `origin://` | ea.com / origin.com | EA App |

游戏详情里的 `startup` 字段（`steam://rungameid/1260320`）决定用哪一行。
加一个平台只需加一行，和"哪家公司"无关。

这些域名的解析结果由 DNS 层**强制收进目标集**，不经过"邻域外推"——
它们的 CDN 和游戏服务器通常完全不在一个 /16，邻域永远盖不到。
仍然保留 `isChinaIP` 排除：平台的国内边缘节点该直连就直连。

### 一个副作用要提前接受

平台伴随意味着"加速游戏 = 同时也加速平台"。用户体感是对的（原端就是这样），
但这确实超出了"只加速这一个游戏"的字面含义。如果只想加速游戏本体，
把 `launcherTable` 里对应那一行去掉即可。

---

## 3. L3 进程层：原端怎么做的，我们能做的到吗

### 原端

`AKPlatform` 装了自研 WFP 驱动（`wfp`/`nf` 一套），按 `process_name` 只把游戏
进程的流量重定向到本地 `subagent`。所以它**根本不需要 route_table 准确**——
表只是"额外的直连例外"。

### 真 WFP 重定向的硬门槛

| 能力 | 需要什么 | akd 现状 |
|---|---|---|
| 按进程 **阻断/放行**（permit/block filter） | 用户态 `FwpmFilterAdd` + 管理员 | **可以做**，但只能拦，不能改道 |
| 按进程 **重定向到本地代理** | 内核 callout 驱动（`FWPS_LAYER_ALE_CONNECT_REDIRECT_V4`） | 需要另写 `.sys` |
| 让 Windows 加载这个 `.sys` | EV 代码签名证书 + 微软 attestation/WHQL 签名 | 每年证书成本 + 送审流程 |

结论：**"原端那种 WFP"不是一个功能，是一个签名驱动产品。** Go 写不出来，
也不该为了这个把 akd 变成带内核驱动的安装包。

### 零签名的两条替代路

**A. WinDivert（推荐，若真要做进程级）**

WinDivert 是已签名的开源驱动（LGPLv3），支持按 `processId` 过滤，能把包
`capture` 后重新 `inject` 到本机 TUN。等价于"用户态 WFP callout"。

```
游戏exe的包 ──WinDivert(processId=xxx)──► 重注入 wintun ──► tun2socks ──► 节点
其它进程的包 ──WinDivert 放行（不碰）
```

代价：随包分发 `WinDivert.dll` + `WinDivert64.sys`、安装内核服务、杀软存在感、
与反作弊的兼容性未知。**收益是在 L1/L2 都失效时仍然覆盖**。

**B. 用户态 WFP 白名单阻断（不推荐）**

用 `FwpmFilterAdd` 给游戏进程加一条"除隧道网段外全部阻断"。它不改道，只断路：
游戏连到表外 IP 时直接失败。比"直连判区"更糟——用户看到的是连不上。

### 什么时候才值得上 L3

只有当 L1 也覆盖不了（表里连 /16 都没有）**并且**确实有大量用户在抱怨时。
在那之前，L1 的性价比高两个数量级：一个 UDP socket vs 一个签名驱动。

---

## 4. OpenWrt：没有进程，但有更好的牌

### 为什么"按进程"在路由器上不存在

路由器转发的是**别人**的包。一个来自 `192.168.1.20:27015` 的包，在内核里
没有"进程归属"——它不属于路由器上任何 exe。原端的 WFP 思路在这里根本无法
翻译。

### 但路由器有 L1 的等价物，而且更强

| Windows | OpenWrt |
|---|---|
| 系统 DNS 指向 127.0.0.1 | dnsmasq 是所有下游设备的 DNS |
| akd 旁听应答 | dnsmasq `ipset=` / `nftset=` 直接写集合 |
| 单机生效 | **一次覆盖整个局域网** |
| 要改系统配置、要能回滚 | 纯配置，无副作用 |

也就是说，L1 在 OpenWrt 上是**原生能力**，不需要 akd 做任何事：

```
# /etc/config/dhcp
config dnsmasq
    option confdir '/etc/dnsmasq.d'

# /etc/dnsmasq.d/akd.conf
ipset=/steampowered.com/steamcontent.com/akd_targets
```

nft 侧按 `@akd_targets` 引流即可。**但注意：这又回到了"域名后缀白名单"**——
和 §2 的通用性矛盾。所以 OpenWrt 上的正确做法不是抄 dnsmasq 的 ipset，
而是复用 akd 的**邻域外推**：nft 集合的成员由 akd 计算（游戏表 + 学习集 +
域名层结果）后增量下发。

当前 OpenWrt 走的是设备级全量转发（`divert_linux.go`，nft 按设备 IP 抓），
**不需要**收敛，所以这件事没有排期。真要做，出口在 `nftset` 的增量元素，
不在 akd 的进程里。

### 一张表说清三条路的取舍

| | L1 域名层 | L2 路由层 | L3 进程层 |
|---|---|---|---|
| Windows | ✅ 已实现 | ✅ 已实现 | ⚠️ 需签名驱动 / WinDivert |
| OpenWrt | ✅ 原生（dnsmasq） | ✅ nft | ❌ 概念不成立 |
| 需要管理员 | 是（改 DNS） | 是（改路由） | 是（装驱动） |
| 能覆盖"表完全没有"的情况 | ❌ | ❌ | ✅ |
| 误伤其它程序 | 低（邻域 + 境外双阀） | 中（表不准就漏/误） | 最低 |
| 失效时的后果 | 漏加速（不影响上网） | 漏加速 | 可能断网 |

---

## 4.5 UDP：加速器对手感无能为力的那一半

2026-11-04 实测《猛兽派对》北美服延迟：加速前 232ms，加速后 247ms。

这不是"加速没生效"，是**这一类流量根本没进隧道**：

```
udp_capable = false
udp_verdict = no-relay
udp_note    = 试过 5 个候选端口均无 UDP 回包
```

联机对战走 UDP。节点对 `UDP ASSOCIATE` 只回 `05 00`（认证通过）却不给中继
端点（BND.PORT=0），后续 9999/2086/2087/2088/10000 五个候选端口全部无回包。
客户端侧的协议是实现了的（`udprelay.go`，`a5 5a` + GTP v2），缺的是**节点
侧的 UDP 中继**。

所以当前的行为是：**UDP 一律直连**。这一点是刻意选的——把 UDP 硬塞进一个
不转发 UDP 的节点，结果是"连接建立、永久无回包"，游戏表现为一直转圈、反复
重连，比不加速更糟。

要真的降低联机延迟，只有一条路：**换到支持 UDP 中继的节点**，或者服务端把
这个能力打开。这不是客户端改代码能解决的。

同理，测延迟时的数字只反映本地线路质量；TCP 那一半（登录、商店、下载、
社区）确实是走节点的，所以商店判区会变，而 ping 不会变。

---

## 5. 怎么验证（下次实测照这个走）

一条命令：`wincore\check-steam.cmd`（只读，不改任何东西）。它按顺序查四层：

1. **状态层**：`forward_mode=active`、`route.source=game`、`platform.active=true`、
   `dns.failed=0`、`bytes_down>0`
2. **路由层**：把 `store.steampowered.com` 当前解析出的每个 IP 逐个 `Find-NetRoute`，
   必须全部 `akd0`（不能是 `Ethernet0`）
3. **判区层**：`curl --noproxy '*' https://store.steampowered.com/` 的
   `Set-Cookie: steamCountry=XX`，这才是 Valve 眼中的地区
4. **客户端层**：`htmlcache` 时间戳（旧 cookie）+ Steam 进程状态

手工等价命令：

```powershell
Resolve-DnsName store.steampowered.com -Server 127.0.0.1
Find-NetRoute -RemoteIPAddress <上一步的IP> | Select-Object InterfaceAlias, NextHop
curl.exe -s -D - -o NUL --noproxy '*' https://store.steampowered.com/ | Select-String steamCountry
```

三条同时成立才算"加速生效"：**路由命中 + 出口境外 + 判区正确**。
少一条就要回到 §0 的表格里定位是哪一层。

> 注意 `curl` 在 PowerShell 里是 `Invoke-WebRequest` 的别名，`curl -s` 会被解析成
> 参数错误（"请为以下参数提供值: Uri"）。必须写 `curl.exe`。

---

## 7. 桌面端为什么"加速了还是国区"

三层，从网络到本地：

| 层 | 判据 | 能不能被网络改变 |
|---|---|---|
| 商店页面 | `steamCountry` cookie | 能（`check-steam` 第 3 层证明） |
| 下载区域 | `config.vdf` 的 `CellIDServerOverride` | 不能——本地强制值，写的是 204（上海） |
| 货币单位 | 账号钱包地区 | 不能——账号属性 |

所以"桌面端还是国区"要拆开看：商店内容取决于 cookie（可修），下载区域取决于
那个覆盖键（要删掉才回到自动），货币取决于账号（永远修不了，国区账号就是 CNY）。

`wincore\fix-steam-client.cmd` 处理前两项，都先备份：

- 删 `CellIDServerOverride`（备份 `config.vdf.bak-<时间戳>`），Steam 回到"自动选择"，
  按出口 IP 重新算 cell；
- 把 `%LOCALAPPDATA%\Steam\htmlcache` 改名（备份 `.bak-<时间戳>`），扔掉旧
  `steamCountry` cookie 和商店页面缓存。

必须在 Steam 完全退出（含托盘）时做，否则 Steam 退出时会把配置覆盖回去。

---

## 8. 吞吐：为什么 TUN 比 SOCKS 慢三倍

同一条链路、同一个节点实测（1MB 的商店首页）：

```
TUN    total 9.9s / 12.8s   100KB/s /  77KB/s
SOCKS  total 6.4s /  2.6s   155KB/s / 383KB/s
```

三个叠加的原因，全部在 `tun_windows.go` 里修掉了：

1. **拥塞控制是 reno**。tun2socks 的 `option.WithDefault()` 硬编码 `"reno"`，
   丢一个包就砍半窗口，跨洋链路 2% 丢包率下吞吐剩不到三成。改成 `cubic`。
2. **接收缓冲自动调优默认关**。窗口钉死，BDP = RTT 150ms × 带宽 时窗口不够就吃
   不满。开 `option.WithTCPModerateReceiveBuffer(true)`。
3. **wintun 网卡的 IPv4 MTU 是 65535**。`tun.Open(name, 1400)` 里的 1400 只作用于
   gVisor 那一侧，落不到 Windows 的网卡对象上（NDIS 默认报 65535）。Windows 据此
   算 MSS，超大段到物理网卡才分片，丢一片整包重传。用 `netsh ... set subinterface
   mtu=1400` 显式钉住。

另外 `status.tun_running` 在 Windows 上恒为 `false`——`tunRunning()` 查的是 OpenWrt
那边外部 tun2socks 的进程句柄，而 Windows 是内嵌 gVisor 栈、没有子进程。这条假
信号会把人带偏（本轮排障就差点被它骗），已改为平台相关的 `tunActiveAny()`。

---

## 8.1 UDP：为什么 ping 一直不变

`status.udp_verdict` 长期显示 `no-relay`，据此 `winSplitDialer.DialUDP` 无条件
直连 —— 联机对战走的是 UDP，所以"加速了但延迟没变"。这个结论本身是错的：

**probe 用错了封装。** 它发的是标准 SOCKS5 UDP 报文（`00 00 00 01 + addr + port`），
而节点只认 `udprelay.go` 里那套 `a5 5a` 私有封装（外层头 24B + token 4B + sess 6B
+ GTP v2 内层）。标准报文对节点就是垃圾，当然一个都不回。

修了三处：

1. `probe.go` 新增 `spyRoundTrip()`，用**真实数据面封装**发一轮（join `01 01` +
   原始负载、再 `gtpSync`、回包按 `outerDnHdr + GTP` 解），标准封装全失败后用它复核；
2. `tun_windows.go` 的 `DialUDP` 在 `udpCap().ok` 为真时返回 `relayPacketConn`，
   UDP 真正进 `udpRelay`；没测通仍然直连（不拿未验证的链路当默认）；
3. `relaypc.go` 把 `udpRelay` 包装成 `net.PacketConn`（WriteTo → `sendTo`，
   ReadFrom ← 下行队列，Close 必须能唤醒阻塞中的 ReadFrom）。

注意 §8 的吞吐调优与本节无关：TCP 早就通，只是慢；UDP 是根本没进隧道。

### 8.2 更正（2026-11-04 晚）：§8.1 的修法还是错的

> 本节对**内层封装**的描述（join = `01 01` + 负载、GTP v2、节点回 `01 02` ACK）
> 已被 §8.3 用逐帧统计推翻，保留原文只为记录排查路径。**按目的地判定 + 冷却**
> 这部分设计仍然有效。

§8.1 说"改用真实封装再 prob 一遍就对了"，实测下来 `capable` 依然是 `false`，
日志是 `[probe] 私有封装也不通：私密封装无回包`。原因不是封装，是**目标**：

节点对 UDP 目的地做的是**游戏流量白名单**——`223.5.5.5:53` / `8.8.8.8:53` 这类
DNS 目标它直接丢，不回包也不 RST。这件事其实早就写在 `udprelay.go` 的定案 3 里：
ak7 上行 34788 帧 / 下行 20256 帧，join 后 115ms 就有 `01 02` ACK；当年"UDP 全无
回包"只是因为拿 `8.8.8.8:53` 当目标。

所以：**用 DNS 去探游戏 UDP，标准封装不行，私有封装一样不行。** `capable=false`
是把"没测出来"说成了"不支持"，然后这条假结论把 UDP 永久锁在直连上。

现在的做法（`udprace.go`，判定不再依赖 probe，而且**按目的地**判）：

| 状态 | 触发 | 行为 |
|---|---|---|
| 目的地 `unknown` | 该目的地首包 | 先发中继（join），最多等 600ms 这个会话的第一帧下行 |
| 目的地 `relay` | 收到该会话的 `01 02` ACK / `02 00` 地址反射 / 任意数据帧 | 这条流走中继，之后不再等 |
| 目的地 `direct` | 600ms 没回 | 这一包补发直连，之后这条流直连 |
| 整场 `dead` | 连续 2 个目的地都超时 | 冷却 20s 内新流直连；到期自动解除 |

**判死必须带冷却**（2026-11-04 05:44 实测补上）。原来的判死是永久的，只要连吃
两个 miss 就把"本次加速的 UDP 全直连"钉死。我用两个任意端口往隧道里发了两包
（节点按游戏白名单不转这种目标），`dead=true` 就地锁死——也就是说，机器上任何
第三方软件的 UDP（浏览器 QUIC、别的心跳）都能把游戏的对局流量永久关在门外。
现在 `noteMiss` 只置 `deadAt`，`isDead()` 惰性判断时间：到期自动复位 `missN` 重试；
反过来，只要收到任意一帧下行就把判死立刻撤销（已经证明能转，没理由再拦）。

已经在隧道里之后（至少一条流被确认），新目的地改成"先中继 + 600ms 异步降级"：
好的情况零延迟，坏的情况只丢首包，不拖慢后续，也不会把别的流带偏。

手动挡（排障 / A-B 用，重启 akd 生效）：`AKD_UDP=direct`（全直连）、
`AKD_UDP=relay`（强制全中继，用来验证节点到底转不转）。

两个刻意的取舍：

- **只等首包、不并发双发。** 中继与直连的源端口不同（中继出口端口在节点上），
  同一个首包发两路，服务器会看成两个会话——比不加速还糟。所以超时之后才补发直连。
- **判错的方向必须安全。** 判不出来就走直连：宁可没加速，也不能把对局流量倒进黑洞。

排障看 `status.data.accel.udp_relay`：

```json
{"mode":"idle|racing|tunnel|direct","dials":N,"acks":N,"relay_tx":N,
 "relayed":N,"direct":N,"dests":[{"dest":"18.136.56.5:7777","state":"relay|direct|racing",
 "pkts":N,"ack_ms":N}],"dests_relay":N,"dests_direct":N,"wait_ms":600}
```

三个数字按顺序读，一步排除一种可能：

| 现象 | 含义 | 下一步 |
|---|---|---|
| `dials=0` | 一条 UDP 都没进 TUN | 游戏没在对局 / 对局服务器不在目标集 → 路由层问题 |
| `dials>0` 且 `mode=idle` | 进了 TUN，但中继句柄没建出来 | 看日志 `[udp] …中继句柄建不出来`，查 token/节点 |
| `mode=racing` | 有流在等 ACK | 等 600ms 后看它落到 `tunnel` 还是 `direct` |
| `mode=tunnel` / `acks>0` | 节点确实在转 | 若延迟仍不降，是节点路径本身不优，换节点 |
| `mode=direct` | 节点不转这些流 | 客户端无解，换支持 UDP 的节点 |

`dests` 里每一条都带 `ack_ms`：100~150ms 基本是节点自己回的控制帧（ak7 实测
115ms），几百毫秒更接近真实服务器首包——能分辨"节点在转"和"服务器在回"。

`probe` 的结论也从 `no-relay` 改成了 `unverified`——它只能回答"节点给不给 SOCKS5
UDP 中继端点"，回答不了"游戏首包转不转"，别让它越权下结论。

### 8.3 定案（2026-11-04 06:45，含对 06:10 那版的更正）：内层没有任何封装

§8.1/§8.2 假定内层是「`01 01` + 游戏首包」和「GTP v2 DATA」，06:10 那版据此全部删掉。
**删除是对的，但当时给的理由和"证据"有两处是错的**，这里一并更正 —— 06:10 版曾断言
「节点回 `01 02` ACK 不存在，那是游戏服务器的业务应答」以及「6 帧 0x41 = 6 次重发」，
这两条都站不住。

先说站得住的部分（逐帧统计，ak7 34788 上行帧 / ak8 29412 上行帧）：

| 检查项 | 结果 |
|---|---|
| 符合 GTP v2（ver=2 / off=10 / type=1 / size==len）的上行帧 | **0 / 34788** |
| 外层 `[8]` 的取值 | `0x01` 34770 帧、`0x41` 18 帧 |
| 首帧（0x41）inner 的前 6 字节 | 5782→`01 01 02 06 00 4e`、5783→`01 00 00 00 00 00`、8000→`28 00 00 00 c0 00` |

**为什么内层确实没有封装**（换了个更强的判据）：`01 01` 后面那串 TLV 是游戏自己的
大厅握手 —— ak7 与 ak8 是两次独立对局，`lobby code` 都是 `NPW6J5`、昵称都是
`wHysoSerious*`，只有 `psess-<uuid>` 不同。真正的封装前缀不可能带业务字段。
而且 8000 那条 QUIC 长头（`28 00 00 00 c0 00` = Initial 包）根本没有 `01 01`——如果
它是封装前缀，QUIC 也必须带。所以：**内层逐字节透传，一个字节都不加**。

**更正 1：0x41 的 18 帧不是"6 次重发"**。pcapng 的 EPB 时间戳是 `ts_high@+12 / ts_low@+16`
（单位 µs，`debug/handshake.py`），按对之后那 6 个"相同帧"彼此只差 **10µs** —— 那是抓包
驱动的重复投递，不是重传。实际每目的地只有 **1 帧**首包。

**更正 2：节点会回包，往返 115ms**。首帧发出 `1793552207922716` → 节点 183B 下行帧
`1793552208037873`，差 115.2ms；整段抓包跨度 179.8s 与 ak7 的会话时长吻合。所以
"UDP 全无回包"不是协议不通，而是**那几条流本来就不该被转**（见 §8.4）。

修法（`udprelay.go`，保持 06:10 的实现）：内层 = 游戏原始 UDP 载荷；外层 `[8]` 首帧
0x41、后续 0x01；不发 `03 xx` 同步帧、不发 `01 05` 保活（`01 05` 在 ak7 里出现 5712
次，是游戏数据不是心跳）。`decodeDown` 只有 `02 00` 开头算控制帧，其余原样投递。

回归测试：`TestOuterUpMatchesAk7Join`（逐字节对齐金标帧）、`TestOuterUpLaterFrameFlag`
（后续帧必须 0x01）、`TestDecodeDownPassesGameData`。

复现脚本：`debug/handshake.py`（握手时间线 + 真实 RTT）、`debug/first_frames.py`
（各目的地首帧与后续帧前缀）、`debug/inner_class.py`（内层分类）、`debug/udp9999_flow.py`
（双向五元组）、`debug/tcp9999_payload.py`（TCP 9999 是 15s 心跳，与 UDP 无因果）。

### 8.4 更正（2026-11-04 06:50）：那 6 行 `[!!]` 里的目的地不是游戏

`check-steam` 上一轮报的 16 个目的地，逐个查下来是：

| 目的地 | 是什么 |
|---|---|
| `5.223.49.51:5349`、`188.245.32.45:5349`、`178.156.154.131:5349`、`5.223.67.77:5349` | TURN over DTLS（Xbox / Game Bar 的语音与串流） |
| `88.198.152.68:60080`、`:55920`、`2.0.0.88:16666`（415B DTLS 握手） | 同上 |
| `155.133.227.56:27056`、`103.10.125.40:27025`、`162.254.193.99:27111` | Steam SDR 中继 |

两个硬证据说明它们跟"游戏加速失败"无关：

1. **橡胶强盗这局根本没有游戏 UDP。** `debug/akcap/match3.pcapng`（一整局，11766 包）
   里 UDP 目的地只有 `2086`（akd 自己的心跳）和局域网，**0 帧** `a5 5a`、0 帧
   9999/UDP。这游戏的联机走 9997 CONNECT（TLS1.2/TCP）。
2. **akd 是按路由导流的**，不像原端 WFP 能按 `process_name` 挑流量。所以进隧道的
   UDP 里必然混着 Xbox Game Bar / Steam 的设施流量；节点按白名单不转它们，于是
   `acks=0`。

因此 06:50 改了两件事：

* **`udprace` 的"判死"只管等不等，不管试不试。** 原来 dead 期间连中继帧都不发、
  直接走直连，于是两个注定被丢的 TURN 流就能把游戏真正的对局 UDP 关在门外一整个
  冷却周期。现在 dead 只表示"别再为它阻塞 600ms"，中继照发；节点回任何一帧
  `noteDown` 立刻撤销 dead。
* **状态里带上"这条流属于哪个 exe"**（`udpowner_windows.go`：TUN 里保留着原始源
  端口，拿它去 `GetExtendedUdpTable` 查 `OwningPid`，再取进程名）。check 里每行
  目的地末尾显示 `[XboxApp.exe]` 之类，`accel.game_procs` 同时透出 verify 下发的
  白名单 —— 别再拿别人的 TURN 流量当"UDP 加速失败"排查。

`check-steam.ps1` 的判据也跟着改：`acks>0` 才 [OK]；`relay_tx>0 && acks==0` 只作
黄色提示并让人先看进程名，不再算 `[!!]`。

---

### 8.5 定案（2026-11-04 06:52）：猛兽派对暴露的真问题 —— 表里没有游戏服务器

换到猛兽派对（#305）后 `check-steam` 变成一行都不 [!!]：

```
路由来源   source=game prefixes=51
UDP 进隧道 dials=0 目的地=0 mode=idle
已转发字节 up=94085 down=2580289
```

**`prefixes=51` 本身就是证据。** 三个游戏的服务端表规模：

| 游戏 | 调用 `route_table_new` 得到的条数 | 内容 |
|---|---|---|
| 猛兽派对 #305 | **62** | 全是 Valve/Steam 平台段：`52.119.x`、`52.94.204-207`、`176.32.112-114`、`137.255.0.0/16`、`18.136.56`、`3.82.93` … |
| Steam 商店 #22 | 1006 | Steam CDN |
| 橡胶强盗 #2291 | 3106 | 全球段 |

也就是说：**服务端给猛兽派对下发的表里，没有猛兽派对自己的服务器。** 于是：

```
游戏 → 52.192.126.159:443（AWS 东京，游戏后端）   via Ethernet0   ← 没进隧道
游戏 → 18.138.38.140:443 （AWS 新加坡）          via Ethernet0   ← 没进隧道
游戏 → 65.8.76.86:443    （CloudFront）          via Ethernet0   ← 没进隧道
对照 → 18.136.56.5、52.119.161.9（在表里）        via akd0
```

`Find-NetRoute` 逐条查出来的这个结果就是"加速了但 232→247ms 没变化"的全部原因：
**要加速的流量压根没进隧道**，`dials=0` 不是"游戏没发 UDP"，是分流层没把它收到
TUN 里来。

根本矛盾在于运行期学习是自锁的：

* `routelearn.go` 的 `noteTunnelTarget` 只记录**已经进了隧道**的目标 —— 进不去的
  永远学不到；
* DNS 层也救不了：这一轮 akd 的 DNS 旁听里只有 `store.steampowered.com`，游戏自己
  的域名是 Steam 网络栈解析的，不经过本机 DNS（`q=20 added=0`）；
* 邻域外推也不行：`52.192.x` 与表里的 `52.119.x` 不共享 /16。

原端不受影响：WFP 按 `process_name` 抓流量，根本不看这张表。

#### 修法：按进程锚定（`peerwatch.go` / `peerwatch_windows.go`）

没有驱动，就拿系统自己记的连接表：

1. 每 3 秒 `GetExtendedTcpTable(TCP_TABLE_OWNER_PID_ALL)` 枚举一次，每行带
   `OwningPID`；用 `QueryFullProcessImageName` 换成 exe 名（缓冲区按
   `MAX_PATH → 1024 → 32768` 扩容重试 —— 这台机器的 Steam 库在 VMware 共享目录，
   镜像是 UNC 路径，写死 260 会静默返回空串）；
2. 只保留 exe 名在 verify 白名单里的行（`proclist.go` 的 `isGameProc`），取对端 /24；
3. 排除节点自身 IP、TUN 网段、内网/回环/链路本地/组播，以及**境内 IP**
   （`isChinaIP`：加速器只该加速跨境流量，实测 baidu 直连 60ms / 走隧道 5768ms）；
4. 只补当前目标集覆盖不到的段（`prefixesNotCovered`：目标集化成有序不相交区间后
   二分，几千段也是常数级），先 `rememberLearned` 再 `addRoutes`，立刻生效、不等
   45 秒收敛热身。

`udprelay` 只做 TCP，不做 UDP 是有原因的：`MIB_UDPROW_OWNER_PID` 里没有
`dwRemoteAddr`，UDP 表**根本不记录对端**；而且游戏普遍用 `sendto` 发 UDP
（socket 不 connect），内核里就没有"对端"这个概念。所以 UDP 这一侧只能靠 TCP
的对端把同一片服务器网段先拉进隧道，游戏随后的 UDP 才可能落进来 —— 这也是
"先修 TCP 覆盖，再看 `dials` 有没有涨"的原因。

`isGameProc` 有一条刻意的"反字面"决定：**名单带 `*.*` 时不放行任意进程**。服务端
那句 `*.*` 是给有驱动、能按进程精确挑流的原端准备的；我们真按"任意进程"补路由，
就是把这台机器上每个程序连过的对端都拉进隧道，正好是"整机境外加速"（bing 403）
那条老路。所以只认具名项；名单里没有具名项时 `gameProcKnown()` 为 false，
peerwatch 直接不工作 —— 宁可不动，也不误伤。

观测：`status.accel.peer_watch{scans, added, conns, total, procs, prefixes}`，
`check-steam` 多一行「按进程补目标」。`added>0` 就说明那张表确实缺段。

回归测试：`TestPeerRoutable`（每条排除项对应一个具体事故场景）、
`TestPrefixesNotCovered`、`TestIsGameProcNamedOnly`（锁住 `*.*` 不放行）、
`TestScanGamePeersDoesNotPanic`。实测端到端：`WorkBuddy.exe` 7 条连接 → 2 段境内
（被 `isChinaIP` 滤掉，0 段）；`msedge.exe` 同理。

#### 这一轮还没解决的两件事

1. **节点地区不匹配。** 当前节点是 `华北电信-比利时8864`，`steamCountry` 判成
   `BE`。打北美服走比利时出口是纯绕路，换美西/美东节点是前提，代码改不了。
2. **UDP 仍未被证实能进隧道。** `peerwatch` 补的是 TCP 对端所在 /24，同一片
   AWS 机房里游戏 UDP 服务器是否落在同一 /24，要用一次真实对局验证：进对局后看
   `dials` 是否从 0 变成正数。仍是 0 的话，下一步是把这个 /24 提升到 /16
   （表里 `137.255.0.0/16` 说明 /16 粒度本来就是这套体系的常规操作）。

---

### 8.6 定案（2026-11-04 07:15）：帧格式没问题，是这些目的地节点根本不转

用户换上 08.5 的 exe 后跑橡胶强盗：`dials=60 目的地=16`、`relay_tx=42 relayed=31
acks=0`，16 个目的地全部「首帧 -1ms」。这次 [proc] 列真的起作用了，而且推翻了我
上一轮的猜测 —— **最大那几条流就是游戏本体**：

```
88.198.152.68:5349   37 包  [RubberBandits.exe]     ← TURN over DTLS
5.223.67.77:49406   235 包  [RubberBandits.exe]     ← 对端 / 中继
45.121.184.27:27049   9 包  [RubberBandits.exe]     ← Steam SDR
205.196.6.135:27016   9 包  [RubberBandits.exe]     ← Steam SDR
```

所以不是"别人的流量在捣乱"（§8.4 的判断对这批数据不成立）。既然流是游戏的、
帧格式又和 ak7 金标帧逐字节一致（`TestOuterUpMatchesAk7Join`），那剩下的解释只有
一个：**节点只转它白名单里的游戏 UDP，Steam SDR（27015-27050）、TURN（3478/5349）、
QUIC 都不在内。**

这一轮把 ak7/ak8 又按会话切了一遍，补上三条以前没写准的事实：

| 事实 | 判据 |
|---|---|
| 原端**一个 UDP 源端口**跑完所有会话 | ak7 三个会话（5782/5783/8000）全部来自 `sport=50098`；ak8 同理（`sport` 单一） |
| 下行外层头 20B，会话 ID 在 `[14:20]`，不是 `[18:24]` | `DN tok=169612b3 sess=0dd70200fe30` → `sess=169612b30dd7` 落在 `[14:20]`，`[20:28]` 是 8B 地址反射（`02 00 fe 30` + 公网 IP） |
| `01 05` 是**游戏心跳**，不是协议保活 | ak7 里 5782 上行 `01 05` 5712 帧、下行只有 144 帧（回显率 2.5%，典型丢包的心跳）；`03 01`..`03 05` 各 90/60。所以 §8.3 删掉 2s 一次的 `01 05` 是对的 |

顺带确认了 `01 05` 那 144 帧下行是**游戏服务器**回的（回显同一 2 字节），不是节点
ACK —— 这也解释了为什么"等节点 ACK"这个判据必须落到"等这条会话的第一帧下行"上。

#### 改法：不再拿游戏的首包去赌

`dead` 的含义第三次收敛，这次是最终形态：

- **进程明确不在白名单** → 直接直连，连中继帧都不发（`udprace.go` 的 proc 分支）
- **判死冷却中** → 这一包**立刻直连**，另起 goroutine 丢**一帧**探活（每目的地一次）
- **已确认在转** → 先中继 + 600ms 异步降级（不变）

旧写法是"先发中继、等 600ms、再补直连"——那不叫保守，那叫给每条新流开一个 600ms
的黑洞，游戏的首包全砸在里面，服务器一个字节都收不到。现在的顺序反过来：数据先
走通，探活搭车。只有最前面 `udpRaceMiss`（2）条游戏流会真的等 600ms，因为那是唯一
能拿到"节点到底转不转"这个答案的时刻。

`status.accel.udp_relay.dests[]` 多了 `game` 字段，列表按"游戏流优先"排序；
`dests_game / dests_other` 给总数。`check-steam` 只对 `game=true` 的行打 `[!!]`，
别人的 TURN/SDR 不再污染结论。

回归测试：`TestUDPRaceFallbackDirect` / `TestUDPRaceDeadCooldown` 改成新契约
（判死后立刻直连 + 每目的地只探活一次），新增 `TestUDPRaceSkipsNonGameProc`。

#### 唯一还没排除的一环：token

整条链路现在只剩一个变量没被证伪：UDP 帧里的 `token` 取的是 `SocksPass`（akd 连
节点 9999 的 SOCKS 密码）。ak7 里那个 token 等于 **9997 端口的 spy 密码**。如果服务端
给的是两个不同的凭据，那我们的 token 就是错的，节点自然按"无效会话"静默丢弃 ——
现象和"目的地不在白名单"完全一样，抓包也分不出来。

为此加了两条只读诊断（不改任何行为）：

1. `akd.log` 里 `[verify] 响应字段：...` —— 只记**字段名**，不记值。如果响应里有第二个
   密码字段（`udp_password` / `spy_pass` 之类），一眼就能看出来。
2. 每个 UDP 会话建立时打印首帧头和前 16 字节载荷：`[udp-relay] 会话建立 -> ip:port
   （首帧 NB, [8]=0x41, tok=.., sess=.., inner=..）`，可以直接和 ak7 金标帧对齐。

下一轮如果 `[verify] 响应字段` 里出现第二个密码字段，就换它再试；如果没有，那这条
线索也可以划掉，结论就是"这个节点不转该游戏的 UDP"，属于服务端策略。

---

## 9. 与旧文档的关系

- `windows-mode5-tun.md`：wintun + tun2socks 的链路本身（L0）
- `windows-game-routes.md`：按游戏下发 route_table 的清洗与收敛（L2）
- `windows-whitelist-divert.md`：为什么放弃"抢默认路由"（方向性）
- `windows-accel-architecture-compare.md`：与原端整体架构的对照
- **本文**：补上 L1，并把 L3 的可行性与代价说清楚
