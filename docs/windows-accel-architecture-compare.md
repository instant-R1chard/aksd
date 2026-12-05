# 原端 Windows 加速链路 vs akd：逐层拆解与障碍定位

> 目的：把官方客户端在 Windows 上「从点下加速到游戏流量真的从节点出去」的每一层实现搞清楚，
> 再逐层对照 akd（`fw/wincore`）的等价实现，定位「加速无效果 / 有障碍」的真实原因。
>
> 证据分级：
> - **确认** = 反编译/导出表/配置文件明文直接支撑
> - **实测** = 本次主动发包或读系统状态验证
> - **推断** = 交叉验证后的合理结论
>
> 证据来源：
> - `C:\Program Files (x86)\AKPlatform\log\ak_2026110*.log`（原端 17 次真实加速日志，含源码行号）
> - `AKPlatform\core\driver\nfwfp64.sys` / `nftdi64.sys`（导入表）
> - `AKPlatform\OpenNetfilter.dll`（导出表 + protobuf 描述符）
> - `AKPlatform\config\*.txt`、`config\game\{game}_{area}_{type}.txt`（RC4 解密后明文）
> - `re/rea/ACProj`（Ghidra 反编译 `startAccelerateProcess`）
> - 本机实测：节点端口探测、SOCKS5 逐字节、隧道内 DNS 对照

---

## 0. 一句话结论

原端和 akd 不是「同一套方案的不同实现」，而是**两种架构**：

| | 原端（官方）模式四 | akd（当前） |
| --- | --- | --- |
| 拦截点 | **WFP callout 驱动**，按「进程 + 目标 IP」逐条连接拦截 | **虚拟网卡 + 默认路由**，全机流量整包接管 |
| 是否改路由 | **不改**（零默认路由改动） | **改**（`0.0.0.0/0 -> 198.18.0.1`） |
| 是否建网卡 | **不建**（PC 模式无虚拟网卡） | **建**（wintun `akd0`） |

> 上表是**模式四**的形态。原端另有**模式五**（wintun2socks 路由模式），
> 它建网卡、改路由、无进程维度 —— 与本表的 akd 更接近，但它是
> **按规则逐条加明细路由**，不是抢默认路由。详见 `windows-mode5-tun.md`。
> 也就是说：akd 的 TUN 方向没错，差在接管粒度。
| 分流依据 | **服务端下发的逐目标规则表**（域名/端口/CIDR → 线路槽位） | 本地 chnroute（境内直连，其余全走隧道） |
| 出口数量 | **1 master + 8 subagent**（按 area 多线并行） | **单节点单连接** |
| UDP | **私有 udpv2 + FEC**，本地 2088 端口收，全量进隧道 | **一律直连**（不加速） |
| DNS | **强制 8.8.8.8 / 114.114.114.114，随驱动进隧道** | **系统 DNS 直连**（污染直达） |

一句话：**原端是「外科手术式」的按连接重定向；akd 是「整体搬迁」式的全机隧道，再用 chnroute 事后往回捞。**
后者天然要面对回环、DNS、UDP 三个原端根本不存在的问题。

---

## 1. 原端的五个组件与职责

| 组件 | 角色 | 证据 |
| --- | --- | --- |
| `akdriversys.sys` | **常驻 WFP 驱动**，连接拦截 + 重定向 | 实测：服务 `akdriversys`，`Start=1`(System)、`Group=PNP_TDI`、`State=Running`；文件 120456 B，与 `core\driver\nfwfp64.sys` **字节数完全一致** |
| `OpenNetfilter.dll` | **数据面核心**，导出 `M4_*` 全套，下发 protobuf 配置 | 确认：导出 `M4_Init/M4_Start/M4_Stop/M4_SetConfig/M4_SetRouteConfig/M4_SetRouteServer/M4_SetUdp2Tcp/M4_GetFlow/M4_UnInstallDriver` |
| `AccelCore.dll` | 模式选择 + SOCKS5 agent（master/subagent） | 确认：反编译 `startAccelerateProcess` → `mode_selecter` 按 short 查表建对象，虚表 +4 start / +0x18 stop / +0x20 isRunning |
| `AKKernel.dll` | 业务编排：verify、下发规则、选节点、上报 | 确认：日志 `[kernel\Accel.cpp]` |
| `config\*` | 服务端策略缓存（加密） | 确认：RC4 解密后得规则表/节点池/IP 库 |

### 1.1 驱动导入表 = 拦截方式的直接证据（确认）

`nfwfp64.sys` 导入：

```
FwpsCalloutRegister1      ← 注册 callout
FwpmFilterAdd0            ← 挂 filter
FwpsRedirectHandleCreate0 ← ★ 连接重定向句柄
PsGetCurrentProcessId     ← ★ 按进程识别
PsLookupProcessByProcessId← ★ PID → 进程对象（取镜像路径比对 process_name）
```

这就是经典的 **WFP redirect proxy**：callout 在 connect 层命中后，把目标改写成
`127.0.0.1:<本地端口>`，本地代理 accept 后用 `SIO_QUERY_WFP_CONNECTION_REDIRECT_RECORDS`
取回原始目标。`nftdi64.sys` 是 Win7 时代的 TDI 等价实现。

**关键推论（确认）**：这条路完全不碰路由表、不建网卡，所以
「回环」「整机阻塞」「TUN 与物理网卡抢默认路由」这些问题在原端**结构上不可能发生**。

### 1.2 一次加速的真实日志（确认，2026-11-03 02:02）

```
[kernel\Accel.cpp:938]  当前是非win7系统
[kernel\Accel.cpp:2327] 使用模式四加速
[kernel\Accel.cpp:2436] 使用节点 西南电信-香港6068(6070) 加速
[socks5agent.cpp:618]   [socks5 master connect]server:113.250.4.220,port:9999,id:1774642550
[socks5agent.cpp:626]   [socks5 master success]server:113.250.4.220,port:9999,id:1774642550
[CDriverHelp.cpp:228]   驱动模式：socks5 UDP端口：2088
[SubAgentMonitor.cpp:411] [socks5 subagent connect]server:113.250.0.208,port:9998 ×8
[SubAgentMonitor.cpp:213] [AGENT:登录]subagent登录成功，113.250.0.208  （×8）
[SubAgentMonitorManager.cpp:318] [socks5 subagent setrouteserver]key: 2, value: 113.250.0.208
[SubAgentMonitor.cpp:356] [socks5 subagent setrouteserver]ip: 113.250.0.208, status: 1
[MainDlg.cpp:4991]      加速进度：驱动功能启动成功
[kernel\Accel.cpp:2704] 加速成功：模式四
```

17 次加速**全部**是「模式四 + 驱动模式」，这台机器上**没有任何一次**走 wintun。

> **但这不是「原端没有 TUN」。** 2026-11-04 02:35 修正：原端**有完整的模式五**
> （wintun2socks 路由模式），只是这台机器/这些游戏没触发。证据见 §9。
> `core\wintun.dll` 与 `core\WintunSocks.exe` 都是随包发布的正式组件，
> `AccelCore.dll` 同时引用 `M4_*` 与 `M5_*` 两套接口。
>
> `Mode4Driver` 是**模式四自己的**驱动子类型（`AK_Get/SetMode4DriverType`），
> 与"选模式四还是模式五"是两件事，不要混为一谈。

---

## 2. 三个端口，三种角色（实测）

原端不是「连一个节点」就完事，而是**一个 master + 多个 subagent**，端口分工明确：

| 端口 | 角色 | 协议 | 本次实测（节点 113.250.0.208） |
| --- | --- | --- | --- |
| **9999** | master：控制/心跳，也可兜底转发 | 标准 SOCKS5 | greeting `05 02` → auth `01 00` → CONNECT 回 **`05 00`（仅 2 字节短格式）**；CONNECT 1.1.1.1:80 能拿到 HTTP 400，**耗时 5.1s** |
| **9997** | **数据面（spy）**，akd 已用 | 私有混淆：`obf(b)=248-b`，greeting VER=`0x0f`，CONNECT CMD=`0x06` | 原端日志无此项（原端走驱动直连 9998）；akd 实测同一目标 627ms |
| **9998** | **subagent 集群**，每个 area 一条 | SOCKS5 握手 + 私有封装（GTP/FEC） | greeting/auth/CONNECT **都能通过**，但**此后不转发任何数据**（HTTP 超时 9s） |

三个必须记住的结论：

1. **9999 能转发但慢**（5.1s）。akd 早期把它当数据面，就是「加速等于没加速」的直接原因；
   现在已改为优先 9997（`socks.go:upstreamConnect`），这条**已对齐**。
2. **9998 用标准 SOCKS5 走不通**——它能握手、能 CONNECT，但之后是私有帧协议。
   拿它当普通代理会「连上了却永远没数据」。
3. CONNECT 响应是 **2 字节短格式 `05 00`**（确认，本次逐字节抓取），任何按 RFC 读 10 字节的实现都会卡死。

---

## 3. 分流：服务端下发「逐目标规则」，不是本地猜测

### 3.1 规则文件的结构（确认，RC4 解密）

`config\game\{gameid}_{areaid}_10.txt` 就是 `M4_SetRouteConfig` 的输入，
字段与 `OpenNetfilter.dll` 里的 protobuf 描述符**逐字对应**：

```proto
message RouteConfigRule {
  string area = 1;            // 线路槽位
  repeated string data = 2;   // 域名 / 端口 / CIDR
  string data_priority = 3;
  string ipmask = 4;
}
message RouteConfigSocks5 { string name = 1; string pwd = 2; }
message RouteConfigArea   { string name = 1; string ip = 2; }
```

实例（星际战甲 / 日服 18932）：

```json
{"hostport":[{"area":"22","data":["content.warframe.com"]}],
 "ipport":  [{"area":"27","data":["80","443"]},
             {"area":"17","data":["172.232.0.0/19"]}],
 "ipmask":  null}
```

配套的 `_11.txt` 是「槽位 → 出口节点」：

```json
{"node":{"17":["113.250.4.155"],"22":["113.96.14.169"],"27":["113.250.4.155"]}}
```

**这里就是最本质的差异**：原端按目标把流量分到不同**线路槽位**，
每个槽位有独立节点、独立 subagent。akd 只有一条线路、一个节点。

### 3.2 全局 IP 库的规模（确认）

`config\ipmask.json`（9.3 MB 明文）按槽位分组：

| 槽位 | CIDR 条数 |
| --- | --- |
| 1 | 45,606 |
| 2 | 6,109 |
| 3 | 15,162 |
| 4 | 17,097 |
| 5 | 15,268 |
| 6 | 123,457 |
| 7 | 131,155 |
| 8 | 23,400 |
| 15 | 4,411 |
| **合计** | **381,665** |

`config\game\2291_5864_10.txt` 里嵌的 ipmask 与全局库**完全一致**（逐 key 条数相同），
说明每款游戏加速时下发的都是「规则 + 全量 IP 库」，由驱动在本地匹配。

对照 akd 的 chnroute：**1,775 段**（只判「是否中国大陆」），粒度差两个数量级。

### 3.3 分流不是「境内直连/境外走隧道」

原端的分类是**「这个目标该走哪条线路」**，包括：

- 同一游戏的不同域名走不同槽位（`content.warframe.com` → 22，普通 80/443 → 27）
- 同一域名的不同用途走不同槽位（`172.232.0.0/19` → 17）
- 未命中任何规则 = 不拦截（天然直连，不需要白名单）

akd 的 chnroute 是「反过来的近似」：先假设「境外都该走隧道」，再用国内段做排除。
这必然把大量本该直连的境外流量（Windows Update、其他游戏、CDN 探测）一起塞进隧道。

---

## 4. DNS：原端是加速链路的一部分，akd 完全缺失

### 4.1 filter.txt 的作用（确认，365 行）

```
0,0,0,0,][.+\.globalsign\.com$,1,8.8.8.8,0,0.0.0.0      ← OCSP/证书域名 → 8.8.8.8
251,0,9,warframe.huijiwiki.com,114.114.114.114,53      ← 国内域名 → 114（不走境外）
251,0,5,221.177.131.13,cdn-steam.pcjsq.com,80          ← ★ Steam CDN IP → 自家 CDN 域名
```

三类规则：
1. **指定解析服务器**（8.8.8.8 / 114.114.114.114）——解决污染 + 决定解析视角
2. **CDN 重定向**（`cdn-steam*.pcjsq.com`）——把 Steam 下载指向自家缓存节点
3. 域名正则 → 动作（`][...$` 是正则前缀标记）

### 4.2 决定性实测：同一域名，两种解析视角（本次实测）

用刚拿到的隧道账密，经 `节点:9997`（spy）连 `8.8.8.8:53` 做 TCP DNS 查询：

| 域名 | 本机系统 DNS | 隧道内（韩国出口） |
| --- | --- | --- |
| `steamcommunity.com` | **65.49.26.97** | **203.235.96.201** |
| `store.steampowered.com` | 23.62.178.111 | **203.235.98.125** |

`203.235.96.0/24`、`203.235.98.0/24` 是韩国本地段（Korea Telecom 系）。

**这条数据直接解释了「加速了但 Steam 还是国区」**：

- Steam 的「地区」判定基于**它拿到的服务器 IP / 会话地域**；
- 本机 DNS 解析出的是**境内视角**的地址（且 `steamcommunity.com` 明显被污染成 `65.49.26.97`）；
- akd 的 TUN 只接管了 TCP/UDP 数据包，**DNS 查询仍从系统 DNS 直连出去**（日志里
  `[TCP] 198.18.0.1:64134 <-> 10.0.0.1:53` 就是证据：DNS 被送去了物理网关）；
- 于是「TCP 走了韩国，但域名早就解析成中国区地址」——两边对不上。

原端把 DNS 也纳入了加速（filter.txt 指定 8.8.8.8，驱动的 UDP 重定向把 53 端口
一起送进隧道），所以解析与连接**同一个出口视角**，这才是闭环。

### 4.3 顺带解释：为什么 8.8.8.8 直连超时

本机直接用 8.8.8.8（`dns.resolve4`）→ `ETIMEOUT`；同一地址经隧道 → 秒回。
说明 UDP 53 直连被阻断，**只有进隧道才有 DNS 可用**。
akd 目前没有任何「DNS 进隧道」的实现。

---

## 5. UDP：原端有私有可靠传输，akd 全直连

### 5.1 证据（确认）

`OpenNetfilter.dll` 内的 protobuf 描述符与符号：

```
proxy.config.udpv2.proto
proxy.config.udpv2
Udpv2ProtectConfig
```

以及大量 `GoodTP` / `GtpFrameSend` / `fec2 restore` / `SN 滑动窗口` / `SetLinkerRttUs`
日志格式串——这是一套**带 FEC、带 SN 重传、带 RTT 反馈的私有可靠 UDP 传输**。

日志里 `驱动模式：socks5 UDP端口：2088`（每次不同：2086/2087/2088/9999）
就是这个本地 UDP 入口：**驱动把游戏 UDP 重定向到 127.0.0.1:2088，
AccelCore 收下后封装成 udpv2 发给节点**。

### 5.2 这解释了「节点没有 UDP 中继」的旧结论

之前实测「`UDP ASSOCIATE` 只回 `05 00` 就沉默」，据此判断节点不支持 UDP。
**结论需要修正**：节点不支持的是**标准 SOCKS5 UDP ASSOCIATE**，
它支持的是**私有 udpv2**。两者协议不同。

对 akd 的直接影响：`forward.go` 里因为 `udp_capable=false` 而对 UDP 一律直连，
这个判断基于「标准 SOCKS5 探测」，**对 udpv2 不成立**。所以
Steam 联机、语音、游戏对战这类 UDP 流量**至今没有加速**，而原端是有的。

### 5.3 严重性

Steam 的 CM（连接管理）连接、游戏联机、NAT 穿透几乎全是 UDP。
TCP 只加速了商店/下载，UDP 全直连 → 游戏内还是国内延迟、还是国区匹配。
这是「加速无效果」体感最强的来源之一。

---

## 6. 逐层对照表

| 层 | 原端模式四 | 原端模式五 | akd | 差距性质 |
| --- | --- | --- | --- | --- |
| 拦截 | WFP callout（per-connection，含 PID） | wintun 网卡 + lwIP | wintun 网卡 + gVisor | 与模式五同层 |
| 路由 | 不改 | 按 `ipmask` **加明细条目** | 抢 `0.0.0.0/0` + chnroute 回捞 | **接管粒度差** |
| 网卡 | 不建 | 建 | 建 `akd0` | 与模式五同层 |
| 分流 | 服务端逐目标规则（域名/端口/CIDR） | 同左（`M5_SetRouteConfig`） | 本地 chnroute 1775 段 | 粒度差 2 个数量级 |
| 出口 | 1 master + 8 subagent（按 area） | 单节点单连接 | 多线能力缺失 |
| 数据面 | 驱动直连 subagent:9998 | 9997 spy（已对齐）/ 9999 兜底 | **已对齐** |
| DNS | filter.txt 指定 + 随隧道出去 | **主动旁路到原网关**（不进隧道） | **方向相反** |
| UDP | udpv2 + FEC，本地 2088 | 一律直连 | **缺失** |
| 进程过滤 | `process_name` + PID 比对 | 无（全机） | 缺失（TUN 模式下无法做） |

---

## 7. akd 当前的障碍清单（按严重度）

### P0 - 已经让「加速等于没用」

**① DNS 视角错位（本次实测确证）**
系统 DNS 把 `steamcommunity.com` 解析成 `65.49.26.97`；隧道内解析是 `203.235.96.201`。
TCP 走了韩国，域名却指向国内视角的地址 → 地区判定、CDN 选择全部错。
→ **不做 DNS 接管，"加速了还是国区"是必然结果，不是偶发。**

> 需要说清楚：akd 并非「忘了处理 DNS」，而是**主动把它旁路掉了**。
> `tun_windows.go:297` 把 `winDNSServers()` 的每个 IP 都加 `/32` 路由指向原网关，
> 注释写明「这些必须旁路，进隧道就是黑洞」。
> 这个取舍在「节点不支持标准 SOCKS5 UDP」的前提下是**正确**的——
> 但代价就是彻底失去 DNS 加速。要补的不是「别忘了旁路」，而是
> 「换一条能把 DNS 送出去的通道」（TCP DNS over spy 9997，本次已验证可用）。

**② UDP 完全没加速**
`forward.go` 因 `udp_capable=false` 让所有 UDP 直连。Steam 的 CM 连接、联机对战、
语音全在 UDP 上。→ **商店页面可能正常了，但进游戏还是国内体验。**

### P1 - 结构性风险（已在 11-04 01:32 事故中暴露）

**③ 全机 TUN 的自我回环**
`0.0.0.0/0 -> 198.18.0.1` 生效后，任何按路由表走的拨号都会回到 TUN。
`dialDirect` 未钉网卡时形成「拨号→进 TUN→再判直连→再拨」的死循环，
日志形态是 `198.18.0.1:557xx <-> 198.18.0.255:137` 每秒数百条。
→ 已修（`egress_windows.go` 的 `IP_UNICAST_IF` + `isTunDest` 丢弃），
但**根因是全机接管这一架构选择**，只要还在用 TUN，就要一直维护这类补丁。

**④ 停止流程阻塞写锁**
`winTunStack.Wait()` 在隧道塞满回环 UDP 时永不返回 → `accelStop` 不返回 →
全局写锁永不释放 → 之后所有写接口「排队 30s 被放弃」。
→ 已修（先撤路由/关网卡再收栈，`Wait()` 限 2s）。

**⑤ 握手时凭据为空**
`resumeAccel` 写完账密未 `publishSnap()`，`warmNode` 从旧快照读到空 user，
greeting 只提议 `0x00`，节点回 `0xFF` → 日志「认证方式协商失败」。
→ 已修（立即发布快照 + 有账密时优先提议 `0x02`）。

### P2 - 效率与稳定性

**⑥ 单节点 vs 多线**
原端 8 个 subagent 分摊不同 area；akd 所有流量挤一个节点。
某个节点拥塞/被限速时没有退路。

**⑦ 节点入口 IP 固定取 `[0]`**
实测：同一节点的 `node_ip_list` 里，只有部分 IP 从本机可达
（`113.250.0.208` 通，`113.250.4.147` / `183.66.99.215` / `101.200.162.196` 全部超时）。
原端有 `[socks5 master spy port failed]` 的端口探测 + 换 IP 逻辑，akd 固定取第一个，
**抽到一个不可达的入口就直接失败**。

**⑧ 1 次 verify 的账密用到底**
原端每次连节点前重新 verify 换新 `password`；akd 加速期间复用同一对，
长时间运行后重连可能被拒（11-04 01:32 的「认证方式协商失败」也有这个因素）。

### P3 - 能力缺口（不影响「能不能加速」，影响「像不像原端」）

**⑨ 无 CDN 重定向**
原端把 Steam CDN IP 指向 `cdn-steam*.pcjsq.com` 自家缓存。akd 无此能力，
下载速度不可能达到原端水平。

**⑩ 无进程维度**
TUN 是整包接管，拿不到 PID，做不到「只加速 steam.exe 的连接」。

---

## 8. 改进路线（按性价比排序）

| 优先级 | 动作 | 理由 | 工作量 |
| --- | --- | --- | --- |
| **P0-1** | **DNS 进隧道**：TUN 内劫持 53 端口 → 经 9997 spy 连 `8.8.8.8:53`（TCP DNS，已验证可行） | 直接解决「加速还是国区」；本次已实测该路径可用 | 小 |
| **P0-2** | **UDP 走 spy**：先做「UDP ASSOCIATE 到本地，转成 TCP 隧道内的 UDP-over-TCP」最小实现；udpv2 逆向成熟后再上 | 游戏联机是体感主体 | 中 |
| P1-1 | 保留 TUN，但**收窄拦截面**：改为按 `_10.txt` 式规则加明细路由（`/32`、`/24`），不再用 `0.0.0.0/0` | 从架构上消灭回环与整机阻塞，不必长期打补丁 | 中 |
| P1-2 | 节点入口 IP **可达性探测 + 轮换**（照搬原端 spy port 思路） | 消除「抽到坏 IP 就全废」 | 小 |
| P2-1 | 每次重连前重新 verify 取新 password | 对齐原端 | 小 |
| P2-2 | 多节点并行（master + 多个 subagent 雏形） | 多线容灾 | 大 |
| P3 | CDN 重定向、进程级匹配 | 贴近原端体验 | 大 |

> **建议的下一步**：先做 P0-1（DNS），它是当前唯一「做完就能立刻看到地区变化」的改动，
> 而且本次已经在真机上验证了「隧道内 8.8.8.8:53 可控」这条路径。

---

## 9. 复现与验证命令

```bash
# 1. 确认原端驱动常驻（应输出 Running / Start=1 / PNP_TDI）
powershell -c "Get-CimInstance Win32_SystemDriver -Filter \"Name='akdriversys'\" | fl Name,State,StartMode"

# 2. 确认原端从未建虚拟网卡（只应看到 akd0 与物理网卡）
powershell -c "Get-NetAdapter | ft Name,InterfaceDescription,Status"

# 3. 隧道内 DNS 对照（node/凭据见 re/rea/get_cred.py 生成）
node /tmp/dnstcp.mjs     # 见本文 §4.2

# 4. 端口角色对照（9999 能转发但 5s，9998 CONNECT 后不转发）
node /tmp/cmp2.mjs
```

---

## 10. 与既有文档的关系

- 本文取代 `re/docs/node-establish-windows.md` §5 中「原端本地数据面 = Wintun 或驱动（二选一，均建网卡）」的表述：
  **PC 加速模式实测不建网卡，走 WFP 重定向。** 该文档的「端口 9999」「裸 SOCKS5」
  「短格式响应」「节点不解析域名」四条结论仍然成立。
- 本文 §4 的 DNS 实测，补上了 `re/docs/ak-business-reverse.md` 里
  「filter.txt 用途未知」的空白。
