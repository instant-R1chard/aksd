# AK UDP 数据面逆向定案（AccelCore + OpenNetfilter）

> 2026-11-01。本文修正并取代 `udp-capture-findings.md` 中关于「游戏 UDP 走 9999 TCP L2 帧」的推断。

## 0. 必须先纠正的两个旧结论

| 旧结论 | 状态 | 证据 |
| --- | --- | --- |
| ❌「master 9999 是 L2 数据隧道，游戏 UDP 帧化后走它」 | **推翻** | AccelCore `FUN_10012a80`（master 会话循环）的 `recv` **把收到的数据直接丢弃**（只刷新存活时间戳）；抓包 60s 内 9999 下行仅 12B 心跳 ACK（`2a 00 ×4`），无任何数据帧 |
| ❌「L2 帧格式 = 帧长\|类型\|序列号\|时间戳\|以太网帧」 | **撤回** | 从未抓到过游戏数据帧样本（抓包时无游戏流量），该格式纯属推测 |

master 9999 的真实角色：**心跳 + 状态通道**。每 15s 发 `ce f8`，收到数据只当活性证明，45s 无任何下行即断线重连（返回码 3 → 外层 `FUN_10012630` 关 socket 重建）。退出时发 `ce f9`。节点回 ACK `2a 00`（抓包 4 次心跳对应 4 个 ACK）。

## 1. master 建连全流程（AccelCore `acc\socks5agent.cpp`）

```
FUN_10011d70  spy 端口选择器（端口三元组解析 + TCP 连通性探测）
   │  节点端口按「三元组」下发：每组 3 个 u16（<3 个的组直接丢弃）
   │  对每个候选端口 TCP connect（3s select 超时 × 3 次重试，间隔 100ms）
   │  任一通 → 调 FUN_10010ac0 用该端口建 master
   │  选中后存 agent+0x10 / +0x42 / +0x11（三个端口各自用途）
   │  失败日志：[socks5 master spy port failed]server:%s,port:%d
   ▼
FUN_10010ac0  master 建连（0x10010ac0，987 行反编译已存 re/accelcore_master_conn.c）
   1. 标准 SOCKS5：greeting 05 01 02 → 05 02 → RFC1929 账密 → 01 00
   2. 登录隧道会话：CONNECT 248.248.248.248:5555（明文！备用端口 5556，由标志位选择）
      请求帧 = 05 01 00 01 | f8 f8 f8 f8 | 15 b3
      节点回 05 00 即成功 —— socket 由此转入会话模式
      失败日志：socks5 master 3.1~3.6 failed
   ▼
FUN_10012630  会话主循环：connect → FUN_10012a80（阻塞维持）→ 失败关 socket 重试
FUN_10012a80  心跳维持：15s 发 ce f8；select 3s；recv 数据一律丢弃；45s 无下行返回 3
```

**subagent（9998）对照**：同一套 SOCKS5 但整体走 `obf(x)=(248-x)&0xFF` 混淆，CONNECT 魔幻地址是 `7.7.7.7:5555`（混淆后恰为 `f8 f8 f8 f8`，两个魔幻地址在字节层面相同——节点两侧都识别）。subagent 登录后发 `setrouteserver` 命令，向节点注册 route server（UDP 中继方向）。

**9999/9998/9997 三端口共用同一对账密**（已实测），三元组语义推断：
- port[0] → master（TCP 心跳/状态）
- port[1] → subagent（TCP 控制面，混淆协议）
- port[2] → spy（数据面候选端口，具体承载由 UdpNetwork* 决定）

## 2. UDP 数据面的真实位置：OpenNetfilter.dll

AccelCore 里 `sendto` 全 DLL 仅 1 处（= 2086 测速器 `FUN_1002f600`，帧初值 `0x15995`）——**AccelCore 不转发任何游戏数据**。数据面在 `OpenNetfilter.dll`（Boost.Asio + protobuf，加载进 AK.exe 进程）：

```
startUdpProxy  proxyVersion {}, networkType {}, proxyPort {}     ← 启动日志
   proxyVersion: 0 = UdpProxyV1   1 = UdpProxyV2（+ 可选 UdpApp 挂载）
   networkType:  UdpNetworkSocks5 / UdpNetworkTcp / UdpNetworkUdp（三选一承载）
                 ↓
IUdpNetworkProcessor 接口 → moodycamel 无锁队列（sUdpPacket / sUdpConstBuffer / sUdpEvent）
配置：protobuf proxy.config.udpv2（Udpv2ProtectConfig ← 对应服务端 udp_protect_config_v2）
     RouteConfigSocks5.socks5_auth ← SOCKS5 凭据
错误码枚举：Socks5Auth*/Socks5ConnRemote*/Socks5GetNodeAddress* …（完整 SOCKS5 客户端）
```

- `UdpNetworkTcp` = UDP over TCP（这就是 `M4_SetUdp2Tcp` / `AK_SetUdpToTcp` 开关的语义），本地 bind 日志 `UdpNetworkTcp _coro_node_main bind {}:any`
- `UdpNetworkSocks5` = 经节点 SOCKS5 的 UDP 承载
- `UdpNetworkUdp` = 原生 UDP 承载（对称直连场景）
- `udp_allow_quic_443`、`GetExtendedUdpTable/GetOwnerModuleFromUdpEntry`（按进程过滤）在 WintunSocks.exe——Wintun/TUN 路径的同类实现

## 3. 实测：ASSOCIATE 流不是裸 UDP 通道（2026-11-01，节点 113.250.4.220:9999）

对加速中的节点用有效凭据（`2868349898752/3750466335`）做 ASSOCIATE 后**在同一 TCP 流上**发 SOCKS5 UDP 封装的 DNS 查询（8.8.8.8:53）：

| 帧格式 | 结果 |
| --- | --- |
| 裸 SOCKS5 UDP 封装（RFC1928） | ASSOCIATE 回 `05 00`（2B，无 BND），帧发出后 8s 无响应 |
| 4 字节大端长度前缀 + 封装 | 同上，无响应 |
| 2 字节大端长度前缀 + 封装 | 同上，无响应 |

结论：`05 00` 是节点私有应答（非标准 RFC1928 ASSOCIATE 响应），后续帧**需要会话激活**（subagent 的 `setrouteserver` 注册）或帧内带会话标识。单独复刻 ASSOCIATE+帧不够。

## 4. AKKernel 的角色（对用户所问「AKKernel 的 L2 帧格式」的回答）

AKKernel（1.8MB，业务内核）**不包含帧格式代码**：它导入 libcurl/abseil/jsoncpp，不含数据面转发。它的数据面相关职责：

- `AK_StartAccelV2`（0x10056d90）：接受端口集合 vector（三元组）下发
- `AK_GetUdpToTcp`/`AK_SetUdpToTcp`（0x100136f0/0x10013740）：UDP2TCP 开关
- `AK_Get/SetMode4DriverType`（0x10013670/0x100136c0）：驱动类型（WintunSocks 进程 vs OpenNetfilter 驱动 vs ConsoleProxy）
- `MasterType`/`MasterErrorCode`：对 AccelCore 状态的包装上报（`report master status failed : %s`）

真正的「帧格式」藏在两处（本日未完全逆出）：
1. `UdpProxyV2` 内部（OpenNetfilter.dll，0x100ee7a0 构造起）——UDP 承载帧
2. `WintunSocks.exe` 的 lwIP `UDPProxy::UDPProxyHandler`——TUN 路径

## 5. 对 akd 的落地建议（按性价比排序）

| 项 | 工作量 | 价值 |
| --- | --- | --- |
| ① master 建连 + 心跳（CONNECT 248.248.248.248:5555 + ce f8/15s + 45s 判活） | 半天 | 对齐原端「已加速」判定，探测出 master 存活即真实可信 |
| ② spy 端口三元组解析与探测 | 2h | 端口自愈：主端口抖动时自动换 |
| ③ 9559 测速器接 latency 链路 | 2h | 补上 remote ping/loss（echo 无需会话，已实测可用） |
| ④ subagent 混淆协议 + setrouteserver | 1-2 天 | 「节点已认可本客户端」状态；UDP 激活的前置 |
| ⑤ UdpProxyV2 帧格式逆向 | 数天起 | UDP 真进隧道的钥匙；入口：OpenNetfilter `FUN_100ee7a0`（UdpProxyV2 构造）、vtable `.?AVUdpProxyV2@@` |

维持既有决策：在 ⑤ 完成前，akd 保持「TCP 加速 + UDP 直连 + fullcone + 诚实标注」。

## 6. 反编译产物索引

- `re/accelcore_master_conn.c` — FUN_10010ac0 master 建连全文（987 行）
- `re/accelcore_subagent_conn.c` — FUN_10031450 subagent 建连全文（1004 行，上轮产物）
- 抓包样本 `fw/debug/ak.pcapng`；流重组脚本 `fw/debug/reassemble_master.py`
- 本轮探测脚本 `fw/debug/test_assoc_stream.mjs`（ASSOCIATE 流三变体）
