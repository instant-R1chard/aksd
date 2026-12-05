# AccelCore.dll 协议逆向定案（subagent / 测速 / master）

来源：Ghidra 分析 `C:\Program Files (x86)\AKPlatform\AccelCore.dll`
（sha256 b25a3e7a…，x86，PDB: AccelCore.pdb f6f998c9）
样本：`fw/debug/ak.pcapng`（加速 使命召唤19/亚洲/中国香港，节点 西南电信-香港6068）

## 1. subagent 私有协议（TCP 9998）—— 完整破解并实测复刻成功

实现在 `SubAgentMonitor.cpp`（函数 FUN_10031450，阶段错误码 0.1–3.6）。

**字节混淆（收发同一变换，自逆）：**

```
obf(x) = (248 - x) & 0xFF      // 源码形态: ~x-7（解码）与 ~(x+7)（编码）
```

**会话流程（全部整体混淆后发送）：**

| 步骤 | 方向 | 明文 | 说明 |
| --- | --- | --- | --- |
| 1 | C→S | `0f 01 02` | greeting：VER=0x0f（私有版本），NMETHODS=1，METHOD=0x02 |
| 2 | S→C | `05 02` | 服务器选择用户名密码认证 |
| 3 | C→S | `01 ulen user plen pass` | 标准 RFC1929，账密即 verify 下发的 user/password |
| 4 | S→C | `01 00` | 认证成功 |
| 5 | C→S | `05 01 00 01 07 07 07 07 15 b3` | **CONNECT 7.7.7.7:5555**（魔法地址；备用端口 5556，由标志位选择） |
| 6 | S→C | `05 00 …` | 接受（实测回 2 字节，无 BND） |

**「心跳」的真相**（FUN_10031350 → 主循环 FUN_10030960，50s 超时）：没有独立心跳帧——每轮"心跳"就是**重新走一遍完整建连流程**。这解释了抓包中 9998 每 5 秒一轮 TIME_WAIT（`reconnInvMs:5000`）。

subagent 的角色：向节点**周期注册活跃会话**，让节点在测速/数据通道上认可本客户端。

**实测验证**（`fw/debug/verify_subagent_proto.mjs`，2026-11-01，会话存活期内）：

```
greeting resp (解码): 05 02     ← 吻合
auth resp (解码): 01 00         ← 成功
CONNECT resp 原始 f3 f8 = 解码 05 00 ← 成功
```

## 2. UDP 2086 测速协议（`95 59` echo）—— 定案为纯测速，不转发

实现 FUN_1002f600（"UDP端口探测成功"那一步）：

- 输入：IP 字符串 + 逗号分隔端口列表（服务端下发的 `udp_test_speed_port: "2086,2087,2088"`）
- 每端口建 UDP socket → 发 12 字节帧 `95 59 01 00 + 8B`（初值 0x15995）
- 服务器**原样回显**；校验 `len==12 && bytes[2:4]==1`
- 3 轮 × select 2s，任一端口往返成功 → 该 UDP 承载可用

持续 333ms 的 `95 59 <seq递增> 01 <ts32> 0000` 是链路质量探测（udp_protect echo）。

**对照实测**（`fw/debug/verify_echo_standalone.mjs`）：

| 帧 | 回包 |
| --- | --- |
| `95 59 02 01 …`（合法 magic）| 原样回显 ✅ |
| `96 59 …`（错 magic）| 无回包 |
| 发往 subagent IP 的 2086 | 也回显（集群通用）|

**结论：echo 仅校验 magic、无需会话——akd 可直接用它测节点 UDP RTT/丢包。但 echo 不携带目标地址，不是数据中继。**

## 3. master TCP 9999 心跳（acc\socks5agent.cpp FUN_10012a80）

- 每 15s 发 2 字节 **`ce f8`**（与抓包一致）；45s 未收到任何数据即断线重连
- 退出/关闭时发 **`ce f9`** 再等 200ms
- `ce f8` 只是心跳前缀；游戏数据帧（`len|type|len|0|seq|ts|innerlen|innerlen|<以太网帧>` 的 L2 封装）由共享同一 socket 的转发模块写入，构造代码在 AKKernel.dll/AK.exe（未逆向，抓包样本已足够还原字段布局）

## 4. 全链路最终图景

```
游戏/设备流量 ── NFSDK/OpenNetfilter 驱动(L2捕获,按进程) ──┐
                                                          │
AK.exe:  master 9999 TCP ── L2帧(游戏TCP+UDP-over-TCP) ────┼── 节点
         subagent 9998 TCP ── 混淆SOCKS5+CONNECT 7.7.7.7 周期注册 ─┤
         2086/UDP ── 95 59 echo 测速(RTT/丢包/选路) ───────────────┘
```

- 游戏 **TCP**：SOCKS5 CONNECT（标准明文，我们的 akd 已实现）
- 游戏 **UDP**：驱动捕获 L2 帧 → 封帧走 master TCP 隧道（UDP over TCP）——这就是 `M4_SetUdp2Tcp`；2086 只决定"UDP 承载质量是否可接受"
- 2086 echo **不做转发**

## 5. akd 可立即落地的三件事

1. **`9559` UDP 测速器**（零风险）：对 `node_ip:2086` 发 12B 帧，测 RTT/丢包 → 填补 `latency` 里 `remote.ping/loss` 长期为 -1 的空缺，并作为 TUN 门禁的 UDP 链路质量依据。
2. **subagent 会话探测器**（低风险）：混淆登录 9998 + CONNECT 7.7.7.7:5555，成功即证明"节点认可本客户端"（可作 UI 的「隧道注册」状态）。
3. **数据面决策不变**：游戏 UDP 要进隧道仍需 L2 帧协议（AKKernel 侧，待逆向）；在拿到它之前维持「TCP 加速 + UDP 直连 + 诚实标注」。

## 6. 脚本与样本索引

| 文件 | 内容 |
| --- | --- |
| `re/accelcore_subagent_conn.c` | subagent 建连函数完整反编译（1004 行）|
| `fw/debug/verify_subagent_proto.mjs` | 私有协议复刻（实测全绿）|
| `fw/debug/verify_echo_standalone.mjs` | 2086 echo 会话依赖对照 |
| `fw/debug/ak.pcapng` | 60s 原端加速抓包（444 包）|
| `fw/debug/parse_frames.py` | 抓包帧结构解析 |
