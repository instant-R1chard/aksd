> **状态更新（akd 实现期）**：本文档第 4/6 节的承载与可行性评估已被后续抓包推翻/推进——
> UDP 数据面实为「a5 5a 外层帧（UDP 9999）+ 内层 GTP」，最终定案见 `udp-dataplane-dtls.md`；
> akd 已落地实现（`fw/wincore/udprelay.go`）。
>
# GTP v2（goodtp）帧格式定案 —— AK UDP 数据面真正的协议

> 逆向对象：`OpenNetfilter.dll`（libfec / goodtp 模块）
> 源码路径泄露：`D:\work\libfec\src\interface\goodtp_interface.cpp`、
> `D:\code\workspace\netfilterinterface\proxy\udp\protocols\m_udp_proto_v2_tool.h`
> 证据等级：Ghidra 反编译收发两侧 + 日志格式串自证。**收侧解析器逐位还原，字段布局可信。**

## 1. 一句话结论

AK 的 UDP 加速不是 SOCKS5 UDP 中继，也不是简单的 UDP2TCP，而是一个**自研可靠传输协议
goodtp（GTP v2）**：带 FEC（水平/垂直/Hill 三向 XOR 矩阵）、NACK 快速重传、回执、
时间戳/RTT 采样、序列号去重窗口。游戏 UDP 包作为"业务帧"装进 GTP 帧里，
按会话（五元组 stream_key）可靠送到节点，节点再转发给游戏服务器。

## 2. 帧头布局（wire 格式，小端）

帧头基础 10 字节，`offset` 字段之后的字节是可选扩展，扩展之后才是载荷：

```
偏移  大小  字段
0     4    word0 (u32 LE，位域)
            [0:8)    ver        = 0x02（其它值直接丢弃，"Unsupported goodtp version"）
            [8:14)   offset     = 帧头总长度（含扩展），必须 ≥10 且 ≤载荷边界
            [14]     (bit14)    fec-addr 标志（type==1 时扩展 13 字节内层地址）
            [15]     loss_flag  = 丢包统计标志（扩展 +4 字节）
            [16:19)  type       = 帧类型（1=DATA 业务数据，3=地址反射/学习）
            [19:32)  pack_size  = 整帧长度（13 位，最大 8191）
4     4    pack_sn (u32)         = 帧序列号（FEC 矩阵与去重窗口的键）
8     2    word2 (u16 LE，位域)
            [0]      check_flag = 校验和扩展（+8 字节，见 packet_checksum.h）
            [1]      ts_flag    = 时间戳扩展（+8 字节）
            [2]      rtt_flag   = RTT 采样扩展（+4 字节）
            [4:7)    repeat_num = 重复发送次数（扩展 +4 字节）
            [14]     fec 扩展标志（+8 字节 FEC 头）
            [15]     (保留)
10    ...  可选扩展（按上述标志依次排列），其后 = 业务载荷
```

**控制子类型**（word2 低 3 位分派，收侧实测）：
- `2` → NACK：载荷首字节 ∈{1,3} 时定长 0x12/0x1a（带校验）；∈{0,2} 时 ≥0x14，`u16@+6` 为条目数
- `3` → 最小控制帧（载荷 ≥6 字节）
- `6` → 回执/同步：载荷 ≥0x1b，`u16@+0` 为条目数（条目数×2 == 剩余长度）

## 3. 收发两侧关键函数（OpenNetfilter.dll）

| 函数 | 角色 |
|---|---|
| `FUN_10104410`（goodtp_interface.cpp:0x54） | **收包入口**：解析帧头、分发 type，打 `(pack header)` 日志 |
| `FUN_10103690`（:0x55） | **GtpFrameSend**：业务负载 ≤0x1ff5(8181B) 校验 → 封帧 → `send_pack_cb_` |
| `FUN_10112d10` | 封帧主体（FramePrepHandler） |
| `FUN_10108a10` | GetSession：按传输地址（五元组）查/建会话（stream_key） |
| `FUN_10115560` / `FUN_10114420` | DATA 准备 + 去重窗口提交（business_sn / repeat_counter） |
| FEC 族（`FUN_10118950` Encode、Decode、restore*） | 水平/垂直/Hill XOR 矩阵编解码，code_book_id 双相位 |

## 4. 承载层（谁把 GTP 帧送到节点）

`UdpProxyV2` 之下有三种可插拔承载（startUdpProxy 的 networkType 参数）：

| 类 | 承载 | 特征 |
|---|---|---|
| `UdpNetworkUdp` | **裸 UDP**，每业务流 bind 独立 socket | `bind {}:any`；节点从四元组+会话得知目的地 |
| `UdpNetworkSocks5` | 经节点 SOCKS5（9999 的 ASSOCIATE 流） | 就是那条回 `05 00` 无 BND 的连接：**接受后连接转为 GTP 字节管道** |
| `UdpNetworkTcp` | 纯 TCP | 备用 |

**这解释了此前所有"无回包"的探测失败**：节点把收到的字节当 GTP 帧解析，
首字节 ≠ 0x02（ver=2）一律静默丢弃。我们之前发的 len 前缀帧、SOCKS5 UDP 封装帧、
9559 探测帧全都死在这道门上。`05 00` 不是 SOCKS5 成功应答的省略格式，
是节点私有应答——"连接已收下，开始说 GTP"。

## 5. 与服务端配置参数的对应

| 服务端字段 | GTP 机制 |
|---|---|
| `fec_control` / `mode4enhance` | FEC 开关与增强模式（code_book_id 双相位矩阵） |
| `udp_protect_config_v2` | 保活节奏（echo 用 9559 帧，另走 2086 测速） |
| `udp_test_speed_port: 2086,2087,2088` | 9559 echo 测速器（AccelCore `FUN_1002f600`） |
| `host_tcp_limit: 50` | 并发会话上限 |

## 6. 对 akd 的意义（诚实评估）

**可行方向**：
1. GTP 帧格式已完全还原，理论上可以构造 ver=2 帧与节点对话——但**会话建立**需要
   控制帧（type 2/3/6）的正确时序与回执处理，且 FEC/NACK 状态机复杂度高；
2. 承载若走 UdpNetworkSocks5，复用现有 socks.go 的 9999 连接即可，无需新端口。

**现实约束**：
- 无原端带游戏流量的抓包样本（现有 pcap 只有 echo + 心跳），控制帧时序只能靠猜+试错；
- 节点侧对 ver=2 帧的会话准入条件未知（可能要求先有 type 3 地址学习帧）；
- 工程量评估：**以周计**，且服务端随时可改协议（现成先例：86 节点已撤 udp_port）。

**建议**：先用 pktmon 抓一次原端真实游戏加速（现在知道要抓什么了：
首字节 0x02、bit19-31 是长度、+4 是 pack_sn 的 UDP/TCP 流），
拿到控制帧样本后再决定是否复刻。在此之前，akd 的 UDP 面维持
「直连 + fullcone + 诚实标注」。
