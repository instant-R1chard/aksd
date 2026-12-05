# UDP 数据面定案：a5 5a 外层帧 + DTLS 1.2 隧道（ak4.pcapng 实测）

样本：`fw/debug/ak4.pcapng`（1500B 整包，90s，香蕉海盗真实游戏加速中）
节点：113.250.0.151 / 113.250.4.220 / 211.100.16.24（netstat 特征端口实探）
解析脚本：`parse_ak4.py`（全景）、`parse_ak4_dtls.py`（记录统计）、`parse_ak4_hs2.py`（握手）
证书：`fw/debug/server_cert.der`（已重组导出）

> 本文推翻旧结论「GTP v2 明文承载 UDP 数据面」：GTP 帧确实存在于协议栈（逆向 goodtp 实锤），
> 但它在 **DTLS 加密层之内**，线上是看不到的。UDP 数据面的**外层传输 = 标准 DTLS 1.2**。

## 1. 端口全景（90s，去 pktmon 6 倍重复）

| 流向 | 端口 | 包数(÷6) | 字节 | 角色 |
|---|---|---|---|---|
| UDP | 9999 | 630/3150 | 172K↑ 263K↓ | **DTLS 数据面（会话 A）** |
| UDP | 9999 | 525/2104 | 28K↑ 106K↓ | **DTLS 数据面（会话 B）** |
| TCP | 9997 | 62 | 144K↑ 67K↓ | spy TCP 数据面（已破，见 spy-protocol-final.md） |
| TCP | 9999 | 12 | 心跳 | master 明文 SOCKS5 心跳 |
| TCP | 9998 | 8×0.7s | 306B | subagent 控制会话（每 5s 重建连） |
| UDP | 2086 | 45 | **上行 0 字节**×270/6，下行 6B `00 00 00 00 00 00` | 探活（空包探针，非 9559 echo 格式） |
| UDP | 5312 | 1 | DNS 查询/应答 | store.steampowered.com、p2p-hkg1.discovery.steamserver.net |

**UDP 9999 同时是 master 心跳端口（TCP）和 DTLS 数据面端口（UDP）——同端口双栈。**

## 2. 外层帧格式（实证）

上行（客户端→节点）头 24B：
```
a5 5a              魔数
00 00 00 40        u32 BE = 本 UDP 包总长（0x40=64，0xed=237，全部吻合）
00 00 01 00        恒定（6930/6930 包）
00 00 00 00        恒定
75 dd ec 05        全局 token（两条会话、全程恒定；来源待查：疑似 accelStart 时由服务端下发）
14 e5 58 c6 98 44  6B 会话 ID（按 UDP 目标一一会话）
<DTLS record>
```

下行（节点→客户端）头 20B：
```
a5 5a              魔数
00 00 00 89        u32 BE = 包总长
40 f6 01 00        计数器1（u16@6 递增：40f6→419d→4239）+ 恒定 01 00
02 05 00 00        计数器2（u16@10 递增：0205→0206→0207）+ 恒定 00 00
14 e5 58 c6 98 44  6B 会话 ID（与上行对应）
<DTLS record>
```

注：上行头部无递增计数器（全 0），下行有；`75 dd ec 05` 仅上行携带。

## 3. 会话复用与重协商（时间线实证）

- 会话 A `14e558c69844`（主隧道，seq 0x42d≈1069 号记录，建立早于抓包）
- 会话 B `c7d1bcf5202d`（并存）
- **两条 UDP 流（sport 59186/59190）复用承载同一会话**，外层 6B 会话 ID 做多路分解
- t=50.92s：会话 A 原地在位重协商——`15`(close_notify) → `16` ClientHello（**沿用同一 6B 会话 ID**）→ 完整握手 → 51.4s 恢复 `17` 数据，全程 <0.5s

## 4. DTLS 握手全序列（逐字节解码）

```
up   t=50.927  ClientHello  ver=fe ff（版本协商）  364B（分片 0xe7+...）
       - 120 个密码套件（OpenSSL 风格全列表，c02c c030 a3 9f cca9...打头）
       - 无 cookie（第一次）
dn   ~51.0    HelloVerifyRequest  61B，cookie 20B
up   t=51.086  ClientHello#2  ver=fe ff，384B（+20B cookie，random 相同）
dn   t=51.239  ServerHello  ver=fe fd
       - cipher = 0xC02C = ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
       - session_id 空，compression 0
       - 扩展: renegotiation_info / ec_point_formats / session_ticket / extended_master_secret
dn   t=51.239  Certificate 558B（3 分片重组成功）
       - 单证书 552B，P-256 公钥，ecdsa-with-SHA256 自签
       - subject=issuer=C=XX, ST=s, L=City, O=Company, OU=CompanySection, CN=CommonName
       - （GnuTLS certtool 示例默认占位值）有效期 2026-09-29 → 2036-09-26，CA:TRUE
       - ⇒ 客户端必然**跳过证书校验**（无 pinning 证据，占位证书无校验价值）
dn   t=51.239  ServerKeyExchange 112B（P-256 ECDHE）
dn   t=51.239  ServerHelloDone
up   t=51.249  ClientKeyExchange 45B：公钥 32B = **x25519**
dn   t=51.401  NewSessionTicket 178B（支持会话恢复）
dn   t=51.401  CCS → Finished（epoch 1）
```

Epoch 0 明文握手 → epoch 1 AES-128-GCM 加密。应用数据记录 0x17，常见长度 25/26/30B（心跳/小包）与 200B（周期状态帧）。

## 5. 对 akd/OpenWrt 的意义

1. **UDP 数据面可以复刻**：标准 DTLS 1.2 客户端（OpenSSL/GnuTLS/wolfSSL 均可）+ `a5 5a` 外层帧即可接入节点。
   - DTLS 参数： offers fe ff、c02c 优先、x25519、extended_master_secret、session_ticket、**跳过证书校验**、支持 HVR cookie。
2. DTLS 内层（GTP v2 帧）仍是黑的（加密），需活体确认或从 goodtp 逆向推演——但 goodtp 帧格式已有（见 gtp-frame-format.md），DTLS 建立后按该格式装帧即可试探。
3. 待解：6B 会话 ID 与 4B 上行 token `75 dd ec 05` 的分配来源（推测来自 accelStart 时服务端下发/控制通道，下一步抓 accelStart 冷启动可定位）。
4. 2086 = 空包探活（270 个 0 字节上行 + 6B 应答），与 9559 echo 结论不同，测速器格式需再核。
5. master(TCP):9999 与 DTLS(UDP):9999 同端口双栈，端口探测逻辑（FUN_10011d70 三元组）不受影响。

## 6. 下一步

- 抓一次**冷启动** accelStart（而非加速中），抓到 DTLS 建链前序（谁先发包、token/会话 ID 何时出现）
- 用 OpenSSL s_client/s_server 或 python ssl DTLS 复刻握手验证服务端行为（c02c + skip verify）
- 若复刻成功 → 方案 C「UDP-in-DTLS 原生借道」直接成立，不再需要 VPS 解封装

---

# 补充：外层帧构造代码逆向定案（OpenNetfilter.dll）

## 上行头构造：FUN_1006c920 @ 0x1006c920（实锤，Ghidra 反编译）

```c
FUN_10008350(0x18, ...);                        // 分配 24B 头
*puVar5 = 0x5aa5;                               // [0:4] 魔数（LE u32 → 字节 a5 5a 00 00）
*(u_short*)(puVar5+1) = htons(len + 0x18);      // [4:6] 大端包长（=24+载荷）
*(u16*)(puVar5+3)=0; *(u8*)(puVar5+9)=0;        // [6:8]=0, [9]=0
*(byte*)(puVar5+2) = (b & 0x18) | (flag << 6) | 1;  // [8] = 0x01（ver=1），bit6=可选标志
*(u32*)((int)puVar5+10) = 0;                    // [10:14] = 0
*(u32*)((int)puVar5+14) = htonl(local_38);      // [14:18] token = htonl(4B)
*(u16*)((int)puVar5+18) = *(u16*)(param_3+0x12);// [18:20] 会话高2B ← param_3+0x12
*(u32*)((int)puVar5+20) = *(u32*)(param_3+0x14);// [20:24] 会话低4B ← param_3+0x14
```

**字段语义（与 ak4 实测交叉验证）**：
- **token [14:18] = htonl(客户端公网出口 IPv4)**：ak4 实测 `75 dd ec 05` = 117.221.236.5（当时公网 IP）；ak3 spy CONNECT 的 BND=106.89.71.9 同为"出口 IP"模式 → 原端把公网出口 IP 写进每个上行帧
- **会话 ID [18:24] = param_3+0x12 起的 6B，与 sockaddr_in 布局吻合（sin_port u16 + sin_addr u32）→ 极可能是"数据目的地 (port BE + IPv4)"**：ak4 两条 UDP 流两个会话（14e558c69844 / c7d1bcf5202d）、重协商时短暂互借 → DTLS 会话按**游戏服务器目的地粒度**建立
- **下行解析 FUN_1006cd70**：校验 magic u16==0x5aa5、byte[8] 必须满足 (b&1)!=0 且 (b&2)==0（即 ver=1）；byte[8] bit6(0x40)=扩展标志，扩展类型在 [20:22]：type=2 → 8B 扩展；type=0x17 → 20B 扩展（即 dn 抓包见到的计数器/附加字段）

## 其他定位
- 接收侧魔数校验：`cmp dword [ebx+0x18], 0xa5a55aa5`（0x10100820/0x10102120 为缓冲池管理，magic 是缓冲池对象标签，与线上协议无关）
- HGate.dll(core/console) = WireSock 类（WireGuard 隧道模式），与 DTLS 数据面无关
- 各二进制无 dtls/gnutls 字符串、无 libssl 导入 → DTLS 客户端静态编入 OpenNetfilter.dll（证书为 GnuTLS 生成仅说明服务端工具链）

## akd 复刻 DTLS 握手实测（dtls_probe.go，Go+pion/dtls，矩阵全测）
| # | token | session | 结果 |
|---|---|---|---|
| 1 | 全零 | 全零 | 静默 |
| 2 | 75ddec05(旧) | ak4 旧会话 | 静默 |
| 3 | 75ddec05 | 随机 | 静默 |
| 4 | 换节点/复用源端口/另一旧会话 | 同上 | 静默 |
| 5 | 0e6bafc0(当前公网IP) | 003508080808(8.8.8.8:53) | 静默 |
| 6 | 同上+先发 95 59 探针 | 同上 | 静默 |

95 59 探针始终可通（12B 回显；ak5 加速会话活跃时曾回 18B+6B 零）。结论：**节点对 DTLS 握手有控制面状态门槛**——静态构造外层帧无法触发 HVR 应答，token/会话/白名单必有至少一项来自 master/subagent 登录后的服务端下发。下一步：抓"冷启动+真实游戏"（ak6），解码首个 a5 5a CH 之前的全部控制面明文（obf SOCKS），定位下发字段。

---

# ak6 补充：TCP 游戏样本与协议分流定案

## 样本
ak6.pcapng（172s，用户确认完整 PVP 对局，游戏=香蕉海盗，节点 113.250.4.147）

## 定案：原端按游戏协议分流
| 游戏类型 | 数据面 | 实测样本 |
|---|---|---|
| UDP 游戏（Party Animals） | a5 5a 外层帧 + DTLS 1.2 → UDP 9999 | ak4 |
| TCP 游戏（香蕉海盗） | obf 混淆 SOCKS5 → spy TCP 9997 中继 | ak6 |

- ak6 的 12 条 spy 流 CONNECT 目的地全部为 **TCP 443**（对局服务器 162.55.152.155:443 / Hetzner，其余为 Google/CDN 服务）
- 对局时段 t=39~71s 流量 744KB，包长 700~950B 为主，每 4s 6 包×756B 规律心跳 → 典型 TCP 联机
- **无任何 UDP 数据面流量、无 DTLS**（DTLS 纯按需：游戏 UDP 到达才建）

## 重要修正：spy 数据面是全程混淆的
- 9997 中继载荷原文 `e1 f5 f5`（582 包主流）→ obf 还原 = `17 03 03` TLS 1.2 应用数据
- 此前"裸中继（数据段不混淆）"说法**作废**：spy 全流（含数据段）逐字节 obf(x)=(248-x)&0xFF

## 方法论教训：ak5/ak6 端口过滤存在盲区
- ak6 中连 UDP 9999 探针都未出现 → 不同节点的 UDP 数据面端口可能不是 9999
- 后续抓 UDP 数据面必须**按节点 IP 过滤**（ak4 方式），不能用端口过滤

---

# ak7 定案：明文 GTP 数据面 + 会话机制全解

## 样本
ak7.pcapng（8.8MB，180s，Party Animals 大厅+地图加载，节点 113.250.4.226，按节点 IP 整包过滤）
55044 个 a5 5a 包，**零 DTLS**——与 ak4（同游戏）相反，存在**明文模式**。

## 双模式结论
| 模式 | 触发条件（推测） | 样本 |
|---|---|---|
| DTLS 模式 | 节点/线路相关（ak4 节点 4.220/211.100.16.24） | ak4 |
| 明文 GTP 模式 | ak7 节点 4.226 | ak7 |

## 明文模式帧结构（实测）
外层 24B 头与逆向 FUN_1006c920 完全一致：
- [0:4] `a5 5a 00 00`，[4:6] u16BE 包长，[8] ver：0x01 常规 / 0x41 bit6 扩展
- [14:18] **token**（每加速会话一个，三流共用；0x84c5beed=2228514797）
- [18:24] **会话 ID = 目的地 sockaddr**（port BE + IPv4）：
  - 50098→5782/18.179.13.215（AWS 东京，Party Animals 战斗服）
  - 64507→5783/18.179.13.215（同服另一端口）
  - 60623→8000/43.129.255.202（腾讯云）

内层帧类型（载荷首字节）：`01`=会话控制（join：内含游戏房间码 NPW6J5、玩家名 whysoSerious、psess UUID），`02`/`03`=数据帧（GTP v2，稳态 `02 8c 796ad2 04...` / `03 xx...ffffff`）。下行 `02 00 fe 3x 0e6bafc0 <seq>` = **地址反射保活**（节点告知客户端出口 IP 14.107.175.192）。

## token 来源定案
- 控制面（9997/9998/9999）raw+deobf 均无 token 字节/ASCII → **非节点下发**
- 非"客户端公网 IP"（ak4 旧结论作废）：ak7 token=2228514797 ≠ 出口 IP 14.107.175.192
- 数值与 spy 登录 pass（后端签发的预认证 id：2227551981）同量级、同分配器特征
- **结论：token = AK 后端 API 在加速启动时签发的 UDP 会话授权 ID**（走平台服务器，不经过节点，节点侧抓包不可见）

## 复刻实验结果
原样重放 175B 建链首包 + 变体（换会话/清 bit6/换 token）**全部静默** → 节点校验 token 与源五元组的绑定（后端登记），静态伪造不可行。复刻必须走完整链路：**AK 平台 API 登录 → 获取预认证 id/token → 节点 spy 登录 → a5 5a+token+session(目的地) 发帧**——前三步 akd 已具备（TCP 路径已通），UDP 只差 token 获取点定位。

## 其他
- 95 59 探针定案：`95 59 | seq u16(每2s+1) | 开机毫秒 u32LE | 00000000` → 应答=12B 回显+6B 零；纯保活
- ak7 中 subagent(9998) 零流量——subagent 非每会话必需
- ak6/ak7 方法论：抓 UDP 数据面必须按节点 IP 过滤（端口因节点而异）

---

# 重大修正：token = verify/accelerate 的一次性密码（实锤）

## 证据（两例完美匹配）
- ak4: token `0x75ddec05` = **1977478149** = ak4 spy 登录密码
- ak7: token `0x84c5beed` = **2227551981** = ak7 spy 登录密码
- 该密码由 `POST auth.akspeedy.com/api/v1/verify/accelerate` 响应 `password` 字段下发（每次 verify 更换）
- **akd 的 accelVerify 已实现该 API 并拿到 password → UDP token 零额外成本**

## 复刻实验（正确 token）
| 实验 | 帧类型 | 目的地 | 结果 |
|---|---|---|---|
| 1/2 | 01 join | 8.8.8.8:53 | 静默（join 被节点解析校验，假载荷拒绝）|
| 3 | **03 sync** | 8.8.8.8:53 | **ACK！** `02 00 fc 00 <出口IP> 03 01 80 01...`（80=ACK 标志）|
| 4 | 01 join(TLV) | 18.179.13.215:5782 | 静默（假 psess 拒绝 / 或与会话冲突）|
| 5 | 01 05 keepalive | 5782 | 静默（同上）|
| 6 | 03 sync ×3 | 5782 | 静默（原端活动会话占用该 token+目的地）|

**结论：节点用 verify 密码作 token 验证客户端身份，接受任意新源端口建会话；join(type 01) 的载荷（房间码/玩家名/psess TLV）会被解析校验。**

## 内层帧类型语义（ak7 + 实验）
- `01 01 + TLV(2=房间码6B, 12=玩家名, 42=psess UUID, 7=区域"Unknown")` = join；节点 ACK = `02 00 fe 3x <出口IP> + 回显`
- `03 <seq> 00×11 <cnt> fd ff 07` = 同步帧；ACK = 回显 + 0x80 标志 + `80 <ack_seq>`
- `01 05` = 会话保活（成对出现）
- 稳态数据：`02 <4B tag> 04 <payload...>` / `03 <u16...> 01 ffffff`（GTP v2 DATA/FEC 变体）

## akd UDP 复刻路线（最终版，无未知协议点）
1. `accelVerify`（已实现）→ 取 `password` → token = htonl(int(password))
2. 游戏 UDP 到新目的地 → 首包用 `01 01 + <游戏原始载荷>` 作 join（待验证假设：join 载荷=游戏自身首包；下次真实对局抓 TUN 前后对比即可确认）
3. 后续包按 GTP 帧类型封装；`01 05` 保活 + `03` 同步按 ak7 节奏
4. DTLS 模式（部分节点）备用：标准 DTLS + 同外层头（token 同源）

## 顺带发现
- AKKernel 字符串实锤官方 `udp_to_tcp`/`AK_GetUdpToTcp`/`AK_SetUdpToTcp` 开关与 `udp_protect_port`/`udp_port`/`udp_test_speed_port` 节点配置字段
- OpenNetfilter 配置 protobuf 全集：RouteConfigSocks5{name,pwd}（SOCKS5 凭据下发）、Udpv2ProtectConfig（保活参数）、regionlock（目的地白名单）、report/scenes（上报）

---

# ak8 定案：join 假设验证 —— 透传结论成立

## 样本
ak8.pcapng（13.8MB，120s **全量无过滤**抓包，Party Animals，节点 113.250.4.226）

## 实验结果
1. **游戏原始 UDP 包在网卡上不存在**——除 a5 5a 帧外本机仅剩 2086 保活/DNS/组播。OpenNetfilter 在 WFP 内核层截走游戏流量，原始首包永远不出网卡 → 纯抓包对比不可行
2. join 帧结构跨会话**完全一致**（ak7 与 ak8 同为 175B/151B 载荷、同 TLV 布局：`01 01 | TLV(2,房间码) | TLV(12,玩家名+NUL+psess UUID) | 零填充 | "Unknown" | 零填充 | 01`），仅 psess UUID 前半段随机变化
3. **psess UUID 尾段 `db0f-d6a3e6a048e8` 两次会话完全相同** → 按玩家身份派生的稳定值，游戏客户端生成
4. token `84c5beed` 在 ak7/ak8 两会话相同 → token 挂在加速会话上（verify 一次一发），不随对局/目的地变化；此前"两 token"为 dn 包误读（实为下行会话 ID 前缀：5814/5815 + 54.250.250.54）
5. 每会话每目的地恰 1 条 join（6 条= pktmon 六层重复）；第二个目的地 5815 无 join（游戏对该端口未发 join 类首包）

## 结论（排除法）
join 载荷内容（房间码/玩家名/psess）为**游戏客户端独有数据**，且游戏信令走 TLS（ak6 实锤，加速器无法解密读取）→ **join 载荷必然源自游戏客户端本身 = 游戏 UDP 中继协议的原生 join 包，加速器仅做透传包装**（`01` 帧型可能为加速器添加，`01` 后的载荷即游戏原始数据）。若加速器要自行构造 join，必须解析 TLS 加密信令——不可能。

**akd 设计定稿：join = 游戏 UDP 首包逐字节透传，无需任何按游戏解析，通用方案成立。**

## 残余不确定与兜底
- 字节级等价（游戏原生首包 == `01 01` 后载荷）未直接验证（WFP 截流无法从网卡取证）；如需铁证：不加速直连游戏抓原生 UDP 对比
- 节点对 join 载荷的"校验"（实验 4 假 TLV 静默）更可能是转发到游戏服务器后被游戏侧拒绝；akd 透传真包则内容天然合法，风险自消
- 兜底路径：`config/game/2291_5864_10.txt`（9MB 加密配置，67 个游戏各有）疑似含按游戏 L7 规则；若透传实测失败再走配置解密
- 附带：config/game/ 内 'psess' 命中为 base64 密文随机巧合（非明文）

---

# 附注（akd 实现期修正）：join 载荷无 TLV 结构

对 ak7 首帧（175B）做严格 TLV 解析发现：`0c 00 77` 等字段按 type+len(2) 解析
长度爆炸（30464），**载荷内不存在规整 TLV 结构**——此前"TLV(2=房间码, 12=玩家名,
42=psess, 7=区域)"是从明文可读内容反推的错觉。房间码/玩家名/psess 只是
游戏原生首包里的**恰好可读**字节。这进一步佐证 ak8 的透传结论：
join 载荷 = `01 01` + 游戏 UDP 首包逐字节，加速器不理解其内容。

akd 实现（fw/wincore/udprelay.go）按此定案，金标测试
（udprelay_test.go TestOuterUpMatchesAk7Join）以 ak7 真实 pcap 帧逐字节校验。

---

## 复核（2026-11-02 晚）：撤回"UDP 是黑洞"，token 定案 = spy 密码

### 0. 工具链

上一轮 REA 打开 `AKKernel.dll`（1.8MB）在 Ghidra 330s 导入上限内超时，导致"REA 没跑成"。
本次改用 **`AccelCore.dll`（488KB）**，秒级绑定成功，检索正常。教训：UDP 数据面的
宿主是 AccelCore，不是 AKKernel，**目标选错比工具不好更致命**。

REA 在 AccelCore 中查到 `OPENNETFILTER.DLL::M4_SetUdp2Tcp`（external:0x145）
及其 delay-load stub `0x10038822`。`procedure_callers(DelayLoad_M4_SetUdp2Tcp)`
返回**空集**，limitations 指出该 stub 在 `0x10038827` 处 terminal call 到 `FUN_100387df`，
无已解析的直接调用者 —— 即 `M4_SetUdp2Tcp` 是**经函数指针间接调用**的，
不能据此判定它在当前版本被启用。本轮不对它做任何行为推断。

### 1. token [14:18] = uint32(spy 认证密码)，两例交叉验证

把 ak4/ak7 的 9997/9998 明文认证串解出来后，与同一抓包里的 UDP token 比对：

| 抓包 | 认证端口 | 认证串（obf 解码后） | UDP token | 十进制 |
|---|---|---|---|---|
| ak4 | 9998 subagent | `01 0d "2868349898752" 0a "1977478149"` | `75ddec05` | **1977478149** |
| ak7 | 9997 spy | `01 0d "2868349898752" 0a "2227551981"` | `84c5beed` | **2227551981** |

同账号、不同密码（服务端轮换），token 跟着密码走。**上一版"token = 公网出口 IP"的判定撤回**：
`0e6bafc0`(14.107.175.192) 只出现在**下行**帧、且与上行 token 不同值，是被读错了位置。
`udprelay.go` 原本的 `tokenFromPassword()` 是对的。

推论：token 每次 verify 都会变，**不能跨会话复用**。用旧抓包的 token 重放必然超时（已实测）。

### 2. ak7/ak8 是明文，不需要 DTLS

ak4 的 6930 帧全部是 `17 fe fd …`（DTLS 1.2 record），但 **ak7/ak8（同一天、同账号、
各 2 万+ 帧）全部是明文**：`01 01`(join) / `01 05`(保活) / `03 xx`(同步)。

节点对明文正常回包，故当前实现走明文是对的，不必实现 DTLS 层。
ak4 的 DTLS 形态属于另一种客户端模式，本轮不下结论。

### 3. UDP 不是黑洞：ak7 上行 34788 / 下行 20256

首帧时序（ak7，去重后）：

```
16.873 UP 175B  a55a|00af|0000|4100|0000 0000|84c5beed|169612b30dd7|01 01 02 06 ...   join
16.988 DN 183B  a55a|00b7|30fa|4100|0000 0000|169612b30dd7|0200fe30|0e6bafc0|01 02 ...  ack（+115ms）
16.993 UP  26B  ...0100...|token|sess|01 05                                            保活
17.017 DN  22B  ...|seq=0001|sess|01 05                                               保活 ack
17.068 UP  43B  ...|token|sess|03 01 000000...16 fdff07                              同步
17.208 DN 109B  ...|seq=0008|sess|03 01 001500 06003f00...                            下行数据
```

下行帧头：`[4:6]`总长 `[6:8]`毫秒计数 `[8]`0x41/0x01 `[10:12]`**序号(从0递增)** `[14:20]`sess，
inner 从 `[20]` 起；**首帧多 8B**（`0200fe30` + 客户端公网 IPv4）故首帧头 28B。

**为什么之前一直"无回包"**：测试目标是 `8.8.8.8:53` / DNS，节点按 sess 目的地做
**游戏白名单**，非游戏目标一律丢弃。协议本身一直是通的。此结论与本文档原有的
"join = 01 01 + 游戏首包逐字节透传"一致 —— 那部分从未错。

### 4. 遗留

- 真实对局下的 UDP 端到端仍未验证（需 TUN + 开游戏）。但阻塞点已从"协议未知"变成"待实测"。
- akd 的 `decodeDown` 仍按 GTP 解析，而 ak7 下行 inner 实为 `01 02`/`01 05`/`03 xx`/`02 00`，
  需按实测重写（下一轮）。
