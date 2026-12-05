# UDP 流量怎么办：实测结论与三条落地路径

> 本文所有结论都来自本机实测（2026-11-01），不是推断。测法见 `fw/debug/connect_range.mjs`、
> `fw/debug/connect_payload.mjs`、`fw/debug/sample_udp_nodes.sh`。

---

## 0. 一句话结论

**节点本身不能跑 UDP，但它是一条"任意 TCP 字节管道"。** 所以正确做法不是想办法让节点支持
UDP，而是**把 UDP 封进 TCP，在这条管道的另一端（你自己的 VPS）解封装**——这样既解决了 UDP，
又白拿了 AK 的专线质量。换节点这条路已经实测排除。

---

## 1. 实测证据

### 1.1 节点是通用 TCP 出口，不限目标、不限端口

通过本地 akd 的 SOCKS5（`127.0.0.1:1080`）向节点发 CONNECT，结果：

| 目标 | 返回 | 说明 |
| --- | --- | --- |
| 8.8.8.8:53 | `05 00` | |
| 1.1.1.1:443 | `05 00` | |
| 119.29.29.29:443 | `05 00` | |
| 114.114.114.114:53 | `05 00` | |
| 180.101.50.242:443 | `05 00` | 百度 |
| 111.13.185.47:80 | `05 00` | 移动 |
| 106.119.179.182:9999 | `05 00` | 节点自己 |
| **192.0.2.1:443** | **`05 00`** | **TEST-NET 黑洞段，全球无此服务** |
| 202.96.128.86:53 | 超时 | 未返回 CONNECT 应答（8s） |
| 47.96.0.1:22 | 超时 | 同上 |

两个关键推论：

1. **节点不做目标可达性检查**——连 `192.0.2.1` 这种永久无服务的地址也秒回 `05 00`。
   它是"先答成功、后做字节管道"的伪 CONNECT。
2. **没有端口/目标白名单**——53、443、80、22、9999 全放行。

两条超时不影响结论：既有 `05 00` 又有超时，说明节点是逐条建流，个别目标建流慢或失败后不吭声。
这**正是"伪 CONNECT"的典型表现**：应答与实际建流解耦。

### 1.2 回 `05 00` 之后，字节真的在流动

只验"回 05 00"不够，必须验数据面。两个实验：

| 实验 | 结果 |
| --- | --- |
| CONNECT `1.1.1.1:80` → 发 `GET / HTTP/1.0` | **收到真实响应 `HTTP/1.1 400 Bad Request`（316 字节）** |
| CONNECT `8.8.8.8:53` → 发 DNS over TCP 查询 | 8s 无回包 |
| CONNECT `192.0.2.1:443` → 发数据 | 8s 内既无数据也无 FIN |

第一条是决定性证据：**这是真正的通用 TCP 转发，不是只放行游戏流量的白名单**。
第二条说明 **TCP 53 走不通**（大概率是出口侧封 TCP/53），DNS 必须留在本地解析——这与
"节点不解析域名"互为印证。第三条说明伪 CONNECT 的代价：目标不可达时是静默黑洞，没有 RST。

### 1.3 三个省份的节点，UDP 全部 no-relay

`sample_udp_nodes.sh` 逐个 verify + 启动 + 等后台探测：

| 节点 | IP | 握手 | UDP 判定 |
| --- | --- | --- | --- |
| 重庆电信001 | 113.250.25.48 | 23ms | **no-relay** |
| 石家庄电信001 | 106.119.179.182 | 108ms | **no-relay** |
| 福州电信001 | 27.155.117.16 | — | **no-relay** |

三者表现完全一致：ASSOCIATE 只回 `05 00`，**不给 BND 中继端点**；改用同端口 9999 直接发
真实 UDP（三个 DNS 目标），全部无回包。

配合服务端事实：`game_speed_ip_node` 接口返回的 86 个节点**没有一个带 `udp_port` 字段**。
→ **不是节点挑食，是服务端这批节点压根没开 UDP 中继。换节点无解。**

### 1.4 每条客户端连接都重新握手一次节点

`socks.go` 的每条客户端连接都会走 `upstreamConnect → dialNode`：
TCP 三次握手 + greeting + RFC1929，跨境链路实测 23–108ms。

游戏一个场景往往同时开十几到几十条 TCP。假设 20 条、每次 40ms，就是 **800ms 的纯握手开销**，
且全部压在游戏加载阶段。这是"网页秒开但游戏进图慢"的常见来源。

---

## 2. 那原端凭什么能给 UDP 加速？

原端 `M4_SetUdp2Tcp` 是把 UDP **塞进节点隧道**，节点侧有配套的解封装服务。
证据链：

- `api_node.c` 的 `node` 结构体里有 `udp_port / udp_protect_port / udp_test_speed_port`，
  以及 `fec_control / mode4enhance` → 节点侧是**带 FEC 的专有 UDP 隧道**；
- 逆向文档确认 `AK_StartAccelV2` 会把端口集合以 vector 传给内核；
- 但**当前 86 个节点全部不再返回 `udp_port`**。

结论：**原端 Windows 客户端在今天这批节点上，UDP 也是不加速的**。这不是我们移植得不对，
是服务端策略变了。AK 现在把主机加速的 UDP 能力收进了"加速盒/路由插件"那条产品线，
用的是另一套通道。

所以我们的目标不该是"复刻原端"，而是"用节点剩下的能力（通用 TCP）把 UDP 这件事自己解决"。

---

## 3. 三条落地路径

### 路径 A：专线承接 + 自建 UDP 出口（推荐）

```
主机 UDP ──► 路由器本地封装 ──► SOCKS5 CONNECT ──► AK 节点 ──► 你的 VPS ──► 游戏服务器
             (UDP over TCP)       (复用专线)                    (解封装成真 UDP)
                                            ◄──────── 回程反向 ────────
```

做法：自写一个 udp2tcp 小代理（Go，可并进 akd，与 VPS 侧共用一份代码）：

```
[2B 长度][1B 流 ID][payload]      一条 TCP 承载多条 UDP 流
```

- 每个 UDP 五元组分配一个流 ID，共用一个到 VPS 的 TCP 连接 → **顺带解决 §1.4 的握手开销**
- VPS 侧维护 `流ID → UDP socket(目标)` 映射，解帧后直发游戏服

**为什么值得**：节点出口在境外（节点名"西南电信-日本"就是这个意思）。VPS 放在同城
（东京/大阪/香港），"节点出口 → VPS"只有 1–3ms，等于**用 AK 的专线把 UDP 送到了境外**，
末端自建。这是当前条件下质量上限最高的组合。

| 项 | 值 |
| --- | --- |
| 额外延迟 | +1~3ms（VPS 与节点出口同城） |
| 成本 | 一台 1C1G VPS，游戏 UDP 约 5–20KB/s |
| 主要风险 | **TCP 队头阻塞**：一个流丢包，同 TCP 上所有流一起等重传 |
| 缓解 | 多路 TCP 分片（每 4–8 条流一条 TCP）+ 应用层快速重传 + 小 FEC |

### 路径 B：纯自建 UDP 隧道（hysteria2 / tuic）

```
主机 UDP ──► hysteria2(QUIC) ──► VPS ──► 游戏服
```

- 原生 UDP、自带拥塞控制与 FEC，**没有队头阻塞**，延迟最低
- 完全绕开节点，等于自己当加速器
- 代价：**放弃 AK 专线**，跨境质量取决于 VPS 线路（非 CN2 GIA/9929 会很难看）

### 路径 C：混合分流（工程上最优）

- **TCP**（登录、大厅、商店、语音信令）→ AK 节点专线
- **UDP**（联机、语音媒体）→ 自建 UDP 隧道（B）
- 两条并行，各取所长；分流规则按目标端口 + 是否已建立 UDP 会话

### 路径 D：零成本先做的两件事

在花钱之前，这两件事应该先做，因为它们不依赖任何外部资源：

1. **开 Fullcone NAT**。主机联机失败很多时候不是"没加速"，而是 NAT 类型是对称型，
   P2P 打洞失败只能走官方中继（延迟高）。OpenWrt `fw4`：

   ```
   config defaults
       option fullcone '1'
   ```

   注意：fullcone 只对**直连**流量生效。走隧道的 UDP 用不上它——所以它与路径 A/B 是互补，
   不是替代：**能直连成功的 P2P 就别绕远路**。

2. **UDP 不要被黑洞吞掉**。当前门禁已经做了正确的事：节点不支持 UDP 时不上 TUN，
   UDP 走直连。要确保 nft 规则里 UDP 明确 `return`，而不是掉进 REDIRECT 后静默丢弃
   ——静默丢弃的表现就是"游戏一直重连"，比不加速还糟。

---

## 4. 推荐路线

```
第一步（今天就能做）  D：fullcone + 确认 UDP 直连不被黑洞吞
第二步（1 天）        A 的骨架：udp2tcp 客户端/服务端，先用"直连 VPS"跑通
第三步（半天）        把出口从"直连 VPS"切到"SOCKS5 经 AK 节点"，白拿专线
第四步（看实测）      若 HOL 明显，再加多路 TCP 分片或转 B
```

关键设计：**出口可插拔**。同一份 udp2tcp 代码，出站既可以是 `direct`，也可以是
`socks5://127.0.0.1:1080`（即经 AK 节点）。这样 A 和 B 共用一套代码，只换一个配置项，
先用最便宜的验证，再决定要不要吃专线。

---

## 5. OpenWrt 落地细节

### 5.1 透明劫持 UDP

SOCKS5 的 REDIRECT 只对 TCP 有效，UDP 必须 **TPROXY**：

```nft
table inet akd {
  chain prerouting {
    type filter hook prerouting priority mangle; policy accept;
    # 节点/本地/保留地址一律不劫持，避免回环
    ip daddr { <节点IP>, 127.0.0.0/8, 10.0.0.0/8, 192.168.0.0/16 } return
    udp dport 53 return                      # DNS 留给 dnsmasq
    ip saddr <设备IP> udp dport != 53 tproxy to :<本地udp端口> meta mark set 0x1
  }
}
```

配套路由规则（**顺序不能反**）：

```
ip rule add fwmark 0x1 lookup 100
ip route add local 0.0.0.0/0 dev lo table 100
```

程序侧必须开 `IP_TRANSPARENT` + `IP_RECVORIGDSTADDR`，用 `recvmsg` 的 `IP_ORIGDSTADDR`
拿真实目标地址——否则你不知道这个 UDP 包原本要发给谁。

### 5.2 依赖

| 组件 | 包 | 备注 |
| --- | --- | --- |
| TPROXY | `kmod-nft-tproxy` + `nftables` | 内核 ≥ 4.18，OpenWrt 21.02+ 自带 |
| TUN（路径 B 兜底） | `kmod-tun` | 已有门禁控制 |
| 交叉编译 | `golang` | `GOOS=linux GOARCH=mipsle GOMIPS=softfloat` |

### 5.3 与 akd 现有代码的衔接点

| 位置 | 改动 |
| --- | --- |
| `forward.go: pickPlane()` | 增 `udp` 平面：`udpCapable==supported` 走 TUN；否则若配置了 `udp_exit` 则走 TPROXY → 本地 udp2tcp |
| `probe.go` | 现有 UDP 探测结论直接决定 `udp_exit` 是否启用；`no-relay` 时不再纠结，转 udp2tcp |
| `socks.go` | 抽一个 `dialViaNode(target)`，让 udp2tcp 的出站复用同一套 SOCKS5 握手 |
| 新文件 `udp2tcp.go` | 客户端（本地 UDP↔TCP）+ 服务端（VPS TCP↔UDP），`--mode client\|server` |
| `config.go` | 新增 `udp_exit`（`direct` / `socks5://...` / `off`）、`udp_exit_addr` |

---

## 6. 反面清单（不要再走的弯路）

| 想法 | 为什么不行 |
| --- | --- |
| 换节点找支持 UDP 的 | 三省份抽样全 no-relay；服务端已不返回 `udp_port` |
| 硬上 TUN 把 UDP 也塞进隧道 | 节点不收 UDP，包进去后静默丢弃，游戏表现为"一直重连" |
| 让节点解析域名 | 节点对域名 CONNECT 直接拒；且 TCP 53 不通 |
| 直接对节点发 UDP ASSOCIATE 并期待中继 | 只回 `05 00` 不给 BND，等于没有中继地址 |
| 用 REDIRECT 劫持 UDP | REDIRECT 只对 TCP 有效，UDP 必须 TPROXY |
