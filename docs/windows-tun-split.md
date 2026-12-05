# Windows TUN 全机接管的分流修复（2026-11-04）

## 1. 现象

用户选定设备、加速「Steam商店社区 / 西南电信-韩国5821」后：

1. **加速看起来没效果**；
2. **像接管了整台机器的流量**，明显阻塞。

日志（`data/akd.log`，00:59:34~01:03:52 那一轮）确认 TUN 真的起来了：

```
00:59:38 [divert] 已把本机流量（IPv4 TCP/UDP）导入加速隧道（wintun akd0 -> SOCKS5 :1080 -> 节点 113.250.0.208）
00:59:57 [probe]  113.250.0.208 不具备 UDP 中继能力（no-relay）
01:03:52 [http]   error: POST .../yb_stop_speed_data: context deadline exceeded (40s)
01:04:55 [api]    写操作排队超过 30s，放弃 POST /api/account/check
```

## 2. 实测定位（不经 TUN，直接压 SOCKS 层）

用同一个节点、同一套账密，把请求打进本地 SOCKS5 `127.0.0.1:1080`：

| 目标 | 走隧道 | 直连 | 结论 |
| --- | --- | --- | --- |
| `ip-api.com` | 408ms，出口 **43.131.232.53 / South Korea / Seoul** | — | 节点确实在转发，加速链路本身没问题 |
| `store.steampowered.com` | 499ms HTTP 200 | — | 商店可加速 |
| `www.baidu.com` | **5768ms** | **60~128ms** | 节点是**通用出口**：什么都转发，但一律绕首尔 |
| `www.qq.com` | 慢 | 100ms | 同上 |

由此得到三条确定结论：

1. **节点不是"只转发游戏"**。它对任意目标都接受 CONNECT，所以"非游戏目标被拒"这个假设不成立；
2. **真正的问题是"全绕出国"**。全机 TUN 把浏览器、微信、系统更新全塞进韩国出口，国内目标从 60ms 变成 5.7s —— 这就是"阻塞"的直接原因；
3. **UDP 完全没有出口**。probe 判定 no-relay（多个候选端口实测无回包），而 TUN 把所有 IPv4 UDP 都收了进来 → QUIC / 游戏 UDP / 部分 DNS 全部黑洞。原端能这么干是因为它只捞游戏进程，我们捞的是整机。

另外两处顺带发现：

- **门禁形同虚设**：`pickPlane()` 用 `udpDataplaneReady()` 当作"节点支持 UDP"的证据，而它其实只检查本地 `SocksPass` 能否解出 token。于是 probe 明确 no-relay、日志还写着"数据面保持 REDIRECT"，wintun 却照样启动了（日志与行为自相矛盾）。
- **控制面被自己抓走**：TUN 的旁路表只有「节点 IP + 系统 DNS」。akd 自己的心跳/上报/登录（`api-admin-js.akspeedy.com` 等）不在表里 → 走节点绕一圈 → `yb_stop_speed_data` 40s 超时、`account/check` 排队 30s 被丢弃。

## 3. 改法

### 3.1 目标分流（`chnroute.go` + `split.go` + `tun_windows.go`）

原端靠 `process_name` 只把游戏进程的流量捞进隧道，再靠 subagent 的 `setrouteserver` IP 表决定单条连接走隧道还是直连（见 `re/docs/node-establish-windows.md` §5）。我们没有进程识别能力，所以在**目标**维度做等价判断：

```
目标 = 内网/回环/链路本地/组播  → 直连
目标 = 中国大陆 IPv4 网段        → 直连
其余                            → 走节点
所有 UDP                        → 直连（节点无中继，进隧道就是黑洞）
```

- 网段数据：`assets/chnroute.txt`（`ispip.clang.cn/all_cn.txt`，1775 条 IPv4 CIDR，2026-11），`go:embed` 进二进制；
- 运行时解析成 `[start,end]` 区间 → 合并（1473 段）→ 排序 → 二分，单次判定 < 200ns；
- 落点两层：`winSplitDialer`（TUN 上游，管 TCP+UDP）与 `socks.go handleClient`（本地 SOCKS 入口，管 REDIRECT / 局域网直连调试）。TUN 场景下境内流量在 dialer 层就被直连，不会再进 SOCKS。

### 3.2 UDP 一律直连

`winSplitDialer.DialUDP` 直接交给 `proxy.Direct`。理由：节点 no-relay 已被多端口实测钉死，送进去只有丢包重传；直连至少保证 QUIC/语音/游戏 UDP **可用**（只是不加速）。

### 3.3 控制面旁路

`controlPlaneIPs()`：把 `cfg.URLs` 里所有上游域名（反射收集 25 个字段）+ `gdl-js.akspeedy.com` 并发解析（1.5s 超时），得到的 IPv4 全部加 `/32` 旁路走原网关。这样 akd 自己的心跳/上报/登录不进隧道。

### 3.4 门禁与文案修正

- `forward.go pickPlane()`：Windows 分支不再用 UDP 能力拒绝 wintun（拒绝的结果是"完全没有数据面"），改为照常上 TUN，把 UDP 的真实状态写进 `forward_note`；
- `probe.go`：Windows 下的结论文案从"数据面保持 REDIRECT"改成"UDP 走直连（不加速），TCP 仍走节点"。

### 3.5 可观测

`/api/status` → `accel.split_direct` / `accel.split_tunnel`（每次开始加速归零）。

加速时这两个数应该**同时增长**：`split_tunnel` 是境外（Steam/游戏），`split_direct` 是境内（微信、浏览器、系统更新）。如果 `split_direct` 恒为 0 而 `split_tunnel` 猛涨，说明分流没生效；如果两个都不动，说明流量根本没进数据面。

## 4. 验证（2026-11-04 01:26，非管理员，仅 SOCKS 层）

| 目标 | 结果 |
| --- | --- |
| `www.baidu.com` | 128ms，出口 **重庆电信（本机公网）** → 直连 ✓ |
| `www.qq.com` | 100ms → 直连 ✓ |
| `myip.ipip.net` | 返回本机公网 IP（240e:332:.../重庆电信）→ 直连 ✓ |
| `ip-api.com` | 408ms，出口 **43.131.232.53 / South Korea / Seoul** → 走节点 ✓ |
| `store.steampowered.com` | TLS 200，走节点 ✓ |
| status 计数 | `split_direct=2, split_tunnel=2`，与实际请求一一对应 ✓ |

TUN 层本身（wintun 适配器、默认路由、旁路表）**未在本机验证**：当前 shell 非管理员，无法建网卡。需要管理员权限复测。

## 5. 已知限制

1. **UDP 不加速**：节点没有 SOCKS5 UDP 中继，Steam CM / 联机对战 / 语音仍是直连。状态里 `udp_capable=false` 已如实标注，不要再对用户承诺"主机联机已加速"。
2. **DNS 污染未处理**：本机解析 `steamcommunity.com` 得到 `157.240.8.36`（Facebook 段）、AAAA 是 `2a03:2880:f136:83:face:b00c:0:25de`，典型投毒。这类域名即使走隧道也连不上正确服务器。要彻底解决得让 DNS 走隧道（节点只支持 TCP，因此只能做 DoT-over-SOCKS5 到 `1.1.1.1:853`），属于独立改造，未包含在本次修复里。
3. **IPv6 仍直连**：TUN 只接管 IPv4。商店/API/CDN 实测无 AAAA，不受影响；`steamcommunity.com` 有 AAAA，若客户端优先 v6 则绕过隧道。
4. **没有进程识别**：分流是按"目标归属"近似原端的"按进程"，两者不等价 —— 国内游戏服务器会直连（本来也不需要加速），境外非游戏流量会走节点（这是加速器的正常语义）。

## 6. 复测步骤（需要管理员）

1. 以管理员运行 `start_akd.cmd`（TUN 需要建网卡 + 改路由）；
2. 选设备 → 选「Steam商店社区 / 韩服」→ 加速；
3. 另开窗口跑：
   ```bat
   curl --noproxy * http://ip-api.com/json/?fields=country,city,query
   curl --noproxy * -o NUL -w "%%{time_total}s\n" https://www.baidu.com
   ```
   期望：前者韩国、后者 < 0.3s；
4. 看 `/api/status` 的 `split_direct` / `split_tunnel` 是否同时增长；
5. 看 `data/akd.log` 是否出现 `[wintun] 控制面旁路 N 个 IP`，且加速期间不再有 `yb_stop_speed_data` / `account/check` 超时。

## 7. 2026-11-04 01:32 事故复盘（TUN 首次真机运行）

现象：点「加速」后进度条走完、界面显示加速中，但 Steam 仍是国区、网速极差；
随后点「停止」就再也停不下来 —— `/api/account/check`、`/api/accel/start`
每 60s 刷一条「写操作排队超过 30s，放弃」，只有重启进程才能恢复。

三个独立缺陷叠加，缺一不可：

### 7.1 直连流量没有钉出口网卡 → 自我放大的回环

TUN 下发 `0.0.0.0/0 -> 198.18.0.1`（netstat 有效 metric 6 < 物理 25）后，
**本机所有按路由表走的拨号都进 wintun**，包括我们为了"境内直连"发起的
`dialDirect`。于是：拨号 → 包进 TUN → gVisor 再判直连 → 再拨 → 回环。

日志形态：`[UDP] 198.18.0.1:557xx <-> 198.18.0.255:137` 每秒几百条、
源端口一路递增（NetBIOS 广播被反复重新拨号），整机当场卡死。

修复：
- `egress_windows.go`：直连套接字设 `IP_UNICAST_IF`（接口索引按网络字节序），
  钉在原物理网卡上；钉不上就 fail-closed 让这条连接失败，绝不放回隧道；
- `split.go` 的 `isTunDest`：`198.18.0.0/15` 与 `255.255.255.255` 一律丢弃；
- `upstream.go` 的 `http.Transport.DialContext` 同样钉网卡 —— 控制面从此不依赖
  「给每个控制面域名加 /32 旁路」（CDN IP 天天变，旁路表追不上）。

### 7.2 `winTunStop` 卡在 `stack.Wait()` → 全局写锁被永久占用

停止加速时 `winTunStack.Close()` 之后没有日志了：`Wait()` 在等所有 endpoint
drain，而当时 TUN 里塞着几百条回环 UDP，永远等不完。后果连锁：

1. `accelStop` 永远不返回 → 它持有的 `opSem` 永不释放；
2. 之后所有写接口（start/stop/account/check）都在 `beginOp(30s)` 上排队失败；
3. `winTunStopLocked` 里"删默认路由"排在 `Wait()` 之后 → 路由残留，适配器
   `akd0` 也留在系统里（IPv4 时通时不通）。

修复（`tun_windows.go`）：
- **先撤路由、关适配器、解绑直连出口，最后才收网络栈**，且 `Wait()` 只等 2s；
- 启动时 `winDefaultRoute()` 顺手清掉上一轮残留的 `0.0.0.0/0 -> 198.18.0.1`，
  否则下一轮 `route add` 会因"对象已存在"直接失败；
- `main.go` 增加持锁人记录，下次再出现排队失败，日志会直接写出是谁占着锁。

### 7.3 恢复加速时没发布快照 → 握手用空账密

`resumeAccel` 把 verify 拿到的 `SocksUser/SocksPass` 写进 `c.state`，但 `go
warmNode()` 读的是 `c.ro()` 快照，而快照要等函数返回才发布。于是握手时
`user == ""`，greeting 只提议 `0x00`。

对 `113.250.0.208:9999` 直接探测的结论：

| greeting | 节点应答 |
| --- | --- |
| `05 01 00`（无认证） | `05 FF` 拒绝 |
| `05 01 02`（用户名/密码） | `05 02` 接受 |
| `05 01 01`（GSSAPI） | `05 FF` 拒绝 |

→ 日志「节点认证方式协商失败」，加速等于没接上（Steam 仍是国区）。

修复：`resumeAccel` 更新完账密立刻 `publishSnap()`；`dialNode` 的 greeting 在有
账密时优先 `0x02`、被 `0xFF` 时回落 `0x00`（兼容老节点），错误文案带上节点实际
应答字节。

### 7.4 附带清理

- tun2socks 的 logrus 级别降到 `warn`：info 级每个新 UDP 流打一行，TUN 开着时
  日志几分钟涨到上百 MB；
- `/api/node/ping` 的 TCP 探测同样钉网卡：否则一百多个节点 IP 全被隧道绕一圈，
  实测单次 ping 从 4.6s 涨到 22.5s；TUN 期间跳过 ICMP（raw socket 无法钉网卡）；
- 新增 `restart-akd.cmd`：管理员运行 → 杀进程、删残留适配器与残留默认路由、
  再启动 akd（旧版本卡死后只能这么收拾）。

### 7.5 复测清单

1. 管理员运行 `restart-akd.cmd`；
2. 加速后日志应出现：`[wintun] 直连出口已钉在物理网卡 #12`、
   `[warm] 节点 x.x.x.x 握手成功`，且**没有**「认证方式协商失败」；
3. `/api/status`：`node_warm_ms > 0`、`ready=true`、`split_direct/split_tunnel` 同时增长；
4. 期间 `ip-api.com` 应为首尔、`baidu.com` < 0.3s，且日志不再有 `198.18.0.255:137` 刷屏；
5. 停止加速：日志必须出现 `[wintun] TUN 已撤销`，路由表里不再有
   `0.0.0.0/0 -> 198.18.0.1`。
