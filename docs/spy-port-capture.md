# 9997 spy 通道抓包定案（真实加速 Steam 场景）

样本：`fw/debug/ak2.pcapng`（60s，过滤 `211.100.11.233`，554 包）。
会话：Steam跨区入库，节点 华北电信-欧洲9483 `211.100.11.233`，mode 4。

## 通道全景

| 通道 | 方向/量 | 结论 |
|---|---|---|
| TCP 9999 master | 48×1B up（~1.25s/条）+ 16×6B dn（`2a 00 00 00 00 00`） | **实锤纯心跳**，60s 零数据 |
| TCP 9997 spy ×3 长连 | up 1524B / dn 984B 等 | 保活+状态通道（见下） |
| TCP 9997 短连接 | netstat 大量 TIME_WAIT | **TCP 数据面 = 每流一连接**（本次窗口未抓到 SYN） |
| UDP 2086 | 180 up / 120 dn，`95 59` 帧 | 9559 echo 测速，与逆向一致 |
| **UDP 5312** | 标准 DNS 问答 | **节点自带 DNS 服务（新发现）** |

## 9997 长连接的内容（混淆解码后）

全通道逐字节混淆 `(248-x)&0xFF`（与 subagent 9998 同一变换），**没有真加密**——解码后 ASN.1 直接可读。

1. **保活块**：客户端每 ~2.5s 发完全相同的 74B 块（wire `e1 f5 f5 f8` → 解码 `17 03 03 00 …`，仿 TLS 记录头）和 53B 块，各连续 6 次一轮；服务端回 18×1B `00` 心跳 + 自己的相同块。内容固定 ⇒ 会话令牌类，非数据。
2. **状态条目流**（流 49419 服务端单向推送）：重复的 ASN.1 结构
   `30 23 02 12 <18B serial> … 17 0d <UTCTime>`
   即 `SEQUENCE{ INTEGER(18字节序列号), UTCTime }`，样本中同一组 (serial, 时间) 集合重放 4 次，时间跨度 260912–260930（2026-09）。疑似节点侧会话/凭据状态列表（CRL 形态）。
3. **1 字节 `00` 心跳**（流 49421 up 6×1B）：最简保活。

## UDP 5312 = 节点 DNS（对 akd 最有价值的发现）

客户端 Steam 域名查询由节点应答：

```
cache9-fra2.steamcontent.com   → 162.254.197.54 / .38
p2p-fra1.discovery.steamserver.net → 155.133.226.4
shared.steamstatic.com
```

全部是欧洲 Valve CDN——**DNS 与出口位置对齐**，保证 Steam 拿到法兰克福缓存节点。原端驱动把系统 DNS 劫持到节点 5312。

**akd 立即可用**：dnsmasq 对加速域名做
`server=/steamcontent.com/<node_ip>#5312` 等配置，即可复刻「解析跟着出口走」。

## 对协议版图的修正

- 9997 不是（或不只是）「第四个 SOCKS 端口」：长连接是**保活+状态通道**，短连接才是数据。
- 9999 纯心跳从推断变实测实锤。
- 混淆变换 (248-x) 覆盖 9997/9998 全部载荷；SOCKS5 语义（greeting/auth/CONNECT）只出现在「明文 master 9999」与「混淆 subagent 9998」。

## 下一步（一锤定音）

抓**带 SYN 的新建 9997 流**，确认短连接握手形态（是否混淆版 `0f 01 02` + CONNECT 目标）：

```powershell
pktmon filter remove; pktmon filter add AK -p 9997; pktmon start --capture --pkt-size 128 -f C:\Users\132\AKWork\fw\debug\ak3.etl; Start-Sleep 60; pktmon stop; pktmon etl2pcap C:\Users\132\AKWork\fw\debug\ak3.etl -o C:\Users\132\AKWork\fw\debug\ak3.pcapng
```

注意 `-p 9997` 按端口过滤（不限 IP），跑的时候**持续浏览 Steam 商店**制造短连接。抓到握手即可照抄实现 9997 数据面，TCP 加速与原端完全同构。
