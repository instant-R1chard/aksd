# Windows 引流：从「抢默认路由」改成「白名单明细路由」

> 2026-11-04 定案。触发事件：加速开启后浏览器访问 `cn.bing.com` 返回 Akamai
> `Access Denied`（Reference #18），而绕过 TUN 直连同一连接返回 200。

## 1. 问题不是 bing，是引流方向

`cn.bing.com` / `www.bing.com` 解析到 `202.89.233.100/101`（CN 北京，AS59067 微软中国）。
旧实现抢了 `0.0.0.0/0`，再靠 `chnroute.txt` 把国内流量判回直连。当时那份表只有
1775 条，含 `202.89.96.0/24` 却没有 `202.89.232.0/21`，于是：

```
目标 202.89.233.100  →  isChinaIP=false  →  进隧道  →  出口 43.133.225.199（韩国）
                                                    →  Akamai 首尔 PoP
                                                    →  301 → 403 Access Denied
```

对照实验（同一台机、同一条连接，只改源地址绑定）：

| 路径 | HTTP | Akamai 边缘 |
|---|---|---|
| 经 TUN | 301（浏览器 403） | `Ref B: SEL221051801031` 首尔 |
| `curl --interface 10.0.0.209` | **200 / 101373 字节** | `Ref B: BJ1EDGE0821` 北京 |

`Find-NetRoute 202.89.233.100` 确认走 `akd0`，隧道日志也有
`[TCP] 198.18.0.1:51902 <-> 202.89.233.100:443`。

## 2. 两种方向，失败后果相反

| | 黑名单（旧，`AKD_DIVERT=full`） | 白名单（新，默认 `routes`） |
|---|---|---|
| 路由 | 抢 `0.0.0.0/0 → 198.18.0.1` | 只加境外目标段 → `198.18.0.1` |
| 分流依据 | chnroute 判「哪些该直连」 | chnroute 补集判「哪些该加速」 |
| 表漏一段 | 该国内容量被送出节点 | 该目标不被加速 |
| TUN 崩溃 | 整机断网（01:32 那次） | 只有加速目标失效 |
| 失败方向 | fail-open | **fail-safe** |

原端模式五（`WintunSocks.exe`）就是白名单：导入表里有 `CreateIpForwardEntry`
/ `DeleteIpForwardEntry`，配 `ipmask` 字符串，逐条加明细路由，从不改默认路由。
这解释了它为什么 17 次加速零次整机断网、也从来没出现过「浏览器被踢出国」。

## 3. 实现

### 3.1 目标集合 = chnroute 的补集

`chnroute.go` 新增 `tunnelPrefixes()`：

```
全部 IPv4  −  (chnroute ∪ 保留段)  →  区间  →  最小化 CIDR
```

保留段固定排除，不参与下发：
`0.0.0.0/8` `10.0.0.0/8` `100.64.0.0/10` `127.0.0.0/8` `169.254.0.0/16`
`172.16.0.0/12` `192.0.0.0/24` `192.0.2.0/24` `192.88.99.0/24` `192.168.0.0/16`
`198.18.0.0/15` `224.0.0.0/4` `240.0.0.0/4`

不引入第二份表：换 chnroute 时补集自动跟随，不会漂移。

**当前规模：11180 条。**

### 3.2 下发走 iphlpapi，不走 netsh

`route_windows.go` 用 `MibIpForwardRow2` + `CreateIpForwardEntry2`：

- `netsh -f` 处理 11180 条实测 **17.78 秒**（不可接受）
- `CreateIpForwardEntry2` 逐条 syscall，百毫秒级
- `InitializeIpForwardEntry` 先初始化，再填字段，避免垃圾值
- `sockaddr_inet4` 按**字节**写 `sin_addr`（赋 `uint32` 会在小端机翻转）
- `Immortal=0`：非持久，适配器一关全部失效

参数自检：非管理员下返回 `0x05 ERROR_ACCESS_DENIED`（而非 `0x57 参数无效`），
说明结构体布局正确。

### 3.3 生命周期

- 启动：配好网卡地址 → `pushRoutes()` → 再加 `/32` 旁路（节点/DNS/控制面）
- 停止：`deleteRoutes()` 精确撤销 → 关适配器
- 强杀：适配器关闭后路由自动消失；且它们不接管默认路由，残留也不断网

`/32` 旁路仍保留：节点若换成境外 IP 会被补集覆盖，需要更长前缀压住它。

### 3.4 回退

```
set AKD_DIVERT=full    :: 回到抢默认路由的旧行为
```

## 4. 验证清单

```powershell
# 1. 默认路由不应再有 198.18.0.1
Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Select NextHop,InterfaceAlias

# 2. 明细路由应在 akd0 上，数量约 11180
(Get-NetRoute | Where-Object { $_.NextHop -eq '198.18.0.1' }).Count

# 3. 国内目标走物理网卡，境外目标走 akd0
Find-NetRoute -RemoteIPAddress 202.89.233.100   # 期望 Ethernet0
Find-NetRoute -RemoteIPAddress 23.45.138.131    # 期望 akd0
```

日志里应出现：

```
[wintun] 白名单路由：11180/11180 条已下发到 akd0（xxx ms）
```

## 5. 遗留

- 11180 条路由会让 `Get-NetRoute` / `route print` 变慢，排查问题时可先在控制台停止加速
- 切换节点会先撤销再下发，约多花 1~2 秒
- IPv6 仍直连；UDP 仍直连（节点无 UDP 中继）
- 尚未按游戏维度收敛目标集合：现在等于「所有境外流量」，比原端宽。
  真正的对齐终点是按游戏 `route_table` 只加该游戏的目标段
