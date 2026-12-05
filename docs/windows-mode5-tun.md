# 原端 Windows 的「模式五」= TUN（wintun2socks 路由模式）

> 结论先行：**原端有 TUN 模式，编号是模式五，不是模式四。**
> 模式四 = WFP 驱动按进程重定向（不动路由表）；模式五 = wintun 虚拟网卡 + 路由表。
>
> 2026-11-04 02:35 从本机安装目录的二进制直接取出，非推断。

## 1. 三种加速模式

`AccelCore.dll` 里有一套模式注册表（`mode_selecter`），用
`register_t<T>(selecter, short)` 按编号注册。RTTI 里能直接看到三个模板实例：

```
.?AV<lambda_1>@?1???0?$register_t@Vmode_driver@@@mode_selecter@@QAE@F@Z@
.?AV<lambda_1>@?1???0?$register_t@Vmode_driver_udp@@@mode_selecter@@QAE@F@Z@
.?AV<lambda_1>@?1???0?$register_t@Vmode_wintun2socks@@@mode_selecter@@QAE@F@Z@
```

对应三个类：`mode_driver` / `mode_driver_udp` / `mode_wintun2socks`，都继承 `mode_base`。

界面文案（UTF-16LE）里出现的是「模式二 / 模式四 / 模式五」：

| 文案 | 出现次数 | 对应 |
| --- | --- | --- |
| `初始化模式二` / `模式二 加速成功` | 1 / 1 | 未确定，推测 `mode_driver_udp` |
| `初始化模式四` / `模式四 加速成功` | 1 / 1 | `mode_driver`（WFP 驱动） |
| `初始化模式五` / `模式五 加速成功` | 1 / 1 | `mode_wintun2socks`（TUN） |

## 2. 决定性证据：导出函数的前缀编号

| 模块 | 导出前缀 | 接口 |
| --- | --- | --- |
| `OpenNetfilter.dll` | **`M4_`** | `M4_Init` `M4_SetConfig` `M4_SetExtraConfig` `M4_SetRouteConfig` `M4_SetRouteServer` `M4_SetCallback` `M4_SetUdp2Tcp` `M4_Start` `M4_Stop` `M4_StopPre` |
| `WintunSocksDll.dll` | **`M5_`** | `M5_StartAcc` `M5_StopAcc` `M5_SetRouteConfig` `M5_SetRouteServer` `M5_SetExtraConfig` `M5_SetCallback` |

`AccelCore.dll` 同时引用这两套名字（M4 十项、M5 六项），说明两种模式都是正式路径，
按游戏/节点/用户选择切换。

日志前缀也一一对应：

```
驱动模式：初始化失败 / 没有游戏列表 / 等待建立socks5 master超时
驱动模式：socks5 UDP端口：%d / 设置配置失败 / 开始失败        ← 模式四（M4）

路由模式：等待建立socks5 master超时 / socks5 UDP端口不可用
路由模式：SetRouteConfig：%d / SetRouteServer：%d
路由模式：wintun2socks启动失败(eid: %d)
路由模式核心模块启动失败 / 路由模式启动失败 / 路由模式启动成功   ← 模式五（M5）
```

本机 5 份日志里「路由模式」出现 **0 次**、「驱动模式」17 次 ——
所以这台机器一直走模式四，但模式五的代码、文案、执行体都齐全。

## 3. 模式五的技术栈（`core/WintunSocks.exe`，1.03 MB）

导入表与调试路径直接暴露实现：

| 证据 | 含义 |
| --- | --- |
| `D:\code\workspace\wintun2socks\lwIP\src\core\{tcp,udp,ip4,icmp,etharp}.c` | 用户态协议栈用 **lwIP**（不是 gVisor） |
| `WintunCreateAdapter` `WintunStartSession` `WintunReceivePacket` `WintunSendPacket` `WintunGetAdapterLUID` | 网卡用 **Wintun** 驱动 |
| `CreateIpForwardEntry` `DeleteIpForwardEntry` `GetIpForwardTable` | **真的操作路由表**（IP Helper API） |
| 字符串 `ipmask` | 路由条目来自规则的 `ipmask` 字段 |
| `0.0.0.0` | 存在默认路由形态的条目 |

`WintunSocksDll.dll`（48 KB）本身不做数据面，它是**控制壳**：

- `ShellExecuteExW` 起 `WintunSocks.exe`
- `CreateFileMappingW` + `MapViewOfFile` 传配置
- `RPCRT4!RpcBindingFromStringBindingW` + `NdrClientCall2` 调 `M5_SetRouteConfig` / `M5_SetRouteServer`
- `CreateToolhelp32Snapshot` + `TerminateProcess` 管生命周期
- `WinVerifyTrust` 校验执行体签名

也就是说：**模式五是一个独立进程 + 共享内存 + RPC 的组合**，主程序不直接碰网卡。

## 4. 两种模式的本质区别

| 维度 | 模式四（驱动） | 模式五（TUN） |
| --- | --- | --- |
| 拦截 | WFP callout，按「进程 + 目标」逐连接重定向到 `127.0.0.1` | wintun 网卡收整包，lwIP 还原成连接 |
| 路由表 | **完全不碰** | **主动增删**（`CreateIpForwardEntry`） |
| 网卡 | 不建 | 建（`VPN_NAME_WINTUN2SOCKS`） |
| 进程维度 | 有（`process_name` 白名单） | 无（进网卡的流量一律处理） |
| UDP | `M4_SetUdp2Tcp` + 本地 UDP 端口（2086~2088 每次不同） | `路由模式：socks5 UDP端口` 同样有 |
| 典型故障 | 驱动签名/加载失败 | 路由残留、MTU、回环 |

模式四结构化地避开了「回环 / 整机阻塞 / 抢默认路由」，因为**它根本不改路由**；
模式五要面对这些，所以它用 `M5_SetRouteServer` 单独登记「到节点的流量不要进隧道」。

## 5. 对 akd 的意义

1. **akd 的 Windows TUN 不是自创，就是模式五的等价实现** —— 只是把 lwIP 换成
   gVisor（tun2socks v2 库）、把独立进程换成进程内嵌。方向是对的。
2. **但接管粒度不同，这是「整机阻塞」的架构级原因**：
   - 原端模式五：按规则 `ipmask` **逐条加明细路由**，不在表里的流量根本不受影响；
   - akd 现在：`0.0.0.0/0 -> 198.18.0.1` **抢默认路由**，再靠 chnroute 把境内流量挑回去。
   后者一旦分流逻辑有漏洞（漏判、DNS 污染解析到境外段、IPv6 没覆盖），
   整机就会绕远甚至断流 —— 2026-11-04 01:32 那次事故正是这个形状。
3. **OpenWrt 侧不受影响**：nft 打标 + `ip rule fwmark` 本来就是「只对绑定设备打标」，
   等价于原端的明细路由思路，比 Windows 端更接近原端语义。
4. 若要进一步对齐，Windows 端可以改成「按游戏 `route_table_new` 加明细路由 +
   只把该进程的流量引进去」，但 Windows 没有 nft 那种按进程打标的能力，
   可行的近似是 WFP callout（= 复刻模式四）或保持 TUN + 更严格的分流。

## 6. 为什么本机日志里一次都没有模式五

未完全定性，可能原因（按可能性排序）：

1. 服务端 `/api/v1/game/client/read_mode` 按游戏下发默认模式，
   `AK_GetGameSupportAccelMode` 决定该游戏支持哪些 —— 这台机器玩的游戏都归到模式四；
2. `setting.json` 里的 `Mode4Driver` 只是模式四的驱动子类型，不是模式开关；
3. 模式五可能在「驱动加载失败」或特定 Windows 版本上才回落启用。

要确认得抓一次 `read_mode` 的响应，或看 `LastAccelMode` 的取值。

## 7. 复现命令

```bash
# 1. 三个模式类的 RTTI
python -c "
import re;d=open('AccelCore.dll','rb').read()
print([x.decode() for x in re.findall(rb'[?A-Za-z0-9_@\$<>]{10,}register_t@Vmode_[a-z_]+',d)])
"

# 2. M4_/M5_ 导出
objdump -p OpenNetfilter.dll | grep -A20 'Export Address Table'
objdump -p WintunSocksDll.dll | grep -A10 'Export Address Table'

# 3. 模式五执行体的栈与路由 API
strings -a core/WintunSocks.exe | grep -E 'lwIP|WintunCreateAdapter|IpForwardEntry|ipmask'
```
