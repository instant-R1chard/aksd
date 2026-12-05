# OpenWrt / ARM 优化方案（参考原端做法）

> 证据基线：`src/akd/src/*.c`（路由器实际运行的 C 守护进程）、`openwrt/akd/Makefile`、
> `wincore/*.go`（Go 版内核，交叉编译数据）、`/c/Program Files (x86)/AKPlatform`（原端本体）。
> 标注「实测」的是本轮真跑出来的数；标注「估算」的是按平台特性推算，需要在真机复核。

---

## 0. 一句话

路由器上真正吃亏的不是算法，而是**每开一次页面都要重新握手、重新读 flash、重新下 26MB 图**。
原端解决这些靠三样东西——本地缓存、异步下载队列、句柄复用——它们在 ARM 上同样有效，
唯一要改的是**缓存落点从磁盘换成 tmpfs**，因为路由器的 flash 又慢又怕写。

---

## 1. 目标平台画像

| 档位 | 代表 SoC | RAM | flash | 可用余量 | 约束 |
| --- | --- | --- | --- | --- | --- |
| 低 | mt7621 / mt7628 | 128MB | 16MB NOR | 40–60MB | flash 写入 ~1MB/s，寿命有限 |
| 中 | ipq40xx / ipq60xx | 256–512MB | 128MB NAND | 150MB+ | CPU 单核 700MHz–1.2GHz |
| 高 | rk3568 / arm64 | 1–2GB | eMMC | 充裕 | 基本无约束 |

共同点：**无 AES 硬件加速、单/双核、DDR 带宽低、flash 慢**。
所以优化的目标函数是「减少 syscall 次数 + 减少拷贝 + 减少 flash 读」，不是「提升并发」。
原端作为 Windows 客户端，CPU 和磁盘都不缺，它的做法在路由器上要按这个目标重新排序。

---

## 2. 现状

OpenWrt 包（`openwrt/akd/Makefile`）编译的是 **C 守护进程**，链接 `libcurl + libjson-c + pthread`，
运行形态是「本地 SOCKS5 + JSON API + 内置 Web 控制台」，走 nft REDIRECT 把设备 TCP 流量引进来
（见 `docs/openwrt-node-connect.md`）。UDP 不加速，是有意为之。

Go 版（`wincore`）目前只在 Windows 侧跑。如果哪天要把它放到路由器上，体积先卡住：

| 目标 | `-ldflags="-s -w"` 后体积 |
| --- | --- |
| linux/arm64 | 7.06 MB（未 strip 10.8 MB） |
| linux/arm GOARM=7 | 7.50 MB |
| linux/arm GOARM=5 | 7.56 MB |
| linux/mipsle softfloat | 8.44 MB |

（以上为本轮实测。16MB flash 的机器基本放不下 Go 版；128MB NAND 的机器可以。）

---

## 3. 实测到的瓶颈

| # | 现象 | 证据 | 在 ARM 上的代价 |
| --- | --- | --- | --- |
| 1 | 每次 HTTP 请求都 `curl_easy_init` + `cleanup` | `http.c:106,141` | 每次 API 调用重新 DNS+TCP+TLS。实测本机 TLS 握手 50–72ms；ARM 无 AES 加速，估算 150–400ms **纯 CPU** |
| 2 | 静态资源每次全量读 flash 并 malloc | `rpc.c:650` `akd_read_file` | 一次页面加载 163KB（index 23 + js 86 + css 54），低档 flash 上 100ms 级 |
| 3 | 所有响应带 `Cache-Control: no-store` + `Connection: close` | `rpc.c:186,187` | 浏览器每次重下 163KB；每个请求新建线程 |
| 4 | 无 gzip | `http.c` 未设 `CURLOPT_ACCEPT_ENCODING`；`send_response` 无 `Content-Encoding` | 游戏列表实测 61.6KB，gzip 后 10.0KB（6×） |
| 5 | 游戏库封面直连 CDN 取 `_list.png` | 前端 `coverUrl()` | 389 张 × 68KB ≈ **26MB**；换成 `_little` 是 389 × 0.9KB ≈ **350KB**（74×） |
| 6 | 游戏列表永远走网络 | `api_game.c:51`；`game_cache` 只写不读（`api_game.c:58`） | 每次进库 1–2s + 一次完整 TLS |
| 7 | 全局锁包住整个 API 分发（含 20s curl） | `rpc.c:398–629` | 单核上等于串行；一个慢请求冻住全部接口 |
| 8 | 每条连接一个线程，无上限 | `socks5.c:363` `pthread_create` | musl 默认栈 128KB；100 连接 ≈ 13MB 栈 |
| 9 | 全程没有 `TCP_NODELAY` | `socks5.c` 全文无 `setsockopt(..., IPPROTO_TCP, ...)` | Nagle + 延迟 ACK，小包最坏 +40ms，游戏 TCP 流量直接体感 |
| 10 | 每转发 8KB 抢一次全局锁加计数 | `socks5.c:225` | 单核 futex 往返，纯开销 |
| 11 | 中继缓冲固定 8KB | `socks5.c:179` | 大流量时 syscall 次数翻倍 |

---

## 4. 原端方法 → 路由器适配

| 原端机制（已验证） | 它解决的问题 | 路由器上的改法 |
| --- | --- | --- |
| `Global::CGameLibraryCache`（游戏库缓存类） | 首屏不等网络 | `game_cache` 补上「读」分支 + TTL，序列化结果也缓存住对象，别每次重新 parse |
| `CDownloadPicCenter::Push` + `ThreadPool`（下载队列） | 不阻塞 UI、限流 | 同构队列，但并发压到 **2**（不是 6），给数据面留 CPU |
| `GamePicDownloadInfo`（每图一个任务） | 失败可重试 | 加 singleflight：同 id 并发只下一次 |
| `_little` 40×40 / 0.9KB（缩略图） | 首屏快 | **列表用 `_little` 先上屏**，可见项再补 `_list` |
| `cache/gamepic` 永久磁盘缓存（164 文件 / 37MB） | 二次打开零网络 | 改放 **/tmp（tmpfs）**，LRU 上限 8MB，绝不写 /etc |
| libcurl 句柄复用 | 省握手 | `curl_easy_reset` 复用 handle + `curl_share` 共享 DNS/连接池 |

**关键差异**：原端敢往磁盘写 37MB，是因为 PC 磁盘快且不怕写。
路由器上 `/etc` 在 overlay（flash），37MB 直接撑爆 16MB 的机器，还会加速磨损。
所以「原端方法」在路由器上必须**换落点**：缓存进 tmpfs，命中率靠缩略图策略而不是靠大缓存。

---

## 5. 具体改动（按 ROI 排序）

### A. 传输层：让浏览器别再重下（改动最小、收益最直接）

1. `send_response` 拆两套头：静态资源 `Cache-Control: public, max-age=86400` + `ETag`（mtime+size），
   API 保持 `no-store`。
2. 静态资源加 `Connection: keep-alive`，别每个请求新建线程。
3. **构建期预压缩**：打包时对 `www/*.js|css|html` 生成 `.gz`，运行时按 `Accept-Encoding` 直接吐 `.gz`。
   163KB → ~40KB，且省掉运行时的压缩 CPU。
4. `curl` 侧开 `CURLOPT_ACCEPT_ENCODING, ""`（自动协商 gzip），列表 61.6KB → 10KB。

预期：打开控制台从「163KB flash 读 + 3 次握手」降到「首轮 40KB，之后 0 请求」。
风险：极低，只动响应头和构建脚本。

### B. 图片：缩略图优先 + tmpfs LRU

1. 列表页封面从 `_list.png`（180×180，68KB）换成 `_little.png`（40×40，0.9KB）先上屏；
2. 卡片进入视口后再用 `_list.png` 替换（`onload` 后换 src，失败保留缩略图）；
3. 后端加 `/api/gamepic/<id>?size=list`，落盘到 `/tmp/akd/pic`，LRU 上限 8MB，启动时清空；
4. 并发限制 2，同 id singleflight。

预期：首次进库 26MB → 350KB + 可见部分（约 40 张 ≈ 2.7MB）；二次进库 0 网络。
风险：低。`_little` 放大会略糊，但有 `_list` 覆盖，只在慢网时短暂可见。

### C. 控制面：把 curl 挪出锁 + 复用句柄

1. `handle_api` 里只保护**状态读写**，网络调用放到锁外（或每接口一把细锁）；
2. 全局复用一个 `CURL*`（配 `curl_easy_reset`）+ `CURLSH` 共享 DNS/连接缓存；
3. `game_cache` 补读：`now - game_cache_at < 6h` 直接回缓存，`?refresh=1` 强刷；
4. 缓存里存 `json_object` 本体（`json_object_get` 增引用），避免每次 `akd_json_parse` 重新解析 61KB。

预期：进库 1–2s → 0ms；任何单个慢接口不再拖住 `/api/status`。
风险：中。要重新划分临界区，建议先只做 3、4（纯缓存，零风险），再做 1。

### D. 数据面：三行代码的收益

1. **`TCP_NODELAY`**：客户端 fd 和上游 fd 都设，`setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, ...)`。
   这是本清单里性价比最高的一处——小包场景最坏省 40ms，且零风险。
2. 计数改原子：`__atomic_fetch_add(&ctx->accel.bytes_up, n, __ATOMIC_RELAXED)`，去掉每 8KB 一次的 mutex。
3. 中继缓冲 8KB → 16KB（栈上多 8KB，musl 128KB 栈仍安全）；批量转发考虑 `splice()` 零拷贝。
4. 连接数上限（如 256）：超过直接拒绝，避免弱机被连接风暴拖死。
5. 显式 `pthread_attr_setstacksize(&attr, 64*1024)`，把最坏栈占用从 128KB 压到 64KB。
6. **先把节点 CONNECT 的真实回包形态抓清楚**，再决定这一步怎么改：
   - C 版 `socks5.c:148` 固定 `read_full(fd, buf, 4)`，socket 带 8s `SO_RCVTIMEO`；
   - Go 版 `socks.go:343` 读完 2 字节后再读一次，用 500ms 探测形态（假节点只回 2 字节时实测 **518ms**，回标准格式时 4ms）。

   两者其实互相矛盾：如果线上节点真的只回 `05 00` 两个字节，C 版会 8 秒超时并判定 CONNECT 失败，
   TCP 隧道根本不可用——但 C 版是能跑的，说明**线上回包至少 4 字节**，Go 那个 500ms 探测大概率不会触发。
   所以这条的正确动作不是「优化」，而是**抓包定形后统一成一条零等待的解析路径**：按 `rep/atyp` 读固定长度，
   不做「再读一次看有没有」的试探。确认之前不要按 500ms 收益去排期。

   另外提醒：Go 版 `readFull(conn, make([]byte, 6))` 在探测命中后没有设 deadline，
   若节点回包长度介于两者之间会永久阻塞——这条是隐患，不论实测结果如何都该补上超时。

预期：TCP 小包路径省 40ms 级抖动；大流量 CPU 占用下降（splice 主要省拷贝）。
风险：低。`TCP_NODELAY` 与计数原子化可以先合。

### E. 编译与体积

1. `-Os -ffunction-sections -fdata-sections -Wl,--gc-sections -flto -s`（OpenWrt 默认已是 `-Os`，补上 gc-sections/LTO）；
2. TLS 后端从 OpenSSL 换 mbedTLS 或 wolfSSL：二进制小 3–5 倍，ARM 上握手 CPU 也低；
3. libcurl 静态链时用 `--enable-http-only` 之类裁剪，去掉 FTP/LDAP 等无用协议；
4. 可选：`strip --strip-unneeded`，并把 www 打进 squashfs（已经是）。

预期：安装包体积降 20–40%；握手 CPU 降一档。
风险：低，但需要 SDK 里有对应 TLS 库。

### F. 内存与 flash 预算（必须守住的红线）

| 项 | 预算 | 说明 |
| --- | --- | --- |
| 常驻（C 守护进程） | < 3MB | 现状符合 |
| 连接栈 | 64KB × 连接数，上限 256 → 16MB | 必加上限 |
| 图片缓存 | ≤ 8MB，放 `/tmp` | 绝不写 `/etc` |
| 写 flash 的行为 | 只允许配置变更 | 状态/缓存一律 tmpfs |

---

## 6. 验收指标（在真机上怎么量）

| 指标 | 测法 | 目标 |
| --- | --- | --- |
| 控制台首屏 | 浏览器 DevTools Network，清缓存后加载 | 传输量 < 150KB，请求数 < 8 |
| 二次打开 | 同上 | 静态资源 0 请求（304 或内存缓存） |
| 进游戏库 | 抓包看 `_list.png` 请求数 | 首轮 < 60 个请求 |
| 单个 API | `curl -w %{time_total}` | 命中缓存 < 20ms |
| 隧道延迟 | 对比 `ping` 与经 SOCKS 的 TCP 往返 | 差 < 5ms（无 Nagle 抖动） |
| CPU 占用 | `top -d 1` 边看视频边加速 | 单核 < 40% |

---

## 7. 不建议做的

- **不要把图片缓存写到 `/etc`**：16MB flash 装不下，还会磨损。
- **不要为了「并发」加线程**：单核路由器上线程只会增加切换开销，队列 + 限流才是对的。
- **不要开 `-O3`**：体积涨、cache 命中降，`-Os` 在 ARM 上通常更快。
- **不要默认绑核**（`sched_setaffinity`）：多数目标机单核，绑核是负优化。
- **不要指望 UDP 走隧道**：节点不给中继端点，这条已经实测排除，见 `docs/udp-strategy.md`。

---

## 8. 本轮已落地的改动（代码位置）

| 组 | 改动 | 文件 |
| --- | --- | --- |
| A | 静态资源常驻内存（64 项 / 单文件 512KB / 总量 2MB）、`ETag` + `If-None-Match` → 304、`Vary: Accept-Encoding`、构建期 `.gz` 预压缩 | `rpc.c`、`openwrt/akd/Makefile` |
| A | HTTP/1.1 keep-alive（单连接多请求）、`TCP_NODELAY`、128KB 线程栈、连接上限 48 | `rpc.c` |
| B | `/api/gamepic/<id>?size=` 本地缓存代理：tmpfs 落盘、LRU 上限、404 负缓存 7 天、每线程独立 curl handle 并行下载 | `gamepic.c`（新增）、`rpc.c`、`akd.h` |
| B | 前端封面/图标改走本地接口（`apiUrl()` 兼容独立调试服务器） | `www/app.js` |
| C | libcurl easy handle 复用（保留连接池与 DNS 缓存）、`ACCEPT_ENCODING: gzip` | `http.c`、`main.c` |
| C | `game/client/list` 与 `yb_default_list` 内存 + tmpfs 双层缓存，TTL 6h，上游失败回落旧缓存，`?refresh=1` 强刷 | `api_game.c`、`rpc.c` |
| C | `GET /api/status`、`GET /api/config` 移出全局锁（慢请求不再冻住状态轮询） | `rpc.c` |
| D | `TCP_NODELAY`（握手 + 转发双向）、流量计数改原子加/原子读、64KB 线程栈、连接上限 256 | `socks5.c`、`accel.c` |
| E | `-Os -ffunction-sections -fdata-sections -Wl,--gc-sections -s` | `openwrt/akd/Makefile` |
| F | `cache_dir`（默认 `/tmp/akd`）、`pic_cache_mb`（默认 8）、init.d 建目录并注入环境变量 | `config.c`、`init.d`、`uci-defaults` |

**还没做的（需要真机或改动更大）**

1. `route()` / `g_api_lock` 的彻底拆分：现在只把两个只读接口摘出去了，登录族、`accel/*` 仍在锁内做网络 I/O。
2. `game/servers` 走 `servers_from_detail` 的分支仍是每次现取，可再加一层按 `game_id` 的短期缓存。
3. 首屏分批渲染（现在仍是一次性构建 465 张卡片），前端侧改动，与后端无关。
4. `.gz` 只覆盖 html/css/js；若还想再省，可把 `assets/*.png` 转 WebP（需要 libwebp，体积换依赖）。


---

## 七、并发模型返工：读路径去锁（修「服务繁忙」永久卡死）

### 现象
界面任何操作都立刻弹「服务繁忙，请稍后重试」，网络完全正常，重启进程能好一阵。
日志里全是 `[api] 读锁等待超过 5s，放弃 /api/xxx`。

### 根因：自己把自己锁死
旧模型是「一个全局 `sync.RWMutex` 包住整个 `route()`」：

```
accelStop（持有全局写锁）
  └─ socksStop()
       └─ wg.Wait()          ← 等所有隧道 goroutine 退出
隧道 goroutine
  └─ accelAllowIP() / udpRelayEnsure()
       └─ c.mu.Lock()        ← 等同一把写锁，永远等不到
```

闭环。只要点过一次「停止加速」，写锁就再也不释放；Go 的 RWMutex 写者优先，
后续 `RLock` 全部排在写者后面 → **每一个** GET 都等满 5s 然后报「服务繁忙」。

同理，`accelStart` 在锁内做 verify + 上报 + 时长上报（几秒到十几秒），
`POST /api/accel/probe-udp` 在锁内跑 15~20s 的 UDP 探测 —— 这段时间整站读接口全哑。

### 原端为什么不会
原端的资源加载（游戏库 / 区服 / 节点 / 图片）和加速状态机是**两条互不相交的路径**：
列表有 `CGameLibraryCache`，图片有下载中心线程池，UI 线程只读异步刷新的结果，
任何一个网络慢动作都不会让另一个模块排队。

### 新模型（wincore/state.go + main.go）
| 角色 | 机制 | 谁等锁 |
|---|---|---|
| 读接口 | `c.ro()` 原子加载只读快照 | **谁都不等** |
| 快照刷新 | 250ms 定时 + 每个写操作结束时立刻发布 | TryLock，拿不到就跳过 |
| 写接口 | `opSem`（channel 信号量，容量 1） | 写之间串行，读不受影响 |
| 纯探测 POST | `noStateWrite()` 白名单，不占写权限 | 不等 |
| 数据面句柄 | `socksMu` / `relayMu` 独立锁，绝不与 opSem 嵌套 | 不等 |

要点：
- `State.clone()` 深拷贝 `Devices` / `GameStats` 两个 map —— 浅拷贝会让读接口
  和写方共享底层数组，并发读写 map 直接 panic。
- `socksStop()` 改成「先在 `socksMu` 里摘句柄，再在锁外 `closeAll` + `wg.Wait()`」，
  环路从结构上消失。
- `accelStart` / `accelStop` 改完状态就 `publishSnap()`，界面立刻刷新，
  后面的上报、导流、隧道收尾都在后台继续。
- `/api/accel/latency` 首次访问不再同步采样（原来要卡 300ms~2s），
  一律后台采，没数据时如实返回 -1。

### 实测（Windows 后端，8080）
| 场景 | 旧 | 新 |
|---|---|---|
| `POST /api/accel/stop`（有在途隧道） | 永不返回，之后全站瘫痪 | **0.06~0.09s** |
| 停止后 `game/list` | 5.0s → 服务繁忙 | 4ms |
| 19s 的 `probe-udp` 运行期间读接口 | 全部排队 | 3~4ms |
| `accel/start`（0.3~0.6s）期间读接口 | 排队 | 3~5ms |
| 启动时后台 UDP 探测（十几秒）期间读接口 | 排队 | 3~7ms |

### 尚未同步到 C 版
`fw/src/akd/` 的 `g_api_lock` 还是老结构（登录族与 `accel/*` 在锁内做网络 I/O）。
C 版没有「写操作里等 goroutine」的环路，不会死锁，但会出现同样的排队现象，
建议按同一思路把读路径改成「无锁读 + 独立状态锁」。

---

## 八、C 版（路由器）同步改造

### 1. 全局锁只留给写接口
`rpc.c` 的 `g_api_lock` 原来把 `handle_api()` 整个包住：`/api/game/list` 冷启动的 1s、
`/api/node/list` 的 1.2s 和 15s 一次的状态轮询全排在同一条队里。
现在新增 `needs_write_lock()` 白名单：

- **进锁**：`login/*`、`qr/poll`（GET 也会写登录态）、`logout`、`account/*`、`accel/start`、`accel/stop`、`config` 写入。
- **不进锁**：`status`、`config` GET、`game/list`（含 POST 查询形态）、`game/servers`、`node/list`、`gamepic/*`、静态资源。

锁区间内没有任何 `return`（已核查），`locked` 标志统一在函数末尾释放。

### 2. 上游请求不再全进程串行
`http.c` 原来是全进程共用一个 `ctx->curl_h` + `curl_lock`，等于把所有上游访问串行化——
即使解了 `g_api_lock`，并发的游戏库/区服/节点仍会排队。
改成 `static __thread CURL *tl_api_curl`：每个 HTTP 连接线程一个 handle（连接线程是
「一条连接一个线程 + keep-alive 循环」，handle 能长期复用，连接池/DNS/TLS session 都留得住），
线程退出时 `akd_http_cleanup_thread()` 释放。与 `gamepic.c` 里已有的 `tl_curl` 同一套路。

### 3. 读接口的数据安全
读接口不再互斥后，共享数据必须自己保护：

| 数据 | 保护方式 |
|---|---|
| `ctx->acct`（token/uid/nick） | 新增 `acct_lock`；写方整块改写，读方用 `akd_acct_snapshot()` 拷一份 |
| `game_cache` / `default_cache` | 新增 `cache_lock`；`cache_snap()` 拷出文本再解析，`cache_commit()` 存盘用副本 |
| `config_cache` | `cache_lock` 内直接换指针 |
| `ctx->accel` | 沿用原有 `ctx->lock`（本来就是短临界区） |

关键点：**锁内只做 memcpy / 换指针，绝不跨网络请求**。`cache_snap()` 返回独立副本，
所以并发刷新把旧串 free 掉也不会踩到正在解析的请求（原来那会是 use-after-free）。

### 4. 登录方法：禁止 gw_phone_login
`api_auth.c` 原来"先试 gw 再回退 pc"。gw 是官网网页端/活动页的方法，同一个网关也能登录成功，
但签发的是**网页会话身份**：后续 `new-node` / `verify` / 免费时段放行按会话类型判定，
网页会话会被当会员已过期，甚至在服务端留下和本机设备不匹配的身份记录。
现在 `send_code` / `login_phone` 只走 `type=pc_phone_login`，不再有回退。
Go 版（`wincore/handlers.go`）与调试脚本（`debug/debug_server.js`）同步修改。

### 5. 未验证项
本机没有 gcc/交叉工具链，C 侧改动只做了括号/词法级检查，**必须在 Ubuntu 上实际编译**：

```
./build_openwrt.sh --release 23.05.5 --targets ramips/mt7621
```

首次报错最可能出现在 `api_game.c` 的 `strdup`/`bool` 用法和 `http.c` 的 `__thread` 声明
（需要 `-pthread`，CMakeLists 里已有）。

---

## 九、加速单实例、进度一致与内网设备发现

这一轮修的是三类「界面说的」和「内核做的」不一致的问题。

### 1. 启动进度：以前是纯动画，现在是真实阶段

旧流程：点加速 → 进度条用定时器从 0 逼近 90% → 接口一返回就 100% 并切到详情页。
而接口返回的那一刻，后端只是把 `ctx.Accel` 写好了，`warmNode`（节点握手）还在后台跑：

```
接口返回 → 前端 100% / "加速成功"
            ↓ 1~8 秒后
       后台握手失败 → 只打一行日志，界面毫不知情
```

用户看到的是一个「已加速」的界面，底下的隧道根本没接上。

现在 `accelStart` 在返回前**同步做一次节点握手**（`warmNodeSync`，上限 2.5s）：

| 字段 | 含义 |
|---|---|
| `ready=true` | 握手成功，隧道确实通了，前端才报「加速成功」 |
| `pending=true` | 2.5s 内没结论，后端转后台继续等，前端显示「正在校验节点链路…」 |
| `warm_err` | 握手失败，前端明确报错，不再粉饰 |
| `report_ok=false` | 上游 `/send/start` 没接收这次加速（服务端不会记时长） |

握手本身就是一次到节点的 TCP RTT，顺手写进 `linkSnap` 当首帧的「实时延迟」，
详情页一打开就有数，不用等第一次后台采样。

顺带修掉一个会误导人的写法：`startAccel` 成功分支原来是 `applyStatus(r.data)`，
而 `/api/accel/start` 的返回体根本不是 status 结构 —— 它把 `state.status` 覆盖成
只有 `node_id`/`device_ip` 几个字段的半残对象，账号、游戏统计、设备绑定一起丢，
下一次轮询才被状态接口纠正。这就是「前端走完了，后端进度对不上」的直接来源。
现在改成 `await refreshStatus(true)`，一律以 `/api/status` 为准。

### 2. 同一时间只允许一项加速（原端有确认，旧版没有）

原端 `VALUES__STRING__`：

```
common_box_main_accel_title   = 切换加速可能导致在运行游戏掉线
common_box_main_accel_content = 确认要继续操作吗？
common_box_main_stop_accel_title = 停止加速可能导致游戏断连掉线
```

旧版 `accelStart` 直接 `c.state.Accel = Accel{...}` 覆盖，旧项的 `ReportStop`
从来不发、累计时长不入账，服务端看到的是一个没有终点的加速。

现在：

| 情况 | 行为 |
|---|---|
| 目标完全相同（重复点同一个加速） | **幂等**：直接返回当前状态，不重建隧道（重建会让在跑的游戏当场断线） |
| 目标不同（换游戏/区服/节点/设备） | 先 `accelStop()` 结算旧项（上报时长+流量、累计统计、清导流、停隧道），再起新项；返回 `switched_from` 供前端提示 |
| 前端 | 两种情况都先弹确认框；点「取消」原样继续，不发任何请求 |

前端新增通用确认框（`#confirmModal` + `askConfirm()`），文案直接取原端字符串。
另外 `startAccel` 开头主动收起节点/设备弹窗，避免两个框叠在一起。

### 3. 内网设备：`arp -a` 是缓存不是扫描

现象：网关 `10.0.0.1` 和宿主机 `10.0.0.107` 能扫到，同网段的虚拟机 `10.0.0.209` 扫不到
（而 `10.0.0.209` 正是运行本程序的那台虚拟机）。

两个原因叠在一起：

1. **ARP 表不含自己**。程序跑在虚拟机里时，本机 IP 永远不会出现在自己的 ARP 表里。
2. **ARP 表只记「通信过」的邻居**。虚拟机只跟网关说话，从没跟本机通过信，
   所以本机的 ARP 缓存里没有它 —— 这跟「有没有扫描功能」是两回事，
   读表永远读不到没通过信的设备。

修法（`wincore/devices_scan.go`）：

| 来源 | 做法 |
|---|---|
| 本机网卡 | `net.Interfaces()` 直接把自己的 IP/MAC 塞进设备表，标记 `local: true` |
| 主动 ARP | 枚举本机所有 IPv4 网段（含 VMware/VirtualBox 虚拟网卡），对每个地址发一个 UDP:9 空包 —— L2 发送必须先解析目的 MAC，内核一定会先发 ARP 请求，在线设备应答后表里就有它了；发完等 220ms 再读表 |
| DHCP 租约 | 路由器上读 `/tmp/dhcp.leases`（dnsmasq），拿过地址的设备全在里面，比扫网段还准 |
| 虚拟化标识 | OUI 表补 VMware / VirtualBox / Hyper-V / QEMU / Parallels / Xen，前端显示「虚拟机」标签 |

约束：网段主机数 > 1022 跳过（Docker/WSL 的 /16 扫一遍要几分钟且无意义）；
扫描节流 30s，首次打开设备列表同步等 ≤1.2s，之后全部后台刷新；
本机永远排在列表第一位（加速目标常常就是它自己）。

实测（虚拟机 10.0.0.209 / 网关 10.0.0.1 / 宿主机 10.0.0.107）：

```
扫描前 ARP 表：10.0.0.1、10.0.0.107（2 条）
扫描后设备表：10.0.0.209(★本机 VMware)、10.0.0.199、10.0.0.244、
              10.0.0.1、10.0.0.107、10.0.0.184（6 台）
耗时：首次 0.54s（253 个地址），后续 0.03~0.07s（走缓存）
```

### 4. 顺带修掉的上报契约

`/send/start` 原来复用 `identityBody()`，而服务端映射的是 `ClientStartNum`，
`ClientType/ClientId/UserId` 都是 required —— 每次加速都在静默 400：

```
Key: 'ClientStartNum.ClientType' Error:Field validation for 'ClientType' failed on the 'required' tag
```

也就是说**客户端显示加速中，服务端从来没收到过这次加速**。字段已按 C 版
`akd_accel_report_start` 对齐，现在 `report_ok=true`。

`/send/yb_stop_speed_data` 已按逆向记录 §4.5 的完整字段清单补齐（含 `user_account`/
`login_token`/`nodeMachineId`/`acc_*`/`accel_avg_*` 等），但**仍然回「请求参数错误」**，
原因未定位 —— 需要抓一次官方客户端的停止包逐字段比对（重点怀疑数字字段的类型
与 `gamestatus` 取值）。目前只影响服务端时长/流量统计，不影响加速功能本身。

### 5. C 版同步

`fw/src/akd/src/accel.c`：

- `akd_accel_start` 加同样的单实例语义：目标相同幂等返回，目标不同先
  `akd_accel_stop()` 结算旧项，返回体带 `switched_from`；
- `akd_accel_stop` 上报字段按 §4.5 补齐。

C 侧依旧**只做了词法/括号检查，没有编译**，需在 Ubuntu 上跑
`./build_openwrt.sh --release 23.05.5 --targets ramips/mt7621`。
