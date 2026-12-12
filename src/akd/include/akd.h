/*
 * akd - AK 加速器 OpenWrt 客户端守护进程
 *
 * 业务契约来自对 AKKernel.dll 的逆向分析（docs/ak-business-reverse.md）以及对
 * api-login / new-g-yb / api-common-client / speed-ip / new-node 的在线探测。
 * 所有 HTTP 请求统一走 libcurl，并附带 public identity headers。
 */
#ifndef AKD_H
#define AKD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <time.h>
#include <pthread.h>
#include <json-c/json.h>

/* 内核版本：前台设置页直接展示这个值（与 Go 版 main.go 的 KernelVersion 对齐）。
   升级二进制时只改这一处，前端不写死版本号。 */
#define AKD_VERSION "3.0.0"
#define AKD_STR 256
#define AKD_URL 512
#define AKD_GAME_STAT_MAX 256   /* 逐游戏加速统计最多保留多少个游戏 */
#define AKD_ROUTE_MAX    2048   /* 按游戏收敛的目标 CIDR 上限（Steam 967→83 段，够用） */

/* 按游戏目标集收敛引流（对齐 wincore/routetable.go 已验证算法）。
 * network 是主机序网络地址，bits 是前缀长度。 */
typedef struct {
    uint32_t network;
    uint8_t  bits;
} akd_cidr_t;

typedef struct {
    akd_cidr_t list[AKD_ROUTE_MAX];
    int   count;
    char  source[32];     /* game | none */
    char  note[256];      /* 面向前端的来源说明 */
} akd_routeset_t;

/* 加速节点固定端口（逆向定案：new-node 列表不返回端口字段，见
 * docs/spy-protocol-final.md）。9999 master 是心跳/兜底 SOCKS5，
 * 9997 spy 才是官方真正的 TCP 数据面（混淆 SOCKS5 变体）。 */
#define AKD_NODE_MASTER_PORT 9999
#define AKD_NODE_SPY_PORT    9997

/* ---------------------------------------------------------------- 配置 */

typedef struct {
    /* 本地 */
    char data_dir[AKD_STR];      /* /etc/akd */
    char web_dir[AKD_STR];       /* /usr/share/akd/www */
    char cache_dir[AKD_STR];     /* 运行时缓存（建议 tmpfs），默认 /tmp/akd */
    int  pic_cache_mb;           /* 封面图落盘上限 MB，0 表示只走内存不落盘 */
    int  listen_port;            /* 本地 JSON API / Web UI 端口 */
    int  socks_port;             /* 本地 SOCKS5 监听端口 */
    bool enable_socks;
    bool debug;

    /* 分流与 DNS（OpenWrt 侧；对齐 wincore 已验证的 divert/dns 结论） */
    bool enable_split;           /* 是否按设备打标引流（默认 true） */
    bool enable_dns;             /* 是否接管 DNS 对齐出口判区（默认 true） */
    char lan_iface[32];          /* 内网接口名，nft iifname 匹配（默认 br-lan） */
    char dns_set_name[48];       /* 邻域外推写入的 nftset 名（默认 akd_targets） */
    int  dns_port;               /* 节点 DNS 端口（默认 5312，spy-protocol-final 定案） */
    char dns_domains[AKD_STR];   /* 判区对齐域名（逗号分隔），走节点 DNS 解析；Steam 类平台实测有效 */

    /* 身份（公共请求头） */
    char client_type[16];        /* ct */
    char client_version[32];     /* cv */
    char channel_number[32];     /* cn */
    char vid_hash[64];           /* vid_hash */
    char brand[64];              /* brand */
    char net_bar_id[32];         /* net_bar_id */
    char app_flag[16];           /* af */
    char bits_mode[16];          /* plain | mono */
    char customer_header[64];    /* 自定义 16 字符头（留空则不发送） */

    /* 业务端点（可在线校准，不必重新编译） */
    char url_login_send[AKD_URL];
    char url_login_phone[AKD_URL];
    char url_pc_login[AKD_URL];
    char url_qr_ticket[AKD_URL];
    char url_qr_poll[AKD_URL];
    char url_account_flush[AKD_URL];
    char url_account_heartbeat[AKD_URL];
    char url_account_vip_time[AKD_URL];
    char url_game_list[AKD_URL];
    char url_game_my[AKD_URL];      /* user/client/game/my —— "我的游戏" */
    char url_game_default[AKD_URL];
    char url_game_config[AKD_URL];
    char url_game_detail[AKD_URL];
    char url_nodes[AKD_URL];         /* 保留：历史刷新接口 game_speed_ip_node */
    char url_nodes_alt[AKD_URL];     /* 保留：by_area_group_node */
    char url_nodes_server[AKD_URL];  /* 普通线路列表：new-node/server_to_node（已验证） */
    char url_nodes_exip[AKD_URL];    /* 独享IP线路列表：speed-ip/game_speed_ip */
    char url_verify[AKD_URL];
    char url_report_start[AKD_URL];
    char url_report_data[AKD_URL];
    char url_report_stop[AKD_URL];
} akd_config_t;

/* ---------------------------------------------------------------- 状态 */

typedef struct {
    bool logged_in;
    char account[64];
    char token[AKD_STR];
    char last_token[AKD_STR]; /* 登录时的初始 token 备份：心跳 403 清空 token 后仍可免密续期 */
    char uid[64];
    char user_id[64]; /* 服务端 user_id，vip_time 计时接口必填 */
    char nick[64];
    char vip_expire[32];
    long left_minute;
    long total_minute;
    int  user_type;
    bool timing; /* 14:00-24:00 是否在消耗时长（由 vip_time 接口确认） */
    char message[AKD_STR];
} akd_account_t;

typedef struct {
    bool running;
    int game_id;
    int area_id;
    int node_id;
    char game_name[96];
    char area_name[96];
    char node_name[96];
    char node_ip[96];
    int tcp_port;
    int udp_port;
    int socks_port;
    char socks_user[64];
    char socks_pass[64];
    /* 本次加速服务的目标设备（OpenWrt 按源设备识别流量，替代 Windows 进程识别） */
    char device_key[64];
    char device_ip[64];
    char device_mac[32];
    char device_name[96];
    char device_kind[32];
    /* 转发面：nft 打标 + 策略路由后的实际数据面。
     *  active   = 引流规则已下发；planned = 能力不满足（缺 tun2socks/redsocks 等） */
    char forward_mode[32];       /* active | planned | "" */
    char forward_plane[32];      /* tun | redirect | "" */
    char forward_note[AKD_STR];  /* 面向前端说明（为何只加速 TCP 等） */
    /* 前端链路图/排障依赖（对齐 Go state.go Accel 契约） */
    char line[32];               /* 线路标识（前端 accel.line） */
    char udp_verdict[32];        /* 节点 UDP 能力结论：supported / none / 未探测 */
    char udp_note[AKD_STR];      /* UDP 结论说明 */
    long long node_warm_ms;      /* verify 后到节点的握手耗时（ms） */
    char node_warm_err[AKD_STR]; /* 握手失败原因（非空即节点当前连不上） */
    time_t started_at;
    unsigned long long bytes_up;
    unsigned long long bytes_down;

    /* 按游戏维度的诊断目标（诊断面板用）。
     * route_table_new 经 cleanGameRoutes 清洗后写入 routes，供引流下发；
     * startup 推导的平台域名供 DNS 判区。两者都随加速启停重建/清空。
     * 不再像旧版那样"只存 24 段采样、引流仍按设备整机接管"。 */
    char  startup[128];           /* 启动 URI，如 steam://rungameid/3932890 */
    char  platform[32];           /* 平台显示名（Steam/Epic/...）；空=纯客户端游戏 */
    char  platform_domains[512];  /* 平台域名，逗号分隔 */
    char  route_samples[512];     /* route_table_new 采样段（提升到 /16），逗号分隔 */
    int   route_total;            /* route_table_new 原始条数 */
    akd_routeset_t routes;        /* 清洗后的游戏目标集（引流实际消费） */
} akd_accel_t;

/* 逐游戏加速统计（对齐 Go state.go GameStat，前端 accel.game_stats 依赖）：
 * key 是游戏 id 字符串，value 含 last_accel_at / total_accel_sec。 */
typedef struct {
    int game_id;
    time_t last_accel_at;
    long long total_accel_sec;
} akd_game_stat_t;

/* 会话校验三态（对齐 Go upstream.go 的 sessState："" / "ok" / "kicked" / "invalid"）。
 * UNCHECKED 时前端 valid 读到 JSON null，能区分"未检测"与"确认失效"。 */
typedef enum {
    AKD_SESS_UNCHECKED = 0,
    AKD_SESS_OK,
    AKD_SESS_KICKED,
    AKD_SESS_INVALID
} akd_session_state_t;

typedef struct {
    /* 会话校验运行态（前端 /api/account/check 与 status.session）：
     * logged_in 是本地是否存了凭据；session_state 是最近一次真实心跳的结论。
     * 心跳失败不立即清空凭据（可能是网络抖动），但标记 invalid 让前端提示被踢。 */
    akd_session_state_t session_state;
    char session_reason[AKD_STR];

    /* 逐游戏加速统计（落盘 session 文件，前端详情页"最近/累计加速"） */
    akd_game_stat_t game_stats[AKD_GAME_STAT_MAX];
    int game_stat_n;

    /* 持久化设备标识 */
    char guid[64];
    char machine_id[64];

    akd_config_t cfg;
    akd_account_t acct;
    akd_accel_t accel;

    /* 缓存 */
    char *game_cache;     /* game/client/list 原始 JSON */
    char *my_cache;       /* user/client/game/my 原始 data JSON（"我的游戏"） */
    char *default_cache;  /* yb_default_list 原始 JSON */
    char *config_cache;   /* game/config 原始 JSON */
    time_t game_cache_at;
    time_t my_cache_at;
    time_t default_cache_at;

    /* 运行时 */
    volatile int stop;
    int socks_fd;
    int http_fd;
    pthread_t socks_thread;
    pthread_t http_thread;
    /* UDP 私有帧数据面（a5 5a，节点 9999/UDP）。随加速启停创建/销毁，
     * 用 void* 持句柄避免头文件暴露内部结构；实际类型见 udp.c 的 akd_udp_relay_t。
     * udp_relay_mu 只保护这个指针的创建/摘除，数据面热路径走 relay 自己的锁。 */
    void *udp_relay;
    pthread_mutex_t udp_relay_mu;
    pthread_mutex_t lock;
    /* 账户身份（token / uid / nick…）专用锁。
     * 读接口不参与全局写锁，但身份字段必须整块读、整块写——
     * 否则并发刷状态时可能读到半个 token，请求会带着残缺身份出去。 */
    pthread_mutex_t acct_lock;
    /* 列表缓存的槽位锁：读接口并发跑以后，两个线程可能同时刷新
     * game_cache / default_cache（free 旧串 + 存新串），必须串行化。 */
    pthread_mutex_t cache_lock;
    /* 复用的 libcurl easy handle：保留连接池与 DNS 缓存，避免每次请求重做 TLS。
     * 由 curl_lock 串行保护（libcurl 不允许同一 handle 并发使用）。
     * 注意：业务请求已改成每线程一个 handle（见 http.c），这两个字段只剩兼容用途。 */
    void *curl_h;
    pthread_mutex_t curl_lock;
    char session_path[AKD_URL];
    char device_path[AKD_URL];
    char log_path[AKD_URL];
} akd_ctx_t;

/* ---------------------------------------------------------------- util */

typedef struct {
    char *buf;
    size_t len;
    size_t cap;
} akd_buf_t;

void akd_buf_init(akd_buf_t *b);
void akd_buf_free(akd_buf_t *b);
void akd_buf_append(akd_buf_t *b, const char *s, size_t n);
void akd_buf_appendf(akd_buf_t *b, const char *fmt, ...);

void akd_urlencode(const char *in, char *out, size_t out_size);
void akd_uuid(char *out, size_t out_size);
void akd_random_hex(char *out, size_t out_size);
char *akd_read_file(const char *path, size_t *size_out);
int  akd_write_file(const char *path, const char *data, size_t size);
void akd_mkdir_p(const char *path);
long long akd_epoch_ms(void);
bool akd_is_free_time(void); /* 北京 00:00-14:00 免费时段（对应 AK_SetClientFreeTime） */
void akd_log(akd_ctx_t *ctx, const char *fmt, ...);
json_object *akd_json_path(json_object *root, const char *path);
const char *akd_json_str(json_object *root, const char *path, char *out, size_t out_size);
long akd_json_long(json_object *root, const char *path, long def);
json_object *akd_json_parse(const char *text);

/* ---------------------------------------------------------------- config */

void akd_config_defaults(akd_ctx_t *ctx);
int  akd_config_load(akd_ctx_t *ctx, const char *path);
int  akd_config_save(akd_ctx_t *ctx, const char *path);
void akd_config_apply_env(akd_ctx_t *ctx);

/* ---------------------------------------------------------------- device/http */

int  akd_device_init(akd_ctx_t *ctx);
void akd_bits(akd_ctx_t *ctx, char *out, size_t out_size);

typedef struct {
    long status;
    char *body;
    size_t len;
} akd_http_resp_t;

void akd_http_resp_free(akd_http_resp_t *resp);
int  akd_http_request(akd_ctx_t *ctx, const char *method, const char *url,
                      const char *body, akd_http_resp_t *resp);
/* 带额外请求头的版本（server_to_node 需要 host-ip=客户端公网 IP）。
 * extra 为 "Name: value" 形式，NULL 结尾的字符串数组；可为 NULL。 */
int  akd_http_request_h(akd_ctx_t *ctx, const char *method, const char *url,
                        const char *body, const char *const *extra, akd_http_resp_t *resp);
/* 不带身份头的裸下载（封面图等二进制资源） */
int  akd_http_fetch(akd_ctx_t *ctx, const char *url, char **out, size_t *out_len,
                    long *status);
/* 同上，但由调用方提供 curl easy handle（多线程并行下载时各线程一个） */
int  akd_http_fetch_raw(void *curl_handle, const char *url, const char *ua,
                        char **out, size_t *out_len, long *status);
/* 释放本线程持有的业务请求 handle（连接线程退出前调用） */
void akd_http_cleanup_thread(void);
/* 业务层封装：解析 code/success，返回 0 表示业务成功 */
int  akd_api_call(akd_ctx_t *ctx, const char *method, const char *url,
                  json_object *req, json_object **resp, char *err, size_t err_size);
/* 同上，可附加请求头（extra 为 "Name: value" 数组，NULL 结尾） */
int  akd_api_call_h(akd_ctx_t *ctx, const char *method, const char *url,
                    json_object *req, const char *const *extra,
                    json_object **resp, char *err, size_t err_size);

/* ---------------------------------------------------------------- gamepic */

typedef struct {
    char *data;
    size_t len;
} akd_pic_t;

void akd_gamepic_init(akd_ctx_t *ctx);
int  akd_gamepic_get(akd_ctx_t *ctx, int game_id, const char *size, akd_pic_t *out,
                     char *msg, size_t msg_size);
void akd_pic_free(akd_pic_t *pic);
/* 释放本线程持有的下载 handle（keep-alive 线程退出前调用） */
void akd_gamepic_cleanup_thread(void);

/* ---------------------------------------------------------------- session */

int  akd_session_load(akd_ctx_t *ctx);
int  akd_session_save(akd_ctx_t *ctx);
void akd_session_apply_login(akd_ctx_t *ctx, json_object *data);
/* 原子取一份账户身份快照（读接口用，拿锁只为 memcpy，不跨网络请求） */
void akd_acct_snapshot(akd_ctx_t *ctx, akd_account_t *out);

/* ---------------------------------------------------------------- auth */

/* vip_time 的 status 取值（依据 AK.exe 中 AK_ChangeUserTime 调用点逆向确认：
 * 0 与 1 共用同一回调，0 失败提示「启动时长失败」，2 出现在加速流程的「恢复时长」分支） */
#define AKD_TIMING_START  0  /* 启动时长：加速开始时开始消耗 */
#define AKD_TIMING_PAUSE  1  /* 暂停时长 */
#define AKD_TIMING_RESUME 2  /* 恢复时长：暂停后继续消耗 */

int  akd_auth_send_code(akd_ctx_t *ctx, const char *phone, const char *randstr,
                        const char *ticket, char *msg, size_t msg_size);
int  akd_auth_login_phone(akd_ctx_t *ctx, const char *phone, const char *code, char *msg, size_t msg_size);
int  akd_auth_login_token(akd_ctx_t *ctx, const char *account, const char *token, char *msg, size_t msg_size);
int  akd_auth_qr_start(akd_ctx_t *ctx, char *ticket, size_t ticket_size, char *msg, size_t msg_size);
int  akd_auth_qr_poll(akd_ctx_t *ctx, const char *ticket, char *state, size_t state_size,
                      char *msg, size_t msg_size);
int  akd_auth_refresh(akd_ctx_t *ctx, char *msg, size_t msg_size);
int  akd_auth_heartbeat(akd_ctx_t *ctx, char *msg, size_t msg_size);
int  akd_auth_timing(akd_ctx_t *ctx, int status, char *msg, size_t msg_size);
/* token 免密续期：用存量 token 调 pc/login 换发新 JWT（对齐 Go renewToken）。
 * JWT 有效期 1h，心跳/列表/加速上游 403 时先续期再重试，避免"登录态频繁失效"。 */
int  akd_auth_renew_token(akd_ctx_t *ctx, char *msg, size_t msg_size);
/* 从 JWT payload 解出 exp（不验签，仅掌握有效期；解析失败返回 0）。 */
time_t akd_jwt_exp(const char *token);
void akd_auth_logout(akd_ctx_t *ctx);
/* 会话校验（前端 /api/account/check）：真实心跳，失败时 session.valid=false */
akd_session_state_t akd_session_get_state(akd_ctx_t *ctx);
bool akd_session_valid(akd_ctx_t *ctx);        /* state==OK */
const char *akd_session_reason(akd_ctx_t *ctx);
void akd_session_set(akd_ctx_t *ctx, akd_session_state_t state, const char *reason);
/* 会话三态 JSON（status.session 与 /api/account/check 共用）：{state,valid,reason}，
 * valid 为 true/false/null（UNCHECKED 时为 null）。附带 logged_in 便于前端展示。 */
json_object *akd_session_json(akd_ctx_t *ctx);
/* 主动校验会话：调真实心跳，成功→OK；失败→按错误分类 KICKED/INVALID。
 * msg 返回面向前端提示文案。返回 0 表示会话正常。 */
int akd_session_check(akd_ctx_t *ctx, char *msg, size_t msg_size);

/* ---------------------------------------------------------------- game/node */

int  akd_game_list(akd_ctx_t *ctx, const char *keyword, int page, bool refresh,
                   json_object **out, char *msg, size_t msg_size);
/* "我的游戏"（user/client/game/my）；akd_game_list 会自动作为第一个分类合并进去 */
int  akd_game_my(akd_ctx_t *ctx, bool refresh, json_object **out, char *msg, size_t msg_size);
int  akd_game_default_list(akd_ctx_t *ctx, json_object **out, char *msg, size_t msg_size);
int  akd_game_config(akd_ctx_t *ctx, json_object **out, char *msg, size_t msg_size);
int  akd_game_detail(akd_ctx_t *ctx, int game_id, json_object **out, char *msg, size_t msg_size);
int  akd_game_servers(akd_ctx_t *ctx, int game_id, json_object **out, char *msg, size_t msg_size);
/* 按游戏维度的诊断目标：拉 yb_new_detail 的 route_table_new + startup，
 * 推导平台域名。只填 ctx->accel 的诊断字段，不参与引流。返回 0 成功。
 * 在加速启动时调用（非致命：失败仅记日志，不影响加速本身）。 */
int  akd_game_targets_fetch(akd_ctx_t *ctx, int game_id);

int  akd_node_list(akd_ctx_t *ctx, int game_id, int area_id, int exip, json_object **out,
                   char *msg, size_t msg_size);

typedef struct {
    int node_id;
    char node_name[96];
    char node_ip[96];
    char machine_id[64];
    int tcp_port;
    int udp_port;
    int udp_protect_port;
} akd_node_t;

/* exip：0=普通线路列表，1=独享 IP 线路列表。独享节点的 id/name/ip 与普通不同，
 * 必须按线路查对应列表，否则会误报"未找到指定节点"。 */
int  akd_node_find(akd_ctx_t *ctx, int game_id, int area_id, int node_id, int exip,
                   akd_node_t *out, char *msg, size_t msg_size);
void akd_node_fill(json_object *node, akd_node_t *out);

/* ---------------------------------------------------------------- accel */

/* app_type：0/2=模拟器主机端（默认），1=PC 客户端游戏；与 Go accelVerify 对齐。 */
int  akd_accel_verify(akd_ctx_t *ctx, int game_id, int area_id, int node_id,
                      const char *node_name, const char *node_ip, const char *machine_id,
                      int app_type, char *msg, size_t msg_size);
int  akd_accel_start(akd_ctx_t *ctx, json_object *req, json_object **out, char *msg, size_t msg_size);
int  akd_accel_stop(akd_ctx_t *ctx, char *msg, size_t msg_size);
void akd_accel_status(akd_ctx_t *ctx, json_object *out);
int  akd_accel_report_start(akd_ctx_t *ctx);
int  akd_accel_report_tick(akd_ctx_t *ctx);
/* 逐游戏加速统计：启动时记 last_accel_at，停止时累加 total_accel_sec。
 * 落盘到 session 文件，重启不丢。 */
void akd_game_stat_mark_start(akd_ctx_t *ctx, int game_id);
void akd_game_stat_add_elapsed(akd_ctx_t *ctx, int game_id, long long sec);
json_object *akd_game_stats_json(akd_ctx_t *ctx);

/* ---------------------------------------------------------------- udp (a5 5a 私有帧数据面) */
/*
 * 对齐 Go 版 wincore/udprelay.go（已 E2E 验证）与 socks.go 的 UDP ASSOCIATE：
 *
 *   tun2socks → 本地 SOCKS5(UDP ASSOCIATE) → 拆 SOCKS5 UDP 头 → a5 5a 外层帧
 *     → node_ip:9999/UDP → 节点 → 游戏服务器 → a5 5a 下行帧 → SOCKS5 UDP 头 → tun2socks
 *
 * 内层游戏载荷逐字节透传（无封装）；外层头上下行不对称（上行 24B / 下行 20B）。
 * 节点普遍没有标准 SOCKS5 UDP 中继端点，因此直接走私有帧数据面，
 * 与 Go 版 handleUDPAssociate 的回落分支语义一致。
 */

#define AKD_UDP_PLANE_PORT    9999   /* 节点 UDP 数据面端口（ak4/ak7/ak8 三次抓包一致） */
#define AKD_UDP_OUTER_UP_HDR  24     /* 上行外层头长度 */
#define AKD_UDP_OUTER_DN_HDR  20     /* 下行外层头长度 */

typedef struct akd_udp_client akd_udp_client_t;
typedef struct akd_udp_relay  akd_udp_relay_t;

/* 下行数据报：dest 是会话目的 IPv4+端口，data 是内层游戏载荷（消费后须 akd_udp_dgram_free） */
typedef struct {
    unsigned char ip[4];
    uint16_t port;
    unsigned char *data;
    size_t len;
} akd_udp_dgram_t;

void akd_udp_dgram_free(akd_udp_dgram_t *d);

/* 随加速启停创建/销毁数据面。init 在 verify 成功、accel.running 置位后调用。 */
int  akd_udp_relay_init(akd_ctx_t *ctx);
void akd_udp_relay_close(akd_ctx_t *ctx);
bool akd_udp_relay_ready(akd_ctx_t *ctx);
/* 面向前端 udp_note 的说明（数据面不可用时给出原因） */
const char *akd_udp_relay_note(akd_ctx_t *ctx);

/* 每个 UDP ASSOCIATE 客户端一个收件箱；send/recv 成对使用。
 * recv 阻塞取一包，返回 0 有数据、-1 表示关联关闭。 */
akd_udp_client_t *akd_udp_client_new(akd_ctx_t *ctx);
void akd_udp_client_free(akd_ctx_t *ctx, akd_udp_client_t *cl);
/* 唤醒阻塞中的 akd_udp_recv（控制连接断开时调用，随后仍须 client_free） */
void akd_udp_client_wakeup(akd_udp_client_t *cl);
int  akd_udp_send(akd_ctx_t *ctx, akd_udp_client_t *cl,
                  const unsigned char ip[4], uint16_t port,
                  const unsigned char *payload, size_t len);
int  akd_udp_recv(akd_ctx_t *ctx, akd_udp_client_t *cl, akd_udp_dgram_t *out);

/* ---------------------------------------------------------------- socks5 */

int  akd_socks_start(akd_ctx_t *ctx);
void akd_socks_stop(akd_ctx_t *ctx);

/* ---------------------------------------------------------------- device (ARP/OUI) */

/* 内网设备（对齐 Go devices.go DeviceInfo，前端 devices 页契约） */
typedef struct {
    char key[64];        /* 稳定标识：MAC 优先，无 MAC 用 ip:xxx */
    char ip[64];
    char mac[32];
    char vendor[64];
    char guess[32];      /* 自动类型：pc / phone / console / tv / router / unknown */
    char kind[32];       /* 生效类型：手动标记优先 */
    char name[96];       /* 用户自定义名 */
    bool manual;
    char hostname[128];
    time_t last_seen;
} akd_device_t;

/* 用户手动标记（落盘，重启仍有效） */
typedef struct {
    char name[96];
    char kind[32];
    time_t updated_at;
} akd_device_mark_t;

/* 供 API 返回的完整设备列表 */
typedef struct {
    akd_device_t *items;
    int count;
} akd_device_list_t;

void akd_dev_scan(akd_ctx_t *ctx);                       /* 扫 ARP 表并入内存设备表 */
akd_device_list_t akd_dev_list(akd_ctx_t *ctx);          /* 返回列表（caller free items） */
void akd_dev_list_free(akd_device_list_t *list);
akd_device_t *akd_dev_find(akd_ctx_t *ctx, const char *ref); /* 按 key/ip/mac 查（caller free） */
int  akd_dev_mark(akd_ctx_t *ctx, const char *key, const char *name,
                  const char *kind, char *msg, size_t msg_size);
void akd_dev_marks_load(akd_ctx_t *ctx);
void akd_dev_marks_save(akd_ctx_t *ctx);
const char *const *akd_dev_kinds(void);                  /* 类型下拉取值，NULL 结尾 */

/* ---------------------------------------------------------------- dns (判区对齐/邻域外推) */

/* DNS 层摘要（/api/status 与 /api/dns 用） */
void akd_dns_status(akd_ctx_t *ctx, json_object *out);
/* 生成 dnsmasq 配置：加速域名 server=/域名/节点IP#dns_port，实现出口判区对齐。
 * domains 逗号分隔；返回 0 成功。 */
int  akd_dns_apply(akd_ctx_t *ctx, const char *domains, const char *node_ip);
/* 撤销 dnsmasq 配置（停止加速时调用） */
void akd_dns_clear(akd_ctx_t *ctx);
/* 邻域外推：解析出的 IP 与当前加速目标同 /16 时写入 nftset。
 * 返回本次新增段数。 */
int  akd_dns_learn(akd_ctx_t *ctx, const char *host, const char *ips_csv);
/* IPv4 是否中国大陆网段（chnroute 二分判定）；无数据文件返回 false */
bool akd_is_china_ip(const char *ip);
/* 确保 chnroute 已载入（幂等）。只读诊断在调用 akd_is_china_ip 前须先调用，
 * 否则独立进程里 g_cn 为空会把大陆 IP 全判成境外。 */
void akd_dns_ensure_chnroute(akd_ctx_t *ctx);

/* ---------------------------------------------------------------- diag (只读诊断) */

/* GET /api/diag → {verdict, checks:[{key,label,state,value,note}], traffic, target}。
 * 只做只读探测，不改任何配置；判区直连节点 DNS，不碰 SmartDNS/mosdns。 */
json_object *akd_diag_collect(akd_ctx_t *ctx);

/* ---------------------------------------------------------------- route (游戏目标集) */

/* 把 yb_new_detail 的 route_table_new（逗号分隔 CIDR）清洗成可下发目标集：
 * parse → promoteTo16 → 减去(保留段 ∪ chnroute) → 合并 → 拆最小 CIDR。
 * 返回 0 且 out->count>0 表示成功；取不到表/清洗后为空返回 -1（此时不得引流）。 */
int  akd_routes_prepare(akd_ctx_t *ctx, const char *route_csv, akd_routeset_t *out);
void akd_routes_clear(akd_routeset_t *rs);
/* 生成 nft set 元素串（"1.2.3.0/16, 4.5.6.0/16"），供 split.c 写规则文件。 */
int  akd_routes_nft_elements(const akd_routeset_t *rs, char *buf, size_t buf_size);

/* ---------------------------------------------------------------- 分流 */

/* 分流摘要（/api/split 与 /api/status 用） */
void akd_split_status(akd_ctx_t *ctx, json_object *out);
/* 按游戏目标集收敛引流：只把游戏 CIDR 送进隧道，日常流量直连。
 * 采用 redirect 面（TCP），无 tun2socks 时如实告知。
 * 返回 0 成功并填写 mode/plane/note。 */
int  akd_split_apply(akd_ctx_t *ctx, const char *dev_ip, const char *node_ip,
                     char *mode, size_t mode_size, char *plane, size_t plane_size,
                     char *note, size_t note_size);
/* 清理引流规则（停止加速时调用，幂等） */
void akd_split_clear(akd_ctx_t *ctx);
/* 探测分流能力（nft / redsocks 是否存在），只读无副作用 */
bool akd_split_caps(akd_ctx_t *ctx, char *note, size_t note_size);

/* ---------------------------------------------------------------- latency (链路质量/节点延迟) */

/* POST /api/node/ping：body {nodes:[{id,ip,port}]} → [{id,delay}]，失败 delay=-1 */
json_object *akd_node_ping(akd_ctx_t *ctx, json_object *req);
/* GET /api/accel/latency → {running,delay,loss,local,remote,flow_up,flow_down} */
json_object *akd_latency_snapshot(akd_ctx_t *ctx);
/* 单目标 TCP 握手耗时（ms），失败 -1。供加速启动的节点预热握手复用。 */
long akd_tcp_probe_ms(const char *ip, int port);
/* 全区服自动选点（对齐 Go autoPickNode）：取列表前 10 个候选并发探测，
 * 返回延迟最低的 node_id；全部失败时回退列表首个可用节点，空列表返回 0。 */
int akd_node_auto_pick(akd_ctx_t *ctx, json_object *nodes);

/* ---------------------------------------------------------------- rpc */

int  akd_http_start(akd_ctx_t *ctx);
void akd_http_stop(akd_ctx_t *ctx);

#endif /* AKD_H */
