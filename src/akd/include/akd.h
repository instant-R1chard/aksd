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
#include <sys/types.h>
#include <time.h>
#include <pthread.h>
#include <json-c/json.h>

#define AKD_VERSION "3.0.0"
#define AKD_STR 256
#define AKD_URL 512

/* ---------------------------------------------------------------- 配置 */

typedef struct {
    /* 本地 */
    char data_dir[AKD_STR];      /* /etc/akd */
    char web_dir[AKD_STR];       /* /usr/share/akd/www */
    int  listen_port;            /* 本地 JSON API / Web UI 端口 */
    int  socks_port;             /* 本地 SOCKS5 监听端口 */
    bool enable_socks;
    bool debug;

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
    char url_game_default[AKD_URL];
    char url_game_config[AKD_URL];
    char url_game_detail[AKD_URL];
    char url_nodes[AKD_URL];
    char url_nodes_alt[AKD_URL];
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
    time_t started_at;
    unsigned long long bytes_up;
    unsigned long long bytes_down;
} akd_accel_t;

typedef struct {
    /* 持久化设备标识 */
    char guid[64];
    char machine_id[64];

    akd_config_t cfg;
    akd_account_t acct;
    akd_accel_t accel;

    /* 缓存 */
    char *game_cache;     /* game/client/list 原始 JSON */
    char *default_cache;  /* yb_default_list 原始 JSON */
    char *config_cache;   /* game/config 原始 JSON */
    time_t game_cache_at;

    /* 运行时 */
    volatile int stop;
    int socks_fd;
    int http_fd;
    pthread_t socks_thread;
    pthread_t http_thread;
    pthread_mutex_t lock;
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
/* 业务层封装：解析 code/success，返回 0 表示业务成功 */
int  akd_api_call(akd_ctx_t *ctx, const char *method, const char *url,
                  json_object *req, json_object **resp, char *err, size_t err_size);

/* ---------------------------------------------------------------- session */

int  akd_session_load(akd_ctx_t *ctx);
int  akd_session_save(akd_ctx_t *ctx);
void akd_session_apply_login(akd_ctx_t *ctx, json_object *data);

/* ---------------------------------------------------------------- auth */

/* vip_time 的 status 取值（依据 AK.exe 中 AK_ChangeUserTime 调用点逆向确认：
 * 0 与 1 共用同一回调，0 失败提示「启动时长失败」，2 出现在加速流程的「恢复时长」分支） */
#define AKD_TIMING_START  0  /* 启动时长：加速开始时开始消耗 */
#define AKD_TIMING_PAUSE  1  /* 暂停时长 */
#define AKD_TIMING_RESUME 2  /* 恢复时长：暂停后继续消耗 */

int  akd_auth_send_code(akd_ctx_t *ctx, const char *phone, char *msg, size_t msg_size);
int  akd_auth_login_phone(akd_ctx_t *ctx, const char *phone, const char *code, char *msg, size_t msg_size);
int  akd_auth_login_token(akd_ctx_t *ctx, const char *account, const char *token, char *msg, size_t msg_size);
int  akd_auth_qr_start(akd_ctx_t *ctx, char *ticket, size_t ticket_size, char *msg, size_t msg_size);
int  akd_auth_qr_poll(akd_ctx_t *ctx, const char *ticket, char *state, size_t state_size,
                      char *msg, size_t msg_size);
int  akd_auth_refresh(akd_ctx_t *ctx, char *msg, size_t msg_size);
int  akd_auth_heartbeat(akd_ctx_t *ctx, char *msg, size_t msg_size);
int  akd_auth_timing(akd_ctx_t *ctx, int status, char *msg, size_t msg_size);
void akd_auth_logout(akd_ctx_t *ctx);

/* ---------------------------------------------------------------- game/node */

int  akd_game_list(akd_ctx_t *ctx, const char *keyword, int page, json_object **out, char *msg, size_t msg_size);
int  akd_game_default_list(akd_ctx_t *ctx, json_object **out, char *msg, size_t msg_size);
int  akd_game_config(akd_ctx_t *ctx, json_object **out, char *msg, size_t msg_size);
int  akd_game_detail(akd_ctx_t *ctx, int game_id, json_object **out, char *msg, size_t msg_size);
int  akd_game_servers(akd_ctx_t *ctx, int game_id, json_object **out, char *msg, size_t msg_size);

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

int  akd_node_find(akd_ctx_t *ctx, int game_id, int area_id, int node_id, akd_node_t *out,
                   char *msg, size_t msg_size);
void akd_node_fill(json_object *node, akd_node_t *out);

/* ---------------------------------------------------------------- accel */

int  akd_accel_verify(akd_ctx_t *ctx, int game_id, int area_id, int node_id,
                      const char *node_name, const char *node_ip, const char *machine_id,
                      char *msg, size_t msg_size);
int  akd_accel_start(akd_ctx_t *ctx, json_object *req, json_object **out, char *msg, size_t msg_size);
int  akd_accel_stop(akd_ctx_t *ctx, char *msg, size_t msg_size);
void akd_accel_status(akd_ctx_t *ctx, json_object *out);
int  akd_accel_report_start(akd_ctx_t *ctx);
int  akd_accel_report_tick(akd_ctx_t *ctx);

/* ---------------------------------------------------------------- socks5 */

int  akd_socks_start(akd_ctx_t *ctx);
void akd_socks_stop(akd_ctx_t *ctx);

/* ---------------------------------------------------------------- rpc */

int  akd_http_start(akd_ctx_t *ctx);
void akd_http_stop(akd_ctx_t *ctx);

#endif /* AKD_H */
