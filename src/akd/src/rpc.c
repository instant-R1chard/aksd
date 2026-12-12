/*
 * rpc.c - 本地 HTTP JSON API 与静态 Web UI
 *
 * 该 API 同时也是 Windows 调试服务（debug/debug_server.js）的实现契约：
 *   GET  /api/status
 *   POST /api/login/code          {phone, randstr, ticket}
 *   POST /api/login/phone         {phone, code}
 *   POST /api/login/token         {account, token}
 *   POST /api/login/qr/start
 *   GET  /api/login/qr/poll?ticket=
 *   POST /api/logout
 *   POST /api/account/refresh
 *   POST /api/account/check         主动校验会话（官方 heartbeat 等价）
 *   POST /api/node/ping             {nodes:[{id,ip,port}]} → [{id,delay}]
 *   GET  /api/accel/latency         链路质量快照（实测，无数据回 -1）
 *   GET  /api/game/list?keyword=&page=
 *   GET  /api/game/servers?game_id=
 *   GET  /api/node/list?game_id=&area_id=&exip=
 *   POST /api/accel/start         {game_id, area_id, node_id, game_name, area_name,
 *                                   device_key, device_ip, device_mac, device_name, device_kind}
 *   POST /api/accel/stop
 *   POST /api/accel/device        {device_key, device_ip, device_mac, device_name, device_kind}
 *   GET  /api/devices
 *   POST /api/devices/mark        {key, name, kind}
 *   GET  /api/dns                 DNS 判区对齐与邻域外推状态
 *   GET  /api/split               分流数据面状态（能力/模式/引流设备）
 *   GET  /api/learn               邻域外推统计
 *   POST /api/learn               {host, ips} 上报域名解析结果
 *   GET  /api/diag                只读诊断证据（数据面/引流/判区/流量）
 *   GET  /api/config
 *   POST /api/config
 */
#define _GNU_SOURCE
#include "akd.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#define MAX_HEADER 16384
#define MAX_BODY   (1024 * 1024)
#define MAX_CLIENTS 48

typedef struct {
    char method[8];
    char path[AKD_URL];
    char query[AKD_URL];
    char inm[128];      /* If-None-Match，用于静态资源/封面图的 304 协商 */
    char ae[96];        /* Accept-Encoding，决定是否回预压缩的 .gz */
    bool http11;
    char *body;
    size_t body_len;
} http_req_t;

static pthread_mutex_t g_api_lock = PTHREAD_MUTEX_INITIALIZER;

/* 每个连接线程的保活意向：由请求版本决定，send_response 读取 */
static __thread bool tl_keep_alive = false;

/* ------------------------------------------------------------------ 工具 */

static void req_free(http_req_t *r)
{
    free(r->body);
    r->body = NULL;
    r->body_len = 0;
}

static const char *ci_find(const char *haystack, const char *needle)
{
    size_t nlen = strlen(needle);
    if (nlen == 0) {
        return haystack;
    }
    for (const char *p = haystack; *p; p++) {
        size_t i = 0;
        while (i < nlen && p[i] &&
               (p[i] == needle[i] ||
                (p[i] >= 'A' && p[i] <= 'Z' && p[i] + 32 == needle[i]))) {
            i++;
        }
        if (i == nlen) {
            return p;
        }
    }
    return NULL;
}

static long header_number(const char *head, const char *name)
{
    const char *p = head;
    while ((p = ci_find(p, name)) != NULL) {
        const char *q = p + strlen(name);
        if (*q == ':') {
            return strtol(q + 1, NULL, 10);
        }
        p = q;
    }
    return -1;
}

static bool header_string(const char *head, const char *name, char *out, size_t out_size)
{
    if (out && out_size) {
        out[0] = '\0';
    }
    if (!head || !out || out_size == 0) {
        return false;
    }
    const char *p = head;
    while ((p = ci_find(p, name)) != NULL) {
        const char *q = p + strlen(name);
        if (*q != ':') {
            p = q;
            continue;
        }
        q++;
        while (*q == ' ' || *q == '\t') {
            q++;
        }
        const char *e = strstr(q, "\r\n");
        size_t n = e ? (size_t)(e - q) : strlen(q);
        if (n >= out_size) {
            n = out_size - 1;
        }
        memcpy(out, q, n);
        out[n] = '\0';
        return true;
    }
    return false;
}

static void url_decode(const char *in, char *out, size_t out_size)
{
    size_t o = 0;
    if (!out || out_size == 0) {
        return;
    }
    for (const char *p = in; p && *p && o + 1 < out_size; p++) {
        if (*p == '%' && p[1] && p[2]) {
            char hex[3] = {p[1], p[2], 0};
            out[o++] = (char)strtol(hex, NULL, 16);
            p += 2;
        } else if (*p == '+') {
            out[o++] = ' ';
        } else {
            out[o++] = *p;
        }
    }
    out[o] = '\0';
}

static int query_get(const char *query, const char *key, char *out, size_t out_size)
{
    if (out && out_size) {
        out[0] = '\0';
    }
    if (!query || !*query) {
        return -1;
    }
    size_t klen = strlen(key);
    const char *p = query;
    while (p && *p) {
        const char *amp = strchr(p, '&');
        size_t seg = amp ? (size_t)(amp - p) : strlen(p);
        const char *eq = memchr(p, '=', seg);
        if (eq && (size_t)(eq - p) == klen && strncmp(p, key, klen) == 0) {
            char raw[AKD_URL];
            size_t vlen = seg - (size_t)(eq - p) - 1;
            if (vlen >= sizeof(raw)) {
                vlen = sizeof(raw) - 1;
            }
            memcpy(raw, eq + 1, vlen);
            raw[vlen] = '\0';
            url_decode(raw, out, out_size);
            return 0;
        }
        p = amp ? amp + 1 : NULL;
    }
    return -1;
}

static json_object *body_json(const http_req_t *r)
{
    if (!r->body || r->body_len == 0) {
        return NULL;
    }
    return akd_json_parse(r->body);
}

/* ------------------------------------------------------------------ 响应 */

static void send_all(int fd, const char *data, size_t len)
{
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, data + sent, len - sent, 0);
        if (n <= 0) {
            return;
        }
        sent += (size_t)n;
    }
}

static const char *status_text(int status)
{
    switch (status) {
    case 200: return "OK";
    case 204: return "No Content";
    case 304: return "Not Modified";
    case 400: return "Bad Request";
    case 404: return "Not Found";
    case 500: return "Internal Server Error";
    default:  return "OK";
    }
}

static void send_full(int fd, int status, const char *ctype, const char *body, size_t len,
                      const char *cache_ctl, const char *extra)
{
    akd_buf_t b;
    akd_buf_init(&b);
    akd_buf_appendf(&b,
        "HTTP/1.1 %d %s\r\n"
        "Content-Type: %s\r\n"
        "Content-Length: %zu\r\n"
        "Access-Control-Allow-Origin: *\r\n"
        "Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n"
        "Access-Control-Allow-Headers: Content-Type\r\n"
        "Cache-Control: %s\r\n"
        "%s"
        "Connection: %s\r\n\r\n",
        status, status_text(status), ctype, len,
        cache_ctl ? cache_ctl : "no-store",
        extra ? extra : "",
        tl_keep_alive ? "keep-alive" : "close");
    if (b.buf) {
        send_all(fd, b.buf, b.len);
    }
    akd_buf_free(&b);
    if (body && len) {
        send_all(fd, body, len);
    }
}

static void send_response(int fd, int status, const char *ctype,
                          const char *body, size_t len)
{
    send_full(fd, status, ctype, body, len, "no-store", NULL);
}

static void reply_json(int fd, json_object *obj)
{
    const char *text = json_object_to_json_string_ext(obj, JSON_C_TO_STRING_PLAIN);
    send_response(fd, 200, "application/json; charset=utf-8", text, strlen(text));
    json_object_put(obj);
}

static void api_ok(int fd, json_object *data, const char *msg)
{
    json_object *root = json_object_new_object();
    json_object_object_add(root, "ok", json_object_new_boolean(1));
    json_object_object_add(root, "message", json_object_new_string(msg ? msg : "ok"));
    json_object_object_add(root, "data", data ? data : json_object_new_object());
    reply_json(fd, root);
}

static void api_fail(int fd, const char *msg)
{
    json_object *root = json_object_new_object();
    json_object_object_add(root, "ok", json_object_new_boolean(0));
    json_object_object_add(root, "message", json_object_new_string(msg ? msg : "操作失败"));
    json_object_object_add(root, "data", json_object_new_object());
    reply_json(fd, root);
}

static void api_bad(int fd, const char *msg)
{
    json_object *root = json_object_new_object();
    json_object_object_add(root, "ok", json_object_new_boolean(0));
    json_object_object_add(root, "message", json_object_new_string(msg));
    const char *text = json_object_to_json_string_ext(root, JSON_C_TO_STRING_PLAIN);
    send_response(fd, 400, "application/json; charset=utf-8", text, strlen(text));
    json_object_put(root);
}

/* ------------------------------------------------------------------ 请求读取 */

static int read_request(int fd, http_req_t *r)
{
    memset(r, 0, sizeof(*r));

    akd_buf_t b;
    akd_buf_init(&b);
    char tmp[4096];
    char *head_end = NULL;

    while (!head_end && b.len < MAX_HEADER) {
        ssize_t n = recv(fd, tmp, sizeof(tmp), 0);
        if (n <= 0) {
            akd_buf_free(&b);
            return -1;
        }
        akd_buf_append(&b, tmp, (size_t)n);
        if (b.buf) {
            head_end = strstr(b.buf, "\r\n\r\n");
        }
    }
    if (!head_end || !b.buf) {
        akd_buf_free(&b);
        return -1;
    }

    size_t head_len = (size_t)(head_end - b.buf) + 4;

    char line[AKD_URL * 2];
    const char *eol = strstr(b.buf, "\r\n");
    size_t line_len = eol ? (size_t)(eol - b.buf) : 0;
    if (line_len == 0 || line_len >= sizeof(line)) {
        akd_buf_free(&b);
        return -1;
    }
    memcpy(line, b.buf, line_len);
    line[line_len] = '\0';

    char target[AKD_URL];
    char ver[16] = {0};
    int fields = sscanf(line, "%7s %511s %15s", r->method, target, ver);
    if (fields < 2) {
        akd_buf_free(&b);
        return -1;
    }
    r->http11 = (fields >= 3 && strcmp(ver, "HTTP/1.1") == 0);

    char *qmark = strchr(target, '?');
    if (qmark) {
        *qmark = '\0';
        snprintf(r->query, sizeof(r->query), "%s", qmark + 1);
    }
    snprintf(r->path, sizeof(r->path), "%s", target);

    long cl = header_number(b.buf, "content-length");
    header_string(b.buf, "if-none-match", r->inm, sizeof(r->inm));
    header_string(b.buf, "accept-encoding", r->ae, sizeof(r->ae));
    size_t need = cl > 0 ? (size_t)cl : 0;
    if (need > MAX_BODY) {
        need = MAX_BODY;
    }
    size_t have = b.len > head_len ? b.len - head_len : 0;
    if (have > need) {
        have = need;
    }
    r->body = malloc(need + 1);
    if (!r->body) {
        akd_buf_free(&b);
        return -1;
    }
    if (have) {
        memcpy(r->body, b.buf + head_len, have);
    }
    while (have < need) {
        ssize_t n = recv(fd, r->body + have, need - have, 0);
        if (n <= 0) {
            break;
        }
        have += (size_t)n;
    }
    r->body_len = have;
    r->body[have] = '\0';

    akd_buf_free(&b);
    return 0;
}

/* ------------------------------------------------------------------ 状态 */

static json_object *config_json(akd_ctx_t *ctx)
{
    json_object *o = json_object_new_object();
    json_object_object_add(o, "listen_port", json_object_new_int(ctx->cfg.listen_port));
    json_object_object_add(o, "socks_port", json_object_new_int(ctx->cfg.socks_port));
    json_object_object_add(o, "enable_socks", json_object_new_boolean(ctx->cfg.enable_socks));
    json_object_object_add(o, "debug", json_object_new_boolean(ctx->cfg.debug));
    json_object_object_add(o, "client_type", json_object_new_string(ctx->cfg.client_type));
    json_object_object_add(o, "client_version", json_object_new_string(ctx->cfg.client_version));
    json_object_object_add(o, "channel_number", json_object_new_string(ctx->cfg.channel_number));
    json_object_object_add(o, "vid_hash", json_object_new_string(ctx->cfg.vid_hash));
    json_object_object_add(o, "brand", json_object_new_string(ctx->cfg.brand));
    json_object_object_add(o, "net_bar_id", json_object_new_string(ctx->cfg.net_bar_id));
    json_object_object_add(o, "app_flag", json_object_new_string(ctx->cfg.app_flag));
    json_object_object_add(o, "bits_mode", json_object_new_string(ctx->cfg.bits_mode));
    json_object_object_add(o, "customer_header", json_object_new_string(ctx->cfg.customer_header));
    json_object_object_add(o, "enable_split", json_object_new_boolean(ctx->cfg.enable_split));
    json_object_object_add(o, "enable_dns", json_object_new_boolean(ctx->cfg.enable_dns));
    json_object_object_add(o, "lan_iface", json_object_new_string(ctx->cfg.lan_iface));
    json_object_object_add(o, "dns_set_name", json_object_new_string(ctx->cfg.dns_set_name));
    json_object_object_add(o, "dns_port", json_object_new_int(ctx->cfg.dns_port));
    json_object_object_add(o, "dns_domains", json_object_new_string(ctx->cfg.dns_domains));

    json_object *urls = json_object_new_object();
    json_object_object_add(urls, "login_send", json_object_new_string(ctx->cfg.url_login_send));
    json_object_object_add(urls, "login_phone", json_object_new_string(ctx->cfg.url_login_phone));
    json_object_object_add(urls, "pc_login", json_object_new_string(ctx->cfg.url_pc_login));
    json_object_object_add(urls, "qr_ticket", json_object_new_string(ctx->cfg.url_qr_ticket));
    json_object_object_add(urls, "qr_poll", json_object_new_string(ctx->cfg.url_qr_poll));
    json_object_object_add(urls, "account_flush", json_object_new_string(ctx->cfg.url_account_flush));
    json_object_object_add(urls, "account_heartbeat", json_object_new_string(ctx->cfg.url_account_heartbeat));
    json_object_object_add(urls, "account_vip_time", json_object_new_string(ctx->cfg.url_account_vip_time));
    json_object_object_add(urls, "game_list", json_object_new_string(ctx->cfg.url_game_list));
    json_object_object_add(urls, "game_my", json_object_new_string(ctx->cfg.url_game_my));
    json_object_object_add(urls, "game_default", json_object_new_string(ctx->cfg.url_game_default));
    json_object_object_add(urls, "game_config", json_object_new_string(ctx->cfg.url_game_config));
    json_object_object_add(urls, "game_detail", json_object_new_string(ctx->cfg.url_game_detail));
    json_object_object_add(urls, "nodes", json_object_new_string(ctx->cfg.url_nodes));
    json_object_object_add(urls, "nodes_alt", json_object_new_string(ctx->cfg.url_nodes_alt));
    json_object_object_add(urls, "verify", json_object_new_string(ctx->cfg.url_verify));
    json_object_object_add(urls, "report_start", json_object_new_string(ctx->cfg.url_report_start));
    json_object_object_add(urls, "report_data", json_object_new_string(ctx->cfg.url_report_data));
    json_object_object_add(urls, "report_stop", json_object_new_string(ctx->cfg.url_report_stop));
    json_object_object_add(o, "urls", urls);
    return o;
}

static json_object *device_to_json(const akd_device_t *d)
{
    json_object *o = json_object_new_object();
    json_object_object_add(o, "key", json_object_new_string(d->key));
    json_object_object_add(o, "ip", json_object_new_string(d->ip));
    json_object_object_add(o, "mac", json_object_new_string(d->mac));
    json_object_object_add(o, "vendor", json_object_new_string(d->vendor));
    json_object_object_add(o, "guess", json_object_new_string(d->guess));
    json_object_object_add(o, "kind", json_object_new_string(d->kind));
    json_object_object_add(o, "name", json_object_new_string(d->name));
    json_object_object_add(o, "manual", json_object_new_boolean(d->manual));
    json_object_object_add(o, "hostname", json_object_new_string(d->hostname));
    /* 已学习域名：DNS 邻域外推目前写 nftset，不逐设备回传；前端按空数组处理 */
    json_object_object_add(o, "domains", json_object_new_array());
    return o;
}

/* /api/devices 与 /api/devices/mark 共用：设备列表 + 可选类型下拉 */
static json_object *devices_payload(akd_ctx_t *ctx)
{
    akd_device_list_t list = akd_dev_list(ctx);
    json_object *data = json_object_new_object();
    json_object *arr = json_object_new_array();
    for (int i = 0; i < list.count; i++) {
        json_object_array_add(arr, device_to_json(&list.items[i]));
    }
    akd_dev_list_free(&list);
    json_object_object_add(data, "devices", arr);

    json_object *kinds = json_object_new_array();
    const char *const *ks = akd_dev_kinds();
    for (int i = 0; ks && ks[i]; i++) {
        json_object_array_add(kinds, json_object_new_string(ks[i]));
    }
    json_object_object_add(data, "kinds", kinds);
    return data;
}

/* 账号掩码：本 API 监听 0.0.0.0:8080，局域网可达，完整手机号属于敏感信息，
 * 绝不能原样返回。手机号保留前 3 后 4，其他账号保留前 2 后 2；已掩码的原样返回。 */
static const char *mask_account(const char *in, char *out, size_t out_size)
{
    if (!in || !*in) {
        return "";
    }
    if (strchr(in, '*')) {
        return in; /* 服务端 nick 通常已是 139****5974 */
    }
    size_t n = strlen(in);
    if (n == 11 && in[0] == '1') {
        snprintf(out, out_size, "%.3s****%.4s", in, in + 7);
    } else if (n > 6) {
        snprintf(out, out_size, "%.2s****%.2s", in, in + n - 2);
    } else {
        snprintf(out, out_size, "%s", in);
    }
    return out;
}

static json_object *build_status(akd_ctx_t *ctx)
{
    /* 账户身份取原子快照：写接口不再和读接口共用同一把大锁，
       直接读 ctx->acct 会撞上正在登录/刷新会话的线程。 */
    akd_account_t acct_s;
    akd_acct_snapshot(ctx, &acct_s);

    json_object *root = json_object_new_object();
    json_object_object_add(root, "version", json_object_new_string(AKD_VERSION));
    json_object_object_add(root, "guid", json_object_new_string(ctx->guid));
    json_object_object_add(root, "machine_id", json_object_new_string(ctx->machine_id));
    json_object_object_add(root, "logged_in", json_object_new_boolean(acct_s.logged_in));

    /* 会话校验三态（前端 checkSession 依赖）：登录但心跳未检测时 valid=null */
    json_object_object_add(root, "session", akd_session_json(ctx));

    json_object *acct = json_object_new_object();
    /* API 监听 0.0.0.0，局域网可达：账号一律掩码后返回，杜绝完整手机号泄露 */
    char masked_account[64] = {0};
    json_object_object_add(acct, "account",
        json_object_new_string(mask_account(acct_s.account, masked_account, sizeof(masked_account))));
    json_object_object_add(acct, "nick", json_object_new_string(acct_s.nick));
    json_object_object_add(acct, "uid", json_object_new_string(acct_s.uid));
    json_object_object_add(acct, "vip_expire", json_object_new_string(acct_s.vip_expire));
    json_object_object_add(acct, "left_minute", json_object_new_int64(acct_s.left_minute));
    json_object_object_add(acct, "total_minute", json_object_new_int64(acct_s.total_minute));
    json_object_object_add(acct, "user_type", json_object_new_int(acct_s.user_type));
    json_object_object_add(acct, "timing", json_object_new_boolean(acct_s.timing));
    json_object_object_add(root, "account", acct);

    json_object *accel = json_object_new_object();
    akd_accel_status(ctx, accel);
    json_object_object_add(root, "accel", accel);

    /* DNS 判区对齐 + 分流数据面摘要（前端设备页/链路图按这些字段渲染） */
    json_object *dns = json_object_new_object();
    akd_dns_status(ctx, dns);
    json_object_object_add(root, "dns", dns);
    json_object *split = json_object_new_object();
    akd_split_status(ctx, split);
    json_object_object_add(root, "split", split);

    json_object *cfg = json_object_new_object();
    json_object_object_add(cfg, "listen_port", json_object_new_int(ctx->cfg.listen_port));
    json_object_object_add(cfg, "socks_port", json_object_new_int(ctx->cfg.socks_port));
    json_object_object_add(cfg, "enable_socks", json_object_new_boolean(ctx->cfg.enable_socks));
    json_object_object_add(root, "config", cfg);

    return root;
}

/* ------------------------------------------------------------------ API 分发 */

/*
 * 哪些请求需要独占（会改状态的）：
 *   登录族、账户族、加速启停、配置写入。
 *
 * 只读接口（status / config GET / game/* / node/* / latency / learn / devices / log /
 * avatar / gamepic）一律不进这把锁 —— 它们要么查缓存，要么把上游响应落各自的缓存，
 * 互不影响。以前一把大锁把「1s 的游戏库冷启动」和「15s 一次的状态轮询」串在一起，
 * 路由器上并发几个请求就全排在队里，看起来就像"卡死"。
 *
 * 注意：写操作内部读取共享状态时用 akd_acct_snapshot() / ctx->lock，不能反过来
 * 依赖这把锁——保持「只串行化写」这一条规矩，就不会再出现锁环。
 */
static bool needs_write_lock(const char *method, const char *path)
{
    /* 扫码轮询虽然是 GET，但轮询成功会写入登录态，仍按写接口处理 */
    if (strcmp(path, "/api/login/qr/poll") == 0) {
        return true;
    }
    if (strcmp(method, "GET") == 0) {
        return false;
    }
    static const char *const write_paths[] = {
        "/api/login/code",
        "/api/login/phone",
        "/api/login/token",
        "/api/login/qr/start",
        "/api/login/qr/poll",
        "/api/logout",
        "/api/account/refresh",
        "/api/account/check",
        "/api/account/timing",
        "/api/accel/start",
        "/api/accel/stop",
        "/api/accel/device",
        "/api/devices/mark",
        "/api/learn",
        "/api/config",
        NULL,
    };
    for (int i = 0; write_paths[i]; i++) {
        if (strcmp(path, write_paths[i]) == 0) {
            return true;
        }
    }
    return false;
}

static void handle_api(akd_ctx_t *ctx, int fd, const http_req_t *r)
{
    char msg[AKD_STR] = {0};
    bool is_get = strcmp(r->method, "GET") == 0;
    bool is_post = strcmp(r->method, "POST") == 0;

    /* status / config 连读锁都不用（config 只在写配置时变，运行期只读） */
    if (is_get && strcmp(r->path, "/api/status") == 0) {
        api_ok(fd, build_status(ctx), "ok");
        return;
    }
    if (is_get && strcmp(r->path, "/api/config") == 0) {
        api_ok(fd, config_json(ctx), "ok");
        return;
    }

    bool locked = needs_write_lock(r->method, r->path);
    if (locked) {
        pthread_mutex_lock(&g_api_lock);
    }

    if (is_post && strcmp(r->path, "/api/login/code") == 0) {
        json_object *j = body_json(r);
        char phone[64] = {0};
        char randstr[AKD_STR] = {0};
        char ticket[AKD_STR] = {0};
        akd_json_str(j, "phone", phone, sizeof(phone));
        akd_json_str(j, "randstr", randstr, sizeof(randstr));
        akd_json_str(j, "ticket", ticket, sizeof(ticket));
        json_object_put(j);
        if (!phone[0]) {
            api_fail(fd, "请输入手机号");
        } else if (akd_auth_send_code(ctx, phone, randstr, ticket, msg, sizeof(msg)) == 0) {
            api_ok(fd, NULL, msg);
        } else {
            api_fail(fd, msg);
        }

    } else if (is_post && strcmp(r->path, "/api/login/phone") == 0) {
        json_object *j = body_json(r);
        char phone[64] = {0};
        char code[32] = {0};
        akd_json_str(j, "phone", phone, sizeof(phone));
        akd_json_str(j, "code", code, sizeof(code));
        json_object_put(j);
        if (!phone[0] || !code[0]) {
            api_fail(fd, "请输入手机号和验证码");
        } else if (akd_auth_login_phone(ctx, phone, code, msg, sizeof(msg)) == 0) {
            api_ok(fd, build_status(ctx), msg);
        } else {
            api_fail(fd, msg);
        }

    } else if (is_post && strcmp(r->path, "/api/login/token") == 0) {
        json_object *j = body_json(r);
        char account[64] = {0};
        char token[AKD_STR] = {0};
        akd_json_str(j, "account", account, sizeof(account));
        akd_json_str(j, "token", token, sizeof(token));
        if (!account[0]) {
            akd_json_str(j, "user_account", account, sizeof(account));
        }
        if (!token[0]) {
            akd_json_str(j, "login_token", token, sizeof(token));
        }
        json_object_put(j);
        if (!account[0] || !token[0]) {
            api_fail(fd, "请输入账号和 token");
        } else if (akd_auth_login_token(ctx, account, token, msg, sizeof(msg)) == 0) {
            api_ok(fd, build_status(ctx), msg);
        } else {
            api_fail(fd, msg);
        }

    } else if (is_post && strcmp(r->path, "/api/login/qr/start") == 0) {
        char ticket[AKD_STR] = {0};
        if (akd_auth_qr_start(ctx, ticket, sizeof(ticket), msg, sizeof(msg)) == 0) {
            json_object *data = json_object_new_object();
            json_object_object_add(data, "ticket", json_object_new_string(ticket));
            api_ok(fd, data, msg);
        } else {
            api_fail(fd, msg);
        }

    } else if ((is_get || is_post) && strcmp(r->path, "/api/login/qr/poll") == 0) {
        char ticket[AKD_STR] = {0};
        query_get(r->query, "ticket", ticket, sizeof(ticket));
        if (!ticket[0]) {
            json_object *j = body_json(r);
            akd_json_str(j, "ticket", ticket, sizeof(ticket));
            json_object_put(j);
        }
        if (!ticket[0]) {
            api_fail(fd, "缺少 ticket");
        } else {
            char state[32] = {0};
            int rc = akd_auth_qr_poll(ctx, ticket, state, sizeof(state), msg, sizeof(msg));
            if (rc == 0 || strcmp(state, "expired") == 0) {
                json_object *data = json_object_new_object();
                json_object_object_add(data, "state", json_object_new_string(state));
                json_object_object_add(data, "logged_in", json_object_new_boolean(ctx->acct.logged_in));
                if (ctx->acct.logged_in) {
                    json_object_object_add(data, "status", build_status(ctx));
                }
                api_ok(fd, data, msg);
            } else {
                api_fail(fd, msg);
            }
        }

    } else if (is_post && strcmp(r->path, "/api/logout") == 0) {
        akd_auth_logout(ctx);
        api_ok(fd, build_status(ctx), "已退出登录");

    } else if (is_post && strcmp(r->path, "/api/account/check") == 0) {
        /* 主动会话校验（官方 heartbeat 等价）：成功→session.valid=true；
         * 失败根据错误分类给出 kicked/invalid，响应始终带 session 三态对象，
         * 前端 checkSession 才能区分"被踢"与"网络抖动"。 */
        char cmsg[AKD_STR] = {0};
        int rc = akd_session_check(ctx, cmsg, sizeof(cmsg));
        json_object *data = build_status(ctx);
        if (rc == 0) {
            api_ok(fd, data, cmsg);
        } else {
            json_object *root = json_object_new_object();
            json_object_object_add(root, "ok", json_object_new_boolean(0));
            json_object_object_add(root, "message", json_object_new_string(cmsg));
            json_object_object_add(root, "data", data);
            reply_json(fd, root);
        }

    } else if (is_post && strcmp(r->path, "/api/account/refresh") == 0) {
        if (akd_auth_refresh(ctx, msg, sizeof(msg)) == 0) {
            api_ok(fd, build_status(ctx), msg);
        } else {
            api_fail(fd, msg);
        }

    } else if (is_post && strcmp(r->path, "/api/account/timing") == 0) {
        /* 14:00-24:00 手动恢复/暂停时长消耗，走 vip_time 接口；失败不改本地标志。
         * body 可用 status(0/1/2) 显式指定，或沿用 timing(true=恢复/false=暂停) */
        json_object *j = body_json(r);
        if (!j) {
            api_fail(fd, "请求体不是合法 JSON");
        } else {
            json_object *sv = NULL;
            int status;
            if (json_object_object_get_ex(j, "status", &sv) && sv &&
                json_object_is_type(sv, json_type_int)) {
                status = (int)json_object_get_int(sv);
            } else {
                status = akd_json_long(j, "timing", 0) != 0 ? AKD_TIMING_RESUME
                                                             : AKD_TIMING_PAUSE;
            }
            json_object_put(j);
            if (akd_auth_timing(ctx, status, msg, sizeof(msg)) == 0) {
                api_ok(fd, build_status(ctx), msg);
            } else {
                api_fail(fd, msg);
            }
        }

    } else if (strcmp(r->path, "/api/game/list") == 0 && (is_get || is_post)) {
        char keyword[128] = {0};
        char page_buf[16] = {0};
        char refresh_buf[8] = {0};
        if (is_get) {
            query_get(r->query, "keyword", keyword, sizeof(keyword));
            query_get(r->query, "page", page_buf, sizeof(page_buf));
            query_get(r->query, "refresh", refresh_buf, sizeof(refresh_buf));
        } else {
            json_object *j = body_json(r);
            akd_json_str(j, "keyword", keyword, sizeof(keyword));
            if (!keyword[0]) {
                akd_json_str(j, "keywords", keyword, sizeof(keyword));
            }
            json_object_put(j);
        }
        int page = page_buf[0] ? atoi(page_buf) : 1;
        bool refresh = refresh_buf[0] && strcmp(refresh_buf, "0") != 0;
        json_object *data = NULL;
        if (akd_game_list(ctx, keyword, page, refresh, &data, msg, sizeof(msg)) == 0) {
            api_ok(fd, data, msg);
        } else {
            api_fail(fd, msg);
        }

    } else if (is_get && strcmp(r->path, "/api/game/my") == 0) {
        /* 我的游戏：list 全量只有 465 个公共游戏，猛兽派对(305)、橡胶强盗(2291)
         * 这类只在这里；前端与 /api/game/list 合并后的"我的游戏"分类共用同一份缓存。 */
        char refresh_buf[16] = {0};
        query_get(r->query, "refresh", refresh_buf, sizeof(refresh_buf));
        bool refresh = refresh_buf[0] && strcmp(refresh_buf, "0") != 0;
        json_object *data = NULL;
        if (akd_game_my(ctx, refresh, &data, msg, sizeof(msg)) == 0) {
            api_ok(fd, data, msg);
        } else {
            api_fail(fd, msg);
        }

    } else if (is_get && strcmp(r->path, "/api/game/servers") == 0) {
        char id_buf[32] = {0};
        query_get(r->query, "game_id", id_buf, sizeof(id_buf));
        int game_id = atoi(id_buf);
        if (game_id <= 0) {
            api_fail(fd, "缺少 game_id");
        } else {
            json_object *data = NULL;
            if (akd_game_servers(ctx, game_id, &data, msg, sizeof(msg)) == 0) {
                api_ok(fd, data, msg);
            } else {
                api_fail(fd, msg);
            }
        }

    } else if (is_get && strcmp(r->path, "/api/node/list") == 0) {
        char g[32] = {0}, a[32] = {0}, e[16] = {0};
        query_get(r->query, "game_id", g, sizeof(g));
        query_get(r->query, "area_id", a, sizeof(a));
        query_get(r->query, "exip", e, sizeof(e));
        int game_id = atoi(g);
        int area_id = atoi(a);
        int exip = e[0] ? atoi(e) : 0;
        if (game_id <= 0) {
            api_fail(fd, "缺少 game_id");
        } else {
            json_object *data = NULL;
            if (akd_node_list(ctx, game_id, area_id, exip, &data, msg, sizeof(msg)) == 0) {
                api_ok(fd, data, msg);
            } else {
                api_fail(fd, msg);
            }
        }

    } else if (is_post && strcmp(r->path, "/api/node/ping") == 0) {
        /* 节点延迟探测：{nodes:[{id,ip,port}]} → [{id,delay}]，delay=-1 表示不可达。
         * 只读无副作用，不进写锁。 */
        json_object *j = body_json(r);
        json_object *res = akd_node_ping(ctx, j);
        if (j) json_object_put(j);
        api_ok(fd, res, "ok");

    } else if (is_post && strcmp(r->path, "/api/accel/start") == 0) {
        json_object *j = body_json(r);
        if (!j) {
            api_fail(fd, "请求体不是合法 JSON");
        } else {
            json_object *out = NULL;
            if (akd_accel_start(ctx, j, &out, msg, sizeof(msg)) == 0) {
                api_ok(fd, out, msg);
            } else {
                api_fail(fd, msg);
            }
            json_object_put(j);
        }

    } else if (is_post && strcmp(r->path, "/api/accel/stop") == 0) {
        if (akd_accel_stop(ctx, msg, sizeof(msg)) == 0) {
            api_ok(fd, build_status(ctx), msg);
        } else {
            api_fail(fd, msg);
        }

    } else if (is_get && strcmp(r->path, "/api/accel/latency") == 0) {
        /* 链路质量快照：前端加速页每 2s 轮询。delay 为真实 TCP 握手耗时，
         * 无独立实测手段的 remote/loss 保持 -1（前端显示 "—"），不编数。 */
        api_ok(fd, akd_latency_snapshot(ctx), "ok");

    } else if (is_post && strcmp(r->path, "/api/config") == 0) {
        json_object *j = body_json(r);
        if (!j) {
            api_fail(fd, "请求体不是合法 JSON");
        } else {
            char path[AKD_URL];
            snprintf(path, sizeof(path), "%s/akd.json", ctx->cfg.data_dir);
            const char *text = json_object_to_json_string_ext(j, JSON_C_TO_STRING_PRETTY);
            if (akd_write_file(path, text, strlen(text)) != 0) {
                api_fail(fd, "配置写入失败");
            } else {
                akd_config_load(ctx, path);
                akd_config_save(ctx, path);
                api_ok(fd, config_json(ctx), "配置已保存，端口变更需重启 akd");
            }
            json_object_put(j);
        }

    } else if (is_get && strcmp(r->path, "/api/devices") == 0) {
        api_ok(fd, devices_payload(ctx), "ok");

    } else if (is_post && strcmp(r->path, "/api/devices/mark") == 0) {
        json_object *j = body_json(r);
        if (!j) {
            api_fail(fd, "请求体不是合法 JSON");
        } else {
            char key[64] = {0}, name[96] = {0}, kind[32] = {0};
            akd_json_str(j, "key", key, sizeof(key));
            akd_json_str(j, "name", name, sizeof(name));
            akd_json_str(j, "kind", kind, sizeof(kind));
            json_object_put(j);
            char dmsg[AKD_STR] = {0};
            if (akd_dev_mark(ctx, key, name, kind, dmsg, sizeof(dmsg)) == 0) {
                api_ok(fd, devices_payload(ctx), dmsg);
            } else {
                api_fail(fd, dmsg);
            }
        }

    } else if (is_post && strcmp(r->path, "/api/accel/device") == 0) {
        /* 加速中切换目标设备：重绑并按新设备重新下发引流（旧规则由 apply 内先删表覆盖） */
        json_object *j = body_json(r);
        if (!j) {
            api_fail(fd, "请求体不是合法 JSON");
        } else {
            char key[64] = {0}, ip[64] = {0}, mac[32] = {0};
            char name[96] = {0}, kind[32] = {0};
            akd_json_str(j, "device_key", key, sizeof(key));
            akd_json_str(j, "device_ip", ip, sizeof(ip));
            akd_json_str(j, "device_mac", mac, sizeof(mac));
            akd_json_str(j, "device_name", name, sizeof(name));
            akd_json_str(j, "device_kind", kind, sizeof(kind));
            json_object_put(j);
            if (!key[0] && !ip[0]) {
                api_fail(fd, "缺少设备信息");
            } else {
                akd_device_t *dev = akd_dev_find(ctx, key[0] ? key : ip);
                if (dev) {
                    if (dev->ip[0]) snprintf(ip, sizeof(ip), "%s", dev->ip);
                    if (dev->mac[0]) snprintf(mac, sizeof(mac), "%s", dev->mac);
                    if (!name[0] && dev->name[0]) snprintf(name, sizeof(name), "%s", dev->name);
                    if (!kind[0] && dev->kind[0]) snprintf(kind, sizeof(kind), "%s", dev->kind);
                    free(dev);
                }
                char node_ip[96] = {0};
                bool running;
                pthread_mutex_lock(&ctx->lock);
                snprintf(ctx->accel.device_key, sizeof(ctx->accel.device_key), "%s", key);
                snprintf(ctx->accel.device_ip, sizeof(ctx->accel.device_ip), "%s", ip);
                snprintf(ctx->accel.device_mac, sizeof(ctx->accel.device_mac), "%s", mac);
                snprintf(ctx->accel.device_name, sizeof(ctx->accel.device_name), "%s", name);
                snprintf(ctx->accel.device_kind, sizeof(ctx->accel.device_kind), "%s", kind);
                snprintf(node_ip, sizeof(node_ip), "%s", ctx->accel.node_ip);
                running = ctx->accel.running;
                pthread_mutex_unlock(&ctx->lock);

                if (running && node_ip[0]) {
                    char fm[32] = {0}, fp[32] = {0}, fnote[AKD_STR] = {0};
                    akd_split_apply(ctx, ip, node_ip, fm, sizeof(fm), fp, sizeof(fp),
                                    fnote, sizeof(fnote));
                    pthread_mutex_lock(&ctx->lock);
                    snprintf(ctx->accel.forward_mode, sizeof(ctx->accel.forward_mode), "%s", fm);
                    snprintf(ctx->accel.forward_plane, sizeof(ctx->accel.forward_plane), "%s", fp);
                    snprintf(ctx->accel.forward_note, sizeof(ctx->accel.forward_note), "%s", fnote);
                    pthread_mutex_unlock(&ctx->lock);
                }
                api_ok(fd, build_status(ctx), running ? "已切换加速设备" : "已选择设备");
            }
        }

    } else if (is_get && strcmp(r->path, "/api/dns") == 0) {
        json_object *data = json_object_new_object();
        akd_dns_status(ctx, data);
        api_ok(fd, data, "ok");

    } else if (is_get && strcmp(r->path, "/api/split") == 0) {
        json_object *data = json_object_new_object();
        akd_split_status(ctx, data);
        api_ok(fd, data, "ok");

    } else if (is_get && strcmp(r->path, "/api/diag") == 0) {
        /* 只读诊断证据：数据面/引流/判区/流量；不修改任何配置 */
        api_ok(fd, akd_diag_collect(ctx), "ok");

    } else if (is_get && strcmp(r->path, "/api/learn") == 0) {
        json_object *data = json_object_new_object();
        akd_dns_status(ctx, data);
        api_ok(fd, data, "ok");

    } else if (is_post && strcmp(r->path, "/api/learn") == 0) {
        /* 域名解析结果上报（邻域外推的输入）。host + ips(逗号分隔) */
        json_object *j = body_json(r);
        if (!j) {
            api_fail(fd, "请求体不是合法 JSON");
        } else {
            char host[128] = {0}, ips[AKD_URL] = {0};
            akd_json_str(j, "host", host, sizeof(host));
            akd_json_str(j, "ips", ips, sizeof(ips));
            if (!ips[0]) akd_json_str(j, "domains", ips, sizeof(ips));
            json_object_put(j);
            if (!host[0] || !ips[0]) {
                api_fail(fd, "需要 host 与 ips");
            } else {
                int gained = akd_dns_learn(ctx, host, ips);
                json_object *data = json_object_new_object();
                akd_dns_status(ctx, data);
                json_object_object_add(data, "gained", json_object_new_int(gained));
                api_ok(fd, data, "已学习");
            }
        }

    } else {
        api_bad(fd, "未知接口");
    }

    if (locked) {
        pthread_mutex_unlock(&g_api_lock);
    }
}

/* ------------------------------------------------------------------ 静态文件 */

static const char *content_type(const char *path)
{
    const char *dot = strrchr(path, '.');
    if (!dot) {
        return "application/octet-stream";
    }
    if (strcmp(dot, ".html") == 0) return "text/html; charset=utf-8";
    if (strcmp(dot, ".js") == 0)   return "application/javascript; charset=utf-8";
    if (strcmp(dot, ".css") == 0)  return "text/css; charset=utf-8";
    if (strcmp(dot, ".json") == 0) return "application/json; charset=utf-8";
    if (strcmp(dot, ".svg") == 0)  return "image/svg+xml";
    if (strcmp(dot, ".png") == 0)  return "image/png";
    if (strcmp(dot, ".ico") == 0)  return "image/x-icon";
    return "application/octet-stream";
}

/* ------------------------------------------------------------ 静态资源缓存
 * index.html + style.css + app.js 约 160KB，全在 flash 上。每次请求都
 * fopen/malloc/fread 一遍，在 ARM 上是几百毫秒的常量开销；这里首次读入后
 * 常驻内存（总量上限 2MB、单文件 512KB），用 mtime+size 做 ETag，
 * 文件被替换即视为未命中；命中 If-None-Match 时直接 304 不回正文。
 * assets 里的 png 不进这个缓存，交给内核 page cache 更省内存。
 */
#define STATIC_SLOTS     64
#define STATIC_ITEM_MAX  (512 * 1024)
#define STATIC_TOTAL_MAX (2 * 1024 * 1024)

typedef struct {
    char *path;
    char *data;
    size_t len;
    off_t size;
    time_t mtime;
} static_item_t;

static static_item_t g_static[STATIC_SLOTS];
static size_t g_static_total;
static pthread_mutex_t g_static_lock = PTHREAD_MUTEX_INITIALIZER;

/* 命中项永不释放，因此指针可以带锁外使用 */
static static_item_t *static_cached(const char *path, const struct stat *st)
{
    for (int i = 0; i < STATIC_SLOTS; i++) {
        if (!g_static[i].path) {
            continue;
        }
        if (strcmp(g_static[i].path, path) == 0) {
            if (g_static[i].mtime == st->st_mtime && g_static[i].size == st->st_size) {
                return &g_static[i];
            }
            return NULL; /* 文件已变化，本次走磁盘，不覆盖在用的旧块 */
        }
    }
    return NULL;
}

static void static_remember(const char *path, const struct stat *st,
                            const char *data, size_t len)
{
    if (len == 0 || len > STATIC_ITEM_MAX) {
        return;
    }
    pthread_mutex_lock(&g_static_lock);
    int slot = -1;
    for (int i = 0; i < STATIC_SLOTS; i++) {
        if (g_static[i].path) {
            if (strcmp(g_static[i].path, path) == 0) {
                slot = -2; /* 已有旧版本，不再重复占用 */
                break;
            }
        } else if (slot < 0) {
            slot = i;
        }
    }
    if (slot < 0 || g_static_total + len > STATIC_TOTAL_MAX) {
        pthread_mutex_unlock(&g_static_lock);
        return;
    }
    char *copy = malloc(len);
    char *key = strdup(path);
    if (copy && key) {
        memcpy(copy, data, len);
        g_static[slot].path = key;
        g_static[slot].data = copy;
        g_static[slot].len = len;
        g_static[slot].size = st->st_size;
        g_static[slot].mtime = st->st_mtime;
        g_static_total += len;
    } else {
        free(copy);
        free(key);
    }
    pthread_mutex_unlock(&g_static_lock);
}

/* 文本类资源才有压缩与常驻内存的价值：
 * html/js/css/json/svg 一共约 160KB，而 assets 里的 png 交给内核 page cache
 * 就够了，再在用户态复制一份只是白占内存。 */
static bool is_text_asset(const char *path)
{
    const char *dot = strrchr(path, '.');
    if (!dot) {
        return false;
    }
    return strcmp(dot, ".html") == 0 || strcmp(dot, ".js") == 0 ||
           strcmp(dot, ".css") == 0 || strcmp(dot, ".json") == 0 ||
           strcmp(dot, ".svg") == 0;
}

/* 图片体积大、几乎不变，可以长缓存；html/js/css 升级包就会变，
 * 用 no-cache（每次都带 ETag 校验），命中 304 时只有几百字节。 */
static const char *static_cache_ctl(const char *path)
{
    return is_text_asset(path) ? "no-cache" : "public, max-age=604800";
}

static void handle_static(akd_ctx_t *ctx, int fd, const http_req_t *r)
{
    if (strstr(r->path, "..")) {
        send_response(fd, 404, "text/plain; charset=utf-8", "Not Found", 9);
        return;
    }

    const char *rel = strcmp(r->path, "/") == 0 ? "/index.html" : r->path;
    char file[AKD_URL * 2];
    snprintf(file, sizeof(file), "%s%s", ctx->cfg.web_dir, rel);

    struct stat st;
    if (stat(file, &st) != 0 || !S_ISREG(st.st_mode)) {
        send_response(fd, 404, "text/plain; charset=utf-8", "Not Found", 9);
        return;
    }

    /* 构建期已经把 html/js/css/json 压成 .gz，客户端支持就直接发压缩体；
     * 文本资源 164KB → 约 40KB，且压缩成本在构建机而不是路由器。 */
    const char *served = file;
    bool gz = false;
    bool compressible = is_text_asset(file);
    char gzfile[AKD_URL * 2 + 4];
    snprintf(gzfile, sizeof(gzfile), "%s.gz", file);
    if (compressible && r->ae[0] && strstr(r->ae, "gzip")) {
        struct stat gst;
        if (stat(gzfile, &gst) == 0 && S_ISREG(gst.st_mode) && gst.st_size > 0) {
            served = gzfile;
            st = gst;
            gz = true;
        }
    }

    char etag[72];
    char hdr[224];
    snprintf(etag, sizeof(etag), "\"%lx-%llx%s\"",
             (unsigned long)st.st_mtime, (unsigned long long)st.st_size,
             gz ? "-gz" : "");
    snprintf(hdr, sizeof(hdr), "ETag: %s\r\nVary: Accept-Encoding\r\n%s",
             etag, gz ? "Content-Encoding: gzip\r\n" : "");

    if (r->inm[0] && strcmp(r->inm, etag) == 0) {
        send_full(fd, 304, content_type(file), NULL, 0, static_cache_ctl(file), hdr);
        return;
    }

    pthread_mutex_lock(&g_static_lock);
    static_item_t *hit = static_cached(served, &st);
    char *data = NULL;
    size_t len = 0;
    if (hit) {
        data = hit->data;
        len = hit->len;
    }
    pthread_mutex_unlock(&g_static_lock);

    char *heap = NULL;
    if (!data) {
        heap = akd_read_file(served, &len);
        if (!heap) {
            send_response(fd, 404, "text/plain; charset=utf-8", "Not Found", 9);
            return;
        }
        data = heap;
        if (compressible) { /* 只把文本类常驻内存，png 交给内核 page cache */
            static_remember(served, &st, heap, len);
        }
    }

    send_full(fd, 200, content_type(file), data, len, static_cache_ctl(file), hdr);
    free(heap);
}

/* GET /api/gamepic/<id>[.png]?size=list|little|default|big
 * 由守护进程代下载并落盘 tmpfs，浏览器侧再按 30 天缓存。
 * 路径形式与 Go 版（wincore/gamepic.go）保持一致，前端只认一种写法。 */
static void handle_gamepic(akd_ctx_t *ctx, int fd, const http_req_t *r)
{
    const char *id_str = r->path + strlen("/api/gamepic/");
    char id_buf[32] = {0};
    size_t n = 0;
    while (id_str[n] && id_str[n] != '.' && id_str[n] != '/' && n + 1 < sizeof(id_buf)) {
        id_buf[n] = id_str[n];
        n++;
    }
    id_buf[n] = '\0';

    /* query_get 会先把 out 清空，所以默认值要在调用之后再补 */
    char size[16] = {0};
    query_get(r->query, "size", size, sizeof(size));
    if (!size[0]) {
        snprintf(size, sizeof(size), "list");
    }
    int id = atoi(id_buf);

    akd_pic_t pic;
    memset(&pic, 0, sizeof(pic));
    char msg[AKD_STR] = {0};
    if (akd_gamepic_get(ctx, id, size, &pic, msg, sizeof(msg)) != 0) {
        const char *text = msg[0] ? msg : "Not Found";
        send_response(fd, 404, "text/plain; charset=utf-8", text, strlen(text));
        return;
    }

    char etag[96];
    char hdr[128];
    snprintf(etag, sizeof(etag), "\"p%d-%s-%zu\"", id, size, pic.len);
    snprintf(hdr, sizeof(hdr), "ETag: %s\r\n", etag);

    if (r->inm[0] && strcmp(r->inm, etag) == 0) {
        send_full(fd, 304, "image/png", NULL, 0, "public, max-age=2592000", hdr);
    } else {
        send_full(fd, 200, "image/png", pic.data, pic.len,
                  "public, max-age=2592000", hdr);
    }
    akd_pic_free(&pic);
}

/* ------------------------------------------------------------------ 连接处理 */

struct http_arg {
    akd_ctx_t *ctx;
    int fd;
};

static int g_clients;

static void *http_client_thread(void *arg)
{
    struct http_arg *a = (struct http_arg *)arg;
    akd_ctx_t *ctx = a->ctx;
    int fd = a->fd;

    /* 保活连接需要读超时，否则空闲连接会把线程永久挂住；
     * 写超时给足（远端慢链路下载 assets 时每次 send 都可能等很久） */
    struct timeval rcv = {15, 0};
    struct timeval snd = {30, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &rcv, sizeof(rcv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &snd, sizeof(snd));
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

    for (;;) {
        http_req_t req;
        if (read_request(fd, &req) != 0) {
            break;
        }
        tl_keep_alive = req.http11;

        if (strcmp(req.method, "OPTIONS") == 0) {
            send_response(fd, 204, "text/plain", NULL, 0);
        } else if (strncmp(req.path, "/api/gamepic/", 13) == 0) {
            handle_gamepic(ctx, fd, &req);
        } else if (strncmp(req.path, "/api/", 5) == 0) {
            handle_api(ctx, fd, &req);
        } else {
            handle_static(ctx, fd, &req);
        }
        req_free(&req);

        if (!tl_keep_alive) {
            break;
        }
    }

    akd_gamepic_cleanup_thread();
    akd_http_cleanup_thread();
    close(fd);
    free(a);
    __sync_sub_and_fetch(&g_clients, 1);
    return NULL;
}

static void *http_accept_thread(void *arg)
{
    akd_ctx_t *ctx = (akd_ctx_t *)arg;

    /* 默认 8MB 栈对路由器太浪费：128KB 足够（curl 的 TLS 握手是最大占用） */
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, 128 * 1024);

    while (!ctx->stop) {
        struct sockaddr_in addr;
        socklen_t len = sizeof(addr);
        int fd = accept(ctx->http_fd, (struct sockaddr *)&addr, &len);
        if (fd < 0) {
            if (ctx->stop) {
                break;
            }
            continue;
        }
        if (__sync_add_and_fetch(&g_clients, 1) > MAX_CLIENTS) {
            __sync_sub_and_fetch(&g_clients, 1);
            close(fd);
            continue;
        }
        struct http_arg *a = malloc(sizeof(*a));
        if (!a) {
            __sync_sub_and_fetch(&g_clients, 1);
            close(fd);
            continue;
        }
        a->ctx = ctx;
        a->fd = fd;
        pthread_t tid;
        if (pthread_create(&tid, &attr, http_client_thread, a) != 0) {
            __sync_sub_and_fetch(&g_clients, 1);
            close(fd);
            free(a);
            continue;
        }
        pthread_detach(tid);
    }
    pthread_attr_destroy(&attr);
    return NULL;
}

int akd_http_start(akd_ctx_t *ctx)
{
    if (ctx->http_fd >= 0) {
        return 0;
    }

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }
    int opt = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons((uint16_t)ctx->cfg.listen_port);

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        akd_log(ctx, "http: bind %d 失败: %s", ctx->cfg.listen_port, strerror(errno));
        close(fd);
        return -1;
    }
    if (listen(fd, 32) != 0) {
        close(fd);
        return -1;
    }

    ctx->http_fd = fd;
    if (pthread_create(&ctx->http_thread, NULL, http_accept_thread, ctx) != 0) {
        close(fd);
        ctx->http_fd = -1;
        return -1;
    }
    akd_log(ctx, "http: Web/API 已监听 0.0.0.0:%d", ctx->cfg.listen_port);
    return 0;
}

void akd_http_stop(akd_ctx_t *ctx)
{
    if (ctx->http_fd >= 0) {
        int fd = ctx->http_fd;
        ctx->http_fd = -1;
        shutdown(fd, SHUT_RDWR);
        close(fd);
        pthread_join(ctx->http_thread, NULL);
        akd_log(ctx, "http: 已停止");
    }
}
