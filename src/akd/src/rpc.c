/*
 * rpc.c - 本地 HTTP JSON API 与静态 Web UI
 *
 * 该 API 同时也是 Windows 调试服务（debug/debug_server.js）的实现契约：
 *   GET  /api/status
 *   POST /api/login/code          {phone}
 *   POST /api/login/phone         {phone, code}
 *   POST /api/login/token         {account, token}
 *   POST /api/login/qr/start
 *   GET  /api/login/qr/poll?ticket=
 *   POST /api/logout
 *   POST /api/account/refresh
 *   GET  /api/game/list?keyword=&page=
 *   GET  /api/game/servers?game_id=
 *   GET  /api/node/list?game_id=&area_id=&exip=
 *   POST /api/accel/start         {game_id, area_id, node_id, game_name, area_name}
 *   POST /api/accel/stop
 *   GET  /api/config
 *   POST /api/config
 */
#define _GNU_SOURCE
#include "akd.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#define MAX_HEADER 16384
#define MAX_BODY   (1024 * 1024)

typedef struct {
    char method[8];
    char path[AKD_URL];
    char query[AKD_URL];
    char *body;
    size_t body_len;
} http_req_t;

static pthread_mutex_t g_api_lock = PTHREAD_MUTEX_INITIALIZER;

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
    case 400: return "Bad Request";
    case 404: return "Not Found";
    case 500: return "Internal Server Error";
    default:  return "OK";
    }
}

static void send_response(int fd, int status, const char *ctype,
                          const char *body, size_t len)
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
        "Cache-Control: no-store\r\n"
        "Connection: close\r\n\r\n",
        status, status_text(status), ctype, len);
    if (b.buf) {
        send_all(fd, b.buf, b.len);
    }
    akd_buf_free(&b);
    if (body && len) {
        send_all(fd, body, len);
    }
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
    if (sscanf(line, "%7s %511s", r->method, target) != 2) {
        akd_buf_free(&b);
        return -1;
    }

    char *qmark = strchr(target, '?');
    if (qmark) {
        *qmark = '\0';
        snprintf(r->query, sizeof(r->query), "%s", qmark + 1);
    }
    snprintf(r->path, sizeof(r->path), "%s", target);

    long cl = header_number(b.buf, "content-length");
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

static json_object *build_status(akd_ctx_t *ctx)
{
    json_object *root = json_object_new_object();
    json_object_object_add(root, "version", json_object_new_string(AKD_VERSION));
    json_object_object_add(root, "guid", json_object_new_string(ctx->guid));
    json_object_object_add(root, "machine_id", json_object_new_string(ctx->machine_id));
    json_object_object_add(root, "logged_in", json_object_new_boolean(ctx->acct.logged_in));

    json_object *acct = json_object_new_object();
    json_object_object_add(acct, "account", json_object_new_string(ctx->acct.account));
    json_object_object_add(acct, "nick", json_object_new_string(ctx->acct.nick));
    json_object_object_add(acct, "uid", json_object_new_string(ctx->acct.uid));
    json_object_object_add(acct, "vip_expire", json_object_new_string(ctx->acct.vip_expire));
    json_object_object_add(acct, "left_minute", json_object_new_int64(ctx->acct.left_minute));
    json_object_object_add(acct, "total_minute", json_object_new_int64(ctx->acct.total_minute));
    json_object_object_add(acct, "user_type", json_object_new_int(ctx->acct.user_type));
    json_object_object_add(acct, "timing", json_object_new_boolean(ctx->acct.timing));
    json_object_object_add(root, "account", acct);

    json_object *accel = json_object_new_object();
    akd_accel_status(ctx, accel);
    json_object_object_add(root, "accel", accel);

    json_object *cfg = json_object_new_object();
    json_object_object_add(cfg, "listen_port", json_object_new_int(ctx->cfg.listen_port));
    json_object_object_add(cfg, "socks_port", json_object_new_int(ctx->cfg.socks_port));
    json_object_object_add(cfg, "enable_socks", json_object_new_boolean(ctx->cfg.enable_socks));
    json_object_object_add(root, "config", cfg);

    return root;
}

/* ------------------------------------------------------------------ API 分发 */

static void handle_api(akd_ctx_t *ctx, int fd, const http_req_t *r)
{
    char msg[AKD_STR] = {0};
    bool is_get = strcmp(r->method, "GET") == 0;
    bool is_post = strcmp(r->method, "POST") == 0;

    pthread_mutex_lock(&g_api_lock);

    if (is_get && strcmp(r->path, "/api/status") == 0) {
        api_ok(fd, build_status(ctx), "ok");

    } else if (is_post && strcmp(r->path, "/api/login/code") == 0) {
        json_object *j = body_json(r);
        char phone[64] = {0};
        akd_json_str(j, "phone", phone, sizeof(phone));
        json_object_put(j);
        if (!phone[0]) {
            api_fail(fd, "请输入手机号");
        } else if (akd_auth_send_code(ctx, phone, msg, sizeof(msg)) == 0) {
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
        if (is_get) {
            query_get(r->query, "keyword", keyword, sizeof(keyword));
            query_get(r->query, "page", page_buf, sizeof(page_buf));
        } else {
            json_object *j = body_json(r);
            akd_json_str(j, "keyword", keyword, sizeof(keyword));
            if (!keyword[0]) {
                akd_json_str(j, "keywords", keyword, sizeof(keyword));
            }
            json_object_put(j);
        }
        int page = page_buf[0] ? atoi(page_buf) : 1;
        json_object *data = NULL;
        if (akd_game_list(ctx, keyword, page, &data, msg, sizeof(msg)) == 0) {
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

    } else if (is_get && strcmp(r->path, "/api/config") == 0) {
        api_ok(fd, config_json(ctx), "ok");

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

    } else {
        api_bad(fd, "未知接口");
    }

    pthread_mutex_unlock(&g_api_lock);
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

static void handle_static(akd_ctx_t *ctx, int fd, const char *path)
{
    if (strstr(path, "..")) {
        send_response(fd, 404, "text/plain; charset=utf-8", "Not Found", 9);
        return;
    }

    const char *rel = strcmp(path, "/") == 0 ? "/index.html" : path;
    char file[AKD_URL * 2];
    snprintf(file, sizeof(file), "%s%s", ctx->cfg.web_dir, rel);

    size_t len = 0;
    char *data = akd_read_file(file, &len);
    if (!data) {
        send_response(fd, 404, "text/plain; charset=utf-8", "Not Found", 9);
        return;
    }
    send_response(fd, 200, content_type(file), data, len);
    free(data);
}

/* ------------------------------------------------------------------ 连接处理 */

struct http_arg {
    akd_ctx_t *ctx;
    int fd;
};

static void *http_client_thread(void *arg)
{
    struct http_arg *a = (struct http_arg *)arg;
    http_req_t req;

    if (read_request(a->fd, &req) == 0) {
        if (strcmp(req.method, "OPTIONS") == 0) {
            send_response(a->fd, 204, "text/plain", NULL, 0);
        } else if (strncmp(req.path, "/api/", 5) == 0) {
            handle_api(a->ctx, a->fd, &req);
        } else {
            handle_static(a->ctx, a->fd, req.path);
        }
        req_free(&req);
    }

    close(a->fd);
    free(a);
    return NULL;
}

static void *http_accept_thread(void *arg)
{
    akd_ctx_t *ctx = (akd_ctx_t *)arg;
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
        struct http_arg *a = malloc(sizeof(*a));
        if (!a) {
            close(fd);
            continue;
        }
        a->ctx = ctx;
        a->fd = fd;
        pthread_t tid;
        if (pthread_create(&tid, NULL, http_client_thread, a) != 0) {
            close(fd);
            free(a);
            continue;
        }
        pthread_detach(tid);
    }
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
